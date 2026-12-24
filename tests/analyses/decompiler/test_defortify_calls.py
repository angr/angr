#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestDefortifyCalls(unittest.TestCase):
    def test_printf_chk_and_fprintf_chk(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "bomb"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        texts = []
        for name in ("invalid_phase", "sigalrm_handler"):
            dec = proj.analyses.Decompiler(proj.kb.functions[name], cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None
            texts.append(dec.codegen.text)

        assert 'printf("Invalid phase%s\\n", a0);' in texts[0]
        # the stream is not truncated although the prototype of __fprintf_chk in glibc.json has its first two
        # parameters swapped
        assert 'fprintf(stderr, "Program timed out after %d seconds\\n", 0);' in texts[1]
        assert all("_chk" not in text for text in texts)

    def test_format_string_types_and_folding(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "head.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        texts = {}
        for name in ("write_header", "usage"):
            dec = proj.analyses.Decompiler(proj.kb.functions[name], cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None
            texts[name] = dec.codegen.text

        # the format string of a rewritten call types the variadic arguments
        assert "void write_header(char *a0)" in texts["write_header"]
        assert 'printf("%s==> %s <==\\n", v1, a0);' in texts["write_header"]
        # the only use of a value is folded into a rewritten call
        assert 'printf(dcgettext(NULL, "Usage: %s [OPTION]... [FILE]...\\n", 5));' in texts["usage"]


if __name__ == "__main__":
    unittest.main()
