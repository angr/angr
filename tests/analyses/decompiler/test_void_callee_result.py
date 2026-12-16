#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestVoidCalleeResult(unittest.TestCase):
    def test_call_to_a_declared_void_function_has_no_result(self):
        bin_path = os.path.join(test_location, "x86_64", "ALLSTAR_9base_awk")
        # freeelem returns after free(p) without writing rax, and it returns a pointer on its other paths
        func_addr = 0x404660
        free_plt = 0x4013A0
        proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, extra_func_addrs=(free_plt,))
        proto = proj.kb.functions[free_plt].prototype
        assert proto is not None
        assert proj.kb.functions[free_plt].prototype_libname is not None

        dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert text.count("free(") == 3
        assert re.search(r"=[^;\n]*\bfree\(", text) is None
        # the function still returns the register that the last call clobbers
        assert len(re.findall(r"return \w+;", text)) >= 2


if __name__ == "__main__":
    unittest.main()
