#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

import angr
from angr.sim_type import SimStruct, TypeRef
from angr.sim_variable import SimStackVariable
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestSSAPreStartPointer(unittest.TestCase):
    """
    head_lines() keeps a ``struct stat`` at rsp+0 and its read buffer right behind it at rsp+0x90. The compiler forms
    ``lea r15, [rsp+0x8f]`` (buffer - 1, the last byte of the stat) for ``buffer[n - 1]``; reads through it belong to
    the buffer and must not join it with the stat.
    """

    def test_buffer_behind_struct_stays_separate(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "decompiler", "head.o"), auto_load_libs=False)
        func_addr = proj.loader.find_symbol("head_lines").rebased_addr
        func_end = func_addr + 0x19E
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(func_addr, func_end)], function_starts=[func_addr], force_smart_scan=False
        )
        func = cfg.functions[func_addr]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text

        varman = proj.kb.dec_variables[func.addr]
        stack_vars = {
            varman.unified_variable(v) or v for v in varman.get_variables() if isinstance(v, SimStackVariable)
        }
        # frame: rsp = bp-0x20d8
        stat_vars = [v for v in stack_vars if v.offset == -0x20D8]
        assert len(stat_vars) == 1, text
        stat_type = varman.get_variable_type(stat_vars[0])
        if isinstance(stat_type, TypeRef):
            stat_type = stat_type.type
        assert isinstance(stat_type, SimStruct) and stat_type.name == "stat" and stat_type.size == 144 * 8, text
        buf_vars = [v for v in stack_vars if v.offset == -0x20D8 + 0x90]
        assert len(buf_vars) == 1, text
        # no other variable starts between the stat and the canary
        assert not [v for v in stack_vars if -0x20D8 < v.offset < -0x40 and v is not buf_vars[0]], text

        buf = buf_vars[0].name
        assert f"fstat(a1, &{stat_vars[0].name})" in text, text
        assert f"{stat_vars[0].name}.st_mode & 0xf000" in text, text
        assert re.search(rf"safe_read\((?:\(unsigned int\))?a1, &{buf},", text) is not None, text
        assert f"(&{buf})[" in text and " - 1] == line_end" in text, text


if __name__ == "__main__":
    unittest.main()
