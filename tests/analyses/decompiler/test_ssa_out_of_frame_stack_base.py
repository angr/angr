#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.sim_variable import SimStackVariable

from tests.common import WORKER, bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestSSAOutOfFrameStackBase(unittest.TestCase):
    def test_pointer_difference_does_not_span_frame(self):
        # the function compares a stack buffer with a constant string and reads the buffer at [rax + r8], where
        # rax walks the constant string and r8 is the address of the buffer minus the address of the string
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "inlined_strcmp_stack_buffer.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)
        func_addr = 0x11000
        cfg = proj.analyses.CFGFast(
            show_progressbar=not WORKER,
            normalize=True,
            regions=[(func_addr, 0x11053)],
            function_starts=[func_addr],
        )

        dec = proj.analyses.Decompiler(cfg.functions[func_addr], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text

        stack_vars = [v for v in proj.kb.dec_variables[func_addr].get_variables() if isinstance(v, SimStackVariable)]
        assert stack_vars
        # the frame is 0x48 bytes
        assert max(v.size or 0 for v in stack_vars) <= 0x48, text
        # the buffer is at rsp+0x20
        assert any(v.offset == -0x28 for v in stack_vars), text


if __name__ == "__main__":
    unittest.main()
