#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


def _decompile(binary: str, func_addr: int, window: int | None) -> str:
    path = os.path.join(test_location, binary)
    if window is None:
        proj = angr.Project(path)
        cfg = proj.analyses.CFGFast(normalize=True)
    else:
        proj, cfg = load_project_with_scoped_cfg(path, func_addr, window=window, expand_call_tree=False)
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

    def test_unpacked_switch_head_keeps_the_marked_edge_to_a_case(self):
        # `case -1` of strnunvisx leaves the loop, and the edge to `case -1` is marked before the switch is unpacked
        text = _decompile(os.path.join("x86_64", "decbench", "libbsd_O2_stripped.so"), 0x40DA10, None)
        assert set(re.findall(r"case (-?\d+):", text)) == {"-1", "0", "1", "2", "3"}

    def test_case_that_goes_to_the_switch_successor_ends_with_a_break(self):
        # The code of the last case ends with `test rax, rax; je 0x140001e5f`, and 0x140001e5f is after the switch
        text = _decompile(os.path.join("x86_64", "windows", "delay_import.exe"), 0x140001DC0, 0x200)
        assert re.search(r"\(4\);\s*return 0xffffffff;\s*\}\s*break;\s*default:\s*return 0xffffffff;", text)

    def test_switch_whose_jump_target_is_assigned_before_the_jump(self):
        # The dispatch block ends with `rax = table[x & 7] + table; goto rax`, and the switch holds most of the function
        binary = os.path.join("x86_64", "rust", "coreutils", "ubuntu-26.04-0.8.0", "false")
        text = _decompile(binary, 0x79583C, 0x4000)
        assert re.search(r"switch \(\(unsigned int\)\w+ & 7\)", text)
        assert text.count("switch (") == 3
        assert text.count("\n") > 1000


if __name__ == "__main__":
    unittest.main()
