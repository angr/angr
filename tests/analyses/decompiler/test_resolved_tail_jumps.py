#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "mips")


class TestResolvedTailJumps(unittest.TestCase):
    """
    MIPS `jr $t9` through a GOT pointer is an unresolved indirect jump in the CFG; the decompiler resolves its target to
    another function's start only after simplification. It must become a tail call, not a goto.
    """

    def test_tail_jumps_through_the_got_become_calls(self):
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "busybox"),
            0x405C34,
            extra_func_addrs=(0x405B20, 0x4059E0, 0x42C4B0),
            window=0x200,
            expand_call_tree=False,
        )

        # the GOT pointer is loaded in an earlier block; the arguments come from the callee's prototype
        dec = proj.analyses.Decompiler(cfg.functions[0x405C34], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "goto LABEL_0x405b20;" not in text
        assert "return sub_405b20(a0, a1, a2);" in text

        # the GOT pointer is loaded in the jump block; the callee does not return
        dec = proj.analyses.Decompiler(cfg.functions[0x4059E0], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "goto LABEL_0x42c4b0;" not in text
        assert "sub_42c4b0(" in text

    def test_tail_calls_into_a_lowered_switch_keep_the_switch_variable(self):
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "busybox"),
            0x4C4C14,
            extra_func_addrs=(0x4C2C00,),
            window=0x400,
            expand_call_tree=False,
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x4C4C14], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "return sub_4c2c00(" in text
        # the switch reads the byte that the loop iterates over, not a variable without a definition
        assert re.findall(r"switch \((.*)\)$", text, re.MULTILINE) == ["*iter"]
        assert "iter = " in text

    def test_late_tail_calls_take_the_arguments_set_in_the_jump_block(self):
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "busybox"),
            0x4B16CC,
            extra_func_addrs=(0x4B160C, 0x4B1344),
            window=0x600,
            expand_call_tree=False,
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x4B16CC], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        # lw $a0, 0xc($s0); move $a1, $zero; jr $t9
        assert "sub_4b160c(a0" not in text
        assert re.search(r"sub_4b160c\(\w+->field_c, 0\);", text) is not None


if __name__ == "__main__":
    unittest.main()
