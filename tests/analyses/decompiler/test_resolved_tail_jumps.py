#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from angr.analyses.decompiler import Decompiler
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
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x405C34], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "goto LABEL_0x405b20;" not in text
        assert "return sub_405b20(a0, a1, a2);" in text

        # the GOT pointer is loaded in the jump block; the callee does not return
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x4059E0], cfg=cfg)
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
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x4C4C14], cfg=cfg)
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
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x4B16CC], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        # lw $a0, 0xc($s0); move $a1, $zero; jr $t9
        assert "sub_4b160c(a0" not in text
        assert re.search(r"sub_4b160c\(\w+->field_c, 0\);", text) is not None

    def test_tail_calls_do_not_take_the_arguments_of_the_preceding_call(self):
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "busybox"),
            0x44A68C,
            extra_func_addrs=(0x44A268, 0x44A204, 0x403AD0, 0x403CA0),
            window=0x200,
            expand_call_tree=False,
            run_ccc=False,
        )
        # move $a1, $s1; jalr $t9; move $a0, $s0 is the call before the tail jump
        cc = proj.analyses.CallingConvention(
            None,
            analyze_callsites=True,
            caller_func_addr=0x44A68C,
            callsite_block_addr=0x44A724,
            callsite_insn_addr=0x44A748,
        )
        assert cc.prototype is not None
        assert len(cc.prototype.args) == 0

        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x44A68C], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        # The double argument in $f12 is not recovered yet
        assert "sub_44a268();" in dec.codegen.text

    def test_conditional_jumps_to_other_functions_become_calls(self):
        # 0x4d9028: bltzl $v0, 0x4d8fa4 jumps to the start of another function
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(bin_location, "tests", "mips64", "libc.so.6"),
            0x4D9008,
            extra_func_addrs=(0x4D8FA4,),
            window=0x30,
            expand_call_tree=False,
            run_ccc=False,
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x4D9008], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert re.search(r"if \(.* < 0\)\s+\{?\s*sub_4d8fa4\(", dec.codegen.text) is not None


if __name__ == "__main__":
    unittest.main()
