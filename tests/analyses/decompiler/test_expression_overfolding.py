#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import logging
import os
import re
import unittest

import angr
from angr.analyses import Decompiler
from tests.common import WORKER, bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

l = logging.getLogger(__name__)


class TestExpressionOverfolding(unittest.TestCase):
    def test_expression_overfolding_56f41bc3(self):
        bin_path = os.path.join(
            test_location, "i386", "windows", "56f41bc38419e26de02bfb9438d7ddefd8561c668018fd29dc56521c060ab3e3"
        )
        proj = angr.Project(bin_path)

        cfg = proj.analyses.CFGFast(
            show_progressbar=not WORKER,
            fail_fast=True,
            normalize=True,
            force_smart_scan=False,
            force_complete_scan=True,
            start_at_entry=False,
            function_starts=[0x401AEC],
            # the function under test and everything it calls lie in the first page of .text; scanning the rest of
            # the section costs 2 s and changes neither its block set nor its decompilation
            regions=[(0x401000, 0x402000)],
            # this function is decoded out of data and runs through hundreds of zero bytes, which CFGFast refuses to
            # decode by default (see issue #6968). keep decoding them: the point here is the decompiler, not the CFG
            repeating_byte_run_threshold=0,
        )
        # note that 0x401aec is not a valid function, so when force_smart_scan is True, we will not find it
        func = cfg.functions[0x401AEC]
        assert func is not None
        assert func.block_addrs_set == {
            0x401AEC,
            0x401AF9,
            0x401B6A,
            0x401AFB,
            0x401B6E,
            0x401AFD,
            0x401B72,
            0x401AFF,
            0x401B76,
            0x401B01,
            0x401B7A,
            0x401B03,
            0x401B7E,
            0x401B05,
            0x401B82,
            0x401B86,
            0x401C30,
            0x401C34,
            0x401C38,
            0x401C3C,
            0x401C40,
            0x401C44,
            0x401C48,
            0x401C4C,
            0x401D0B,
            0x401D0F,
            0x401D13,
            0x401D17,
            0x401D1B,
            0x401D1F,
            0x401D23,
            0x401D27,
            0x401DD1,
            0x401DD5,
            0x401DD9,
            0x401DDD,
            0x401DE1,
            0x401DE5,
            0x401DE9,
            0x401DED,
            0x401E9C,
            0x401EA8,
            0x401EAC,
            0x401EB0,
            0x401EB4,
            0x401EB8,
            0x401EBC,
            0x401EC0,
            0x401F74,
            0x401F78,
            0x401F7C,
            0x401F80,
            0x401F84,
            0x401F88,
            0x401F8C,
            0x401F90,
        }
        # decompilation will time out if expression folding is not limited by expression depth
        dec = proj.analyses.Decompiler(func, show_progressbar=not WORKER, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        t = dec.codegen.text
        lines = t.split("\n")
        for line in lines:
            assert len(line.strip(" ")) < 200, f"Line is too long: {line}"

    def test_loop_body_folding_keeps_def_used_outside_body(self):
        # issue #7292: `lea` increments eax after `cmp` reads it, so the pre-increment copy is used by the loop condition
        # and the return. folding it inside the loop body alone left those uses undefined.
        code = bytes.fromhex(
            "b8ffffffff"  # mov eax, -1
            "8b4c2404"  # mov ecx, [esp+4]
            "807c010100"  # cmp byte ptr [ecx+eax+1], 0
            "8d4001"  # lea eax, [eax+1]
            "75f6"  # jne 0x400009
            "c3"  # ret
        )
        proj = angr.load_shellcode(code, "x86", load_address=0x400000)
        proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        dec = proj.analyses.Decompiler(proj.kb.functions[0x400000], preset="basic", fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        t = dec.codegen.text

        for var in re.findall(r"^\s+[\w ]+\b(v\d+);", t, re.MULTILINE):
            assert re.search(rf"\b{var} = ", t) is not None, f"{var} is never assigned"
        m = re.search(r"while \(.*\b(v\d+) \+ 1\)", t)
        assert m is not None
        assert f"return {m.group(1)} + 1;" in t

    def test_call_folded_inside_loop_condition_is_not_duplicated(self):
        bin_path = os.path.join(test_location, "x86_64", "decbench_grep_O0_stripped")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x40E78B, include_plt=True, expand_call_tree=False, run_ccc=False
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions[0x40E78B], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # Each of the two loops compares a pair of bytes, and two more calls sit outside the loops.
        # The decompiler can move the first call of a pair from the condition into the loop body.
        assert str(dec.codegen.text).count("sub_40c863(") == 6

    def test_latch_call_is_not_folded_into_return(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "muraster_O0")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x405A61, include_plt=True, expand_call_tree=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions[0x405A61], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # worker_thread signals the semaphore on every iteration, including the last one.
        text = str(dec.codegen.text)
        assert text.count("mu_trigger_semaphore(") == 1
        assert text.index("do\n") < text.index("mu_trigger_semaphore(") < text.index(";", text.index("} while ("))


if __name__ == "__main__":
    unittest.main()
