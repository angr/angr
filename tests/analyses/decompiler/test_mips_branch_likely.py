#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from angr.ailment.expression import Const
from angr.ailment.statement import ConditionalJump, Jump, Label
from angr.analyses import Decompiler
from angr.analyses.decompiler.clinic import Clinic, ClinicStage
from angr.analyses.decompiler.decompilation_options import get_structurer_option
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestMIPSBranchLikely(unittest.TestCase):
    def test_loop_head_ending_in_a_branch_likely(self):
        # The alignment loop of memchr ends in "beql $v0, $v1, 0x41dd54", whose delay slot "move $v0, $a0" sets the
        # return value when the byte matches. libVEX lifts the branch as a conditional jump followed by the delay slot,
        # so the loop head block did not end in a jump and Phoenix's while-true rewrite asserted.
        bin_path = os.path.join(test_location, "mips64", "ld.so.1")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x41DD00, project_kwargs={"auto_load_libs": False}, expand_call_tree=False, run_ccc=False
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x41DD00], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures
        # the alignment loop returns the pointer whose byte matched
        text = dec.codegen.text
        loop_bodies = re.findall(r"while \(1\)\s*\{([^{}]*)\}", text)
        match = r"if \((\(uint8_t\))?\*\(char \*\)(\w+) == (\w+)\)\s+return \2;"
        compares = [m for body in loop_bodies for m in re.finditer(match, body)]
        assert compares
        # lbu zero-extends the byte and "andi $t3, $a1, 0xff" the character, so both sides of the compare must extend
        # the same way: a (uint8_t) on the byte only would sign-extend a character of 0x80 or more from a char a1
        for m in compares:
            character = re.search(rf"\b{m.group(3)} = (\(uint8_t\))?a1;", text)
            assert character is not None
            assert (m.group(1) is None) == (character.group(1) is None)

    def test_delay_slot_runs_on_the_taken_path(self):
        # "beql $a2, $a1, 0x412f44" at 0x412fc8 of _dl_sort_fini decrements s3 in its delay slot, which runs only when
        # the branch is taken. The decrement used to be printed after "if (...) goto ...; else goto ...;", where it was
        # dead code, and the taken path lost it.
        bin_path = os.path.join(test_location, "mips64", "ld.so.1")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x412CC0, project_kwargs={"auto_load_libs": False}, expand_call_tree=False, run_ccc=False
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x412CC0], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        t = dec.codegen.text
        # the decrement may keep the (int) cast that makes its 32-bit result sign-extend, as addiu does on MIPS64
        decrement = r"(v\d+) = (?:\(int\)\((?:\(unsigned int\))?\1 - 1\)|(?:\(unsigned int\))?\1 - 1);"
        assert re.search(decrement + r"\s+goto LABEL_412f44;", t) is not None
        assert re.search(r"else\s+goto LABEL_\w+;\n\s*v\d+ = ", t) is None

    def test_delay_slot_runs_before_the_branch_leaves_the_function(self):
        # "bnel $v0, $zero, 0x402a68" at 0x402df0 stores $v0 in its delay slot. CFGFast assigns 0x402a68 to another
        # function.
        proj = angr.Project(os.path.join(test_location, "mips64", "ld.so.1"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.kb.functions[0x402D58]
        assert 0x402A68 in {target for _, target, _ in func.jumpout_targets()}
        for structurer in ("SAILR", "Phoenix"):
            with self.subTest(structurer=structurer):
                dec = proj.analyses[Decompiler].prep(fail_fast=True)(
                    func, cfg=cfg.model, options=[(get_structurer_option(), structurer)]
                )
                assert dec.codegen is not None and dec.codegen.text is not None
                print_decompilation_result(dec)
                store = r"if \((v\d+)\)\s*\{\s*v\d+->field_4 = \1;\s*goto LABEL_0x402a68;\s*\}"
                assert re.search(store, dec.codegen.text) is not None

    def test_branch_likely_to_another_function_is_a_tail_call(self):
        # The function at 0x4d9008 jumps to the function at 0x4d8fa4 with "bltzl $v0, 0x4d8fa4" at 0x4d9028. It used to
        # decompile to no output.
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x4D8E38, 0x4D9040)],
            function_starts=[0x4D8E38, 0x4D8FA4, 0x4D9008],
            start_at_entry=False,
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.kb.functions[0x4D9008], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert re.search(r"if \(__statfs\([^;{}]*\) < 0\)\s*return sub_4d8fa4\(", dec.codegen.text) is not None

    def test_delay_slot_is_split_into_its_own_block(self):
        bin_path = os.path.join(test_location, "mips64", "ld.so.1")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x41DD00, project_kwargs={"auto_load_libs": False}, expand_call_tree=False, run_ccc=False
        )
        clinic = proj.analyses[Clinic].prep(fail_fast=True)(
            cfg.functions[0x41DD00], cfg=cfg.model, end_stage=ClinicStage.PRE_SSA_LEVEL0_FIXUPS
        )
        graph = clinic.graph
        assert graph is not None
        for block in graph:
            jump_idx = next((i for i, stmt in enumerate(block.statements) if isinstance(stmt, ConditionalJump)), None)
            if jump_idx is not None:
                assert all(isinstance(stmt, Label) for stmt in block.statements[jump_idx + 1 :]), hex(block.addr)

        # "beql $v0, $v1, 0x41dd54" at 0x41dd34: the not-taken path goes to 0x41dd3c, the taken path runs the delay
        # slot at 0x41dd38 and then goes to 0x41dd54
        delay_slot = next(block for block in graph if block.addr == 0x41DD38)
        assert delay_slot.original_size == 4
        (head,) = graph.predecessors(delay_slot)
        cond_jump = head.statements[-1]
        assert isinstance(cond_jump, ConditionalJump)
        assert isinstance(cond_jump.true_target, Const) and cond_jump.true_target.value == 0x41DD3C
        assert isinstance(cond_jump.false_target, Const) and cond_jump.false_target.value == 0x41DD38
        assert head.original_size is not None and head.addr + head.original_size == 0x41DD38
        jump = delay_slot.statements[-1]
        assert isinstance(jump, Jump) and isinstance(jump.target, Const) and jump.target.value == 0x41DD54
        assert [succ.addr for succ in graph.successors(delay_slot)] == [0x41DD54]

    def _decompile(self, binary: tuple[str, str], func_addr: int) -> str:
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, *binary),
            func_addr,
            project_kwargs={"auto_load_libs": False},
            expand_call_tree=False,
            run_ccc=False,
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[func_addr], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        return dec.codegen.text

    def test_loop_of_one_block_stores_in_the_delay_slot(self):
        # 0x406020: daddiu $v0, $v0, 8
        # 0x406024: bnel $v0, $v1, 0x406020
        # 0x406028: sd $zero, ($v0)
        text = self._decompile(("mips64", "ld.so.1"), 0x405FD0)
        # The store is the last statement of the loop, and the loop only ends at the comparison
        assert re.search(r"while \(1\)\s*\{\s*(\w+) \+= 1;\s*if \(\1 == &\w+\)\s*break;\s*\*\1 = 0;\s*\}", text)

    def test_loop_of_one_block_updates_a_register_in_the_delay_slot(self):
        # __strtok_r_1c skips the delimiters at the start of the string:
        # 0x4b32a8: lb $v1, ($v0)
        # 0x4b32ac: beql $v1, $a0, 0x4b32a8
        # 0x4b32b0: daddiu $v0, $v0, 1
        text = self._decompile(("mips64", "libc.so.6"), 0x4B3288)
        assert re.search(r"while \(1\)\s*\{\s*(\w+) = \*(\w+);\s*if \(\1 != \w+\)\s*break;\s*\2 \+= 1;\s*\}", text)

    def test_atomic_loop_with_an_empty_delay_slot(self):
        # The loop at 0x4edcb4 stores with `sc` and ends with a `beql` and `move $at, $at`
        text = self._decompile(("mips", "libc.so.6"), 0x4EDC9C)
        assert "atomic_exchange(" in text
        assert "__store_exclusive" not in text


if __name__ == "__main__":
    unittest.main()
