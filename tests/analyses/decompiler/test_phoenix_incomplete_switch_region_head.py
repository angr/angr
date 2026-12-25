#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses import Decompiler
from tests.common import WORKER, bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestPhoenixIncompleteSwitchRegionHead(unittest.TestCase):
    def test_boolean_jump_table_latch_becomes_loop_condition(self):
        # The loop at 0x422deb ends in the block at 0x422dd0, which is "setne al; jmp [eax*4+0x443634]". The two
        # jump table entries are the loop successor 0x422c92 and the loop head 0x422deb.
        bin_path = os.path.join(
            test_location, "i386", "windows", "50e5f670700243535f8ff558831dbbc314b215092f523355aa7a1c26205ece37"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            show_progressbar=not WORKER,
            normalize=True,
            regions=[(0x422C92, 0x422CA0), (0x422DD0, 0x4231F5)],
            function_starts=[0x422DEB],
            symbols=False,
            function_prologues=False,
            start_at_entry=False,
            force_smart_scan=False,
            force_complete_scan=False,
        )
        assert cfg.model.jump_tables[0x422DD0].jumptable_entries == [0x422C92, 0x422DEB]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x422DEB], cfg=cfg.model)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        assert d.structuring_failures == []
        text = d.codegen.text
        # the two-entry jump table becomes the condition of the loop
        loop_start = text.index("do\n")
        loop_end = text.index("} while (v0->field_4);", loop_start)
        assert "goto *((void *)(g_443634[" not in text
        # the code of the loop head is in the loop body
        assert loop_start < text.index("sub_408a50(") < loop_end

    def test_jump_table_latch_does_not_absorb_region_head(self):
        # The loop ends with `div ecx; jmp [edx*4+table]`. The two jump table entries are the loop successor and the
        # loop head. The index is not a condition, so the jump table does not become a conditional jump.
        bin_path = os.path.join(test_location, "i386", "condition_indexed_jump_tables")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(show_progressbar=not WORKER, normalize=True)
        func = proj.kb.functions["remainder_indexed_loop"]
        (latch_addr,) = func.block_addrs_set & set(cfg.model.jump_tables)
        entries = cfg.model.jump_tables[latch_addr].jumptable_entries
        assert entries is not None and len(entries) == 2
        assert entries[1] < latch_addr < entries[0]

        for structurer in ("sailr", "phoenix"):
            with self.subTest(structurer=structurer):
                # used to raise StopIteration
                d = proj.analyses[Decompiler].prep(fail_fast=True)(
                    func, cfg=cfg.model, options=[("structurer_cls", structurer)]
                )
                assert d.codegen is not None and d.codegen.text is not None
                print_decompilation_result(d)
                assert d.structuring_failures == []
                text = d.codegen.text
                # the indirect jump stays at the end of the loop body
                loop_start = text.index("while (1)")
                dispatch = text.index("goto *((void *)(", loop_start)
                # the code of the loop head is in the loop body
                assert loop_start < text.index("next_state(") < dispatch


if __name__ == "__main__":
    unittest.main()
