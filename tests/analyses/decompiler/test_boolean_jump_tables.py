#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses import Decompiler
from angr.analyses.decompiler.structured_codegen.c import CConstruct
from tests.common import WORKER, bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


def _missing_blocks(dec, func) -> set[int]:
    # blocks with real instructions that the output does not reach
    covered = set()
    for element in dec.codegen.map_pos_to_addr.values():
        if isinstance(element.obj, CConstruct) and element.obj.tags and element.obj.tags.get("ins_addr") is not None:
            covered.add(element.obj.tags["ins_addr"])
    missing = set()
    for block in func.blocks:
        if set(block.instruction_addrs) & covered:
            continue
        if all(insn.mnemonic in ("jmp", "nop") for insn in block.capstone.insns):
            continue
        missing.add(block.addr)
    return missing


class TestBooleanJumpTables(unittest.TestCase):
    def test_setcc_indexed_jump_tables_become_conditional_jumps(self):
        # eight blocks of this function end with `xor ecx, ecx; cmp ...; setcc cl; jmp [ecx*4+table]`
        bin_path = os.path.join(
            test_location, "i386", "windows", "50e5f670700243535f8ff558831dbbc314b215092f523355aa7a1c26205ece37"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x43A8F0, window=0x310, expand_call_tree=False, run_ccc=False
        )
        assert len(cfg.model.jump_tables) == 8

        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x43A8F0, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text

        assert dec.structuring_failures == []
        assert "goto *" not in text
        assert "switch" not in text
        # the two decryption loops, the strlen loop, and the hash loop
        assert text.count("} while (") == 4
        assert text.count("for (") + text.count("while (1)") == 1
        assert "0x506dff3e" in text
        # 0x43aa16 only tests a register, and 0x43abd6 only jumps through a constant slot
        assert _missing_blocks(dec, proj.kb.functions[0x43A8F0]) <= {0x43AA16, 0x43ABD6}

    def test_setcc_indexed_jump_table_before_switch(self):
        # the first block ends with `setne cl; jmp [ecx*4+table]`, and the block at .not_equal is a four-case switch
        bin_path = os.path.join(test_location, "i386", "condition_indexed_jump_tables")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(show_progressbar=not WORKER, normalize=True)
        func = proj.kb.functions["condition_indexed_dispatch"]
        jump_tables = [cfg.model.jump_tables[addr] for addr in func.block_addrs_set & set(cfg.model.jump_tables)]
        assert sorted(len(jump_table.jumptable_entries or []) for jump_table in jump_tables) == [2, 4]

        for structurer in ("sailr", "phoenix"):
            with self.subTest(structurer=structurer):
                dec = proj.analyses[Decompiler].prep(fail_fast=True)(
                    func, cfg=cfg.model, options=[("structurer_cls", structurer)]
                )
                assert dec.codegen is not None and dec.codegen.text is not None
                print_decompilation_result(dec)
                text = dec.codegen.text

                assert dec.structuring_failures == []
                assert "goto *" not in text
                assert "incomplete" not in text
                assert "if (a0 == a1)\n        return 100;" in text
                # the bounds-checked jump table is still a switch
                assert text.count("switch (") == 1
                assert text.count("case ") == 4
                assert "default:" in text


if __name__ == "__main__":
    unittest.main()
