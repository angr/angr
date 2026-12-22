#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr


class TestSSAEntryAfterAlignment(unittest.TestCase):
    """
    Clinic drops a leading alignment block and moves the entry to its successor. When that successor is a loop head,
    no block is at the function address and no block is free of predecessors, so SSA conversion must start from the
    entry block that Clinic passes in. It used to visit nothing and leave register assignments behind.
    """

    def test_entry_is_loop_head_after_alignment_block(self):
        # nop; loop: inc eax; jmp loop
        proj = angr.load_shellcode(b"\x90\xff\xc0\xeb\xfc", "amd64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions[0x400000]
        assert func.block_addrs_set == {0x400000, 0x400001}

        dec = proj.analyses.Decompiler(func, cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "while (1)" in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
