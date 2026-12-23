#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from angr.analyses.decompiler import Decompiler
from angr.analyses.decompiler.decompilation_options import get_structurer_option
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "x86_64")


class TestSwitchCaseIndexBinaries(unittest.TestCase):
    """
    Switches whose jump table record starts at the first reachable entry (the index is bounded from below).
    """

    @staticmethod
    def _decompile(bin_path: str, func_addr: int, window: int, jump_addr: int, base: int, first_index: int, **kwargs):
        proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, window=window, expand_call_tree=False)
        # resolvers without a deeper lower bound record the table from index 0; start it at the first reachable entry
        table = cfg.jump_tables[jump_addr].jumptables[0]
        assert table.addr is not None
        skipped = (table.addr - base) // table.entry_size
        assert 0 <= skipped <= first_index
        drop = first_index - skipped
        table.addr += drop * table.entry_size
        table.size -= drop * table.entry_size
        table.entries = table.entries[drop:]
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[func_addr], cfg=cfg, **kwargs)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec, dec.codegen.text

    def test_libselinux_avc_update_node(self):
        # `a0 != 0` above `a0 <= 32`: the table has entries for indexes 1..32
        dec, text = self._decompile(
            os.path.join(test_location, "decbench", "libselinux_O0_stripped.so"), 0x40B48A, 0x400, 0x40B4CC, 0x42C1CC, 1
        )
        assert not dec.structuring_failures
        assert "switch (" in text
        assert re.search(r"case 1:\s*a1\[5\] = a1\[5\] \| a2;", text)
        assert re.search(r"case 32:\s*a1\[7\] = a1\[7\] & ~a2;", text)

    def test_dream_libselinux_avc_update_node(self):
        _, text = self._decompile(
            os.path.join(test_location, "decbench", "libselinux_O0_stripped.so"),
            0x40B48A,
            0x400,
            0x40B4CC,
            0x42C1CC,
            1,
            options=[(get_structurer_option(), "dream")],
        )
        assert "switch (" in text
        assert re.search(r"case 1:\s*a1\[5\] = a1\[5\] \| a2;", text)
        assert re.search(r"case 32:\s*a1\[7\] = a1\[7\] & ~a2;", text)


if __name__ == "__main__":
    unittest.main()
