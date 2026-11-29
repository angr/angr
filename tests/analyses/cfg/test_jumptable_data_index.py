#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestJumpTableDataIndex(unittest.TestCase):
    """
    Test jump tables whose index is loaded from a writable global variable.

    The initial value of the global variable is outside the range of the jump table.
    """

    def test_i386_pe_index_from_data(self):
        p = angr.Project(
            os.path.join(test_location, "i386", "windows", "jumptable_data_index.exe"), auto_load_libs=False
        )
        cfg = p.analyses.CFGFast(
            function_starts=[0x4015B0, 0x4016C0],
            start_at_entry=False,
            normalize=True,
            data_references=True,
            force_smart_scan=False,
            force_complete_scan=False,
            symbols=False,
        )

        # dispatch() loads the index from g_mode and jumps through a table of 8 entries
        assert 0x4015E4 in cfg.model.jump_tables
        jt = cfg.model.jump_tables[0x4015E4]
        assert jt.jumptable_addr == 0x404044
        assert jt.jumptable_entries == [
            0x401610,
            0x401620,
            0x401630,
            0x401640,
            0x4015F0,
            0x401650,
            0x4015F0,
            0x401608,
        ]
        assert set(cfg.indirect_jumps[0x4015E4].resolved_targets) == set(jt.jumptable_entries)
        node = cfg.model.get_any_node(0x4015E4)
        assert node is not None
        assert {succ.addr for succ in cfg.model.get_successors(node)} == set(jt.jumptable_entries)

        # msvc_two_level() loads the index from a field of g_rec and uses an index table before the jump table
        assert 0x4016F1 in cfg.model.jump_tables
        jt = cfg.model.jump_tables[0x4016F1]
        assert jt.jumptable_addr == 0x401730
        assert (
            jt.jumptable_entries
            == [
                0x401700,
                0x401715,
                0x401715,
                0x401707,
                0x401715,
                0x401715,
                0x40170E,
                0x401715,
                0x401715,
                0x401715,
                0x401707,
            ]
            + [0x401715] * 147
        )
        assert set(cfg.indirect_jumps[0x4016F1].resolved_targets) == {0x401700, 0x401707, 0x40170E, 0x401715}
        node = cfg.model.get_any_node(0x4016F1)
        assert node is not None
        assert {succ.addr for succ in cfg.model.get_successors(node)} == {0x401700, 0x401707, 0x40170E, 0x401715}


if __name__ == "__main__":
    unittest.main()
