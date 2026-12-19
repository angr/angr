#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.analyses.cfg.indirect_jump_resolvers import JumpTableResolver
from tests.common import bin_location, python_indirect_jump_resolvers

test_location = os.path.join(bin_location, "tests")


def _cfg(name: str, python_jumptables: bool = False, **kwargs) -> CFGFast:
    proj = angr.Project(os.path.join(test_location, name), auto_load_libs=False)
    if python_jumptables:
        kwargs["indirect_jump_resolvers"] = python_indirect_jump_resolvers(proj, JumpTableResolver)
    return proj.analyses.CFGFast(normalize=True, **kwargs)


class TestRustJumpTableResolver(unittest.TestCase):
    def test_i386_pic_table(self):
        # iconv: `call __x86.get_pc_thunk.bx; add ebx, imm` makes ebx the GOT, which bases the table and its targets
        name = "i386/libc.so.6"
        kwargs = {
            "regions": [(0x41A860, 0x41AA00), (0x52694B, 0x52694F)],
            "function_starts": [0x52694B, 0x41A860],
            "start_at_entry": False,
        }
        base = _cfg(name, python_jumptables=True, **kwargs)
        assert not base.indirect_jumps[0x41A8E7].jumptable
        cfg = _cfg(name, **kwargs)
        ij = cfg.indirect_jumps[0x41A8E7]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x549D00, 9)]
        assert sorted(set(ij.resolved_targets)) == [0x41A8F8, 0x41A920, 0x41A930, 0x41A958, 0x41A980, 0x41A9A8]

    def test_table_starts_at_index_zero(self):
        # avc_update_node has `cmp [rbp-4], 0; je` above `cmp [rbp-4], 0x20; ja`. The table starts at index 0
        name = "x86_64/decbench/libselinux_O0_stripped.so"
        cfg = _cfg(name, regions=[(0x40B48A, 0x40B88A)], function_starts=[0x40B48A], start_at_entry=False)
        ij = cfg.indirect_jumps[0x40B4CC]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x42C1CC, 33)]
        assert 0x40B57E in ij.resolved_targets

    def test_mips_table_base_from_writable_got(self):
        # The base of the jump table is loaded from the GOT, which is in a writable segment of a binary without
        # sections
        cfg = _cfg(
            "mipsel/darpa_ping", regions=[(0x402200, 0x402600)], function_starts=[0x40224C], start_at_entry=False
        )
        ij = cfg.indirect_jumps[0x40227C]
        assert [len(t.entries) for t in ij.jumptables] == [19]

    def test_call_through_pointers_in_data(self):
        # `call [[0x410550] + off]`, where both loads read pointers in .data
        cfg = _cfg("x86_64/dwdiff")
        node = cfg.model.get_any_node(0x40AD98)
        assert node is not None
        assert [succ.addr for succ in node.successors] == [0x40A874]


if __name__ == "__main__":
    unittest.main()
