#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest import mock

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

JT = "JumpTableResolver"
NO_RUST_JT = CFGFast._rust_ijr_kinds - {JT}


def _cfg(name: str, **kwargs) -> CFGFast:
    proj = angr.Project(os.path.join(test_location, name), auto_load_libs=False)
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
        with mock.patch.object(CFGFast, "_rust_ijr_kinds", NO_RUST_JT):
            base = _cfg(name, **kwargs)
        assert not base.indirect_jumps[0x41A8E7].jumptable
        cfg = _cfg(name, **kwargs)
        ij = cfg.indirect_jumps[0x41A8E7]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x549D00, 9)]
        assert sorted(set(ij.resolved_targets)) == [0x41A8F8, 0x41A920, 0x41A930, 0x41A958, 0x41A980, 0x41A9A8]


if __name__ == "__main__":
    unittest.main()
