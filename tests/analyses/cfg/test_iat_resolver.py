#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,disable=no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin


import io
import os
import struct
import unittest
from unittest import mock

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.analyses.cfg.indirect_jump_resolvers import X86PeIatResolver
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestIatResolver(unittest.TestCase):
    def test_iat(self):
        p = angr.Project(os.path.join(test_location, "i386", "simple_windows.exe"), auto_load_libs=False)
        cfg = p.analyses.CFGFast(retedges=True)

        strcmp_caller_bb = cfg.model.get_any_node(0x401010)
        assert len(strcmp_caller_bb.successors) == 1

        strcmp = strcmp_caller_bb.successors[0]
        assert strcmp.is_simprocedure
        assert strcmp.simprocedure_name == "strcmp"

        strcmp_successors = strcmp.successors
        assert len(strcmp_successors) == 1

        strcmp_ret_to = strcmp_successors[0]
        assert strcmp_ret_to.addr == 0x40102A

    def test_iat_slot_above_2_31(self):
        base = 0x80400000
        stub_addr = base + 0x20
        # call dword ptr [0x80400010]; ret
        code = bytes.fromhex("ff1510004080c3").ljust(0x10, b"\xcc") + struct.pack("<I", stub_addr)
        code = code.ljust(0x30, b"\xcc")
        for rust in (True, False):
            p = angr.Project(
                io.BytesIO(code),
                auto_load_libs=False,
                main_opts={"backend": "blob", "arch": "x86", "base_addr": base, "entry_point": base},
            )
            p.hook(stub_addr, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
            with mock.patch.object(CFGFast, "_rust_ijr", rust):
                cfg = p.analyses.CFGFast(
                    normalize=True, function_starts=[base], indirect_jump_resolvers=[X86PeIatResolver(p)]
                )
            caller = cfg.model.get_any_node(base)
            assert [(n.addr, n.is_simprocedure) for n in caller.successors] == [(stub_addr, True)], rust
            assert cfg._ijr_stats.get("X86PeIatResolver:resolved", 0) == (1 if rust else 0)


if __name__ == "__main__":
    unittest.main()
