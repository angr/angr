#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
"""Test cases for FunctionManager.function_containing() and FunctionManager.function_addr_containing()."""

from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest import mock

import angr
from angr.codenode import BlockNode
from angr.knowledge_plugins.functions import FunctionManager
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

PUTS_PLT = 0x400510
PUTS_HOOK = 0x700000


def expected_function_addr(fm: FunctionManager, addr: int) -> int | None:
    """
    Find the function that contains an address by checking every block of every function.
    """

    best = None
    for func in fm.values():
        for start in func.block_addrs:
            size = func.get_block_size(start)
            # a block without bytes covers its own address only
            covered = start <= addr < start + size if size else addr == start
            if covered:
                candidate = (start != addr, start, func.addr)
                if best is None or candidate < best:
                    best = candidate
    return None if best is None else best[2]


class TestFunctionContaining(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_path = os.path.join(test_location, "x86_64", "fauxware")

    def _check_against_all_blocks(self, proj: angr.Project):
        fm = proj.kb.functions
        addrs = {-1, 0, 0x10, 2**64, 2**70, PUTS_PLT + 6, PUTS_HOOK + 1}
        for func in fm.values():
            for start in func.block_addrs:
                size = func.get_block_size(start) or 0
                addrs.update((start - 1, start, start + 1, start + size // 2, start + size - 1, start + size))
        for addr in sorted(addrs):
            assert fm.function_addr_containing(addr) == expected_function_addr(fm, addr), hex(addr)

        main = fm["main"]
        assert fm.function_containing(main.addr + 1) is main
        assert fm.function_addr_containing(PUTS_PLT + 2) == PUTS_PLT
        # the tail of a PLT stub does not belong to any function
        assert fm.function_addr_containing(PUTS_PLT + 6) is None
        # a hooked function does not have bytes, so only its start address resolves to it
        assert proj.is_hooked(PUTS_HOOK)
        assert fm.function_addr_containing(PUTS_HOOK) == PUTS_HOOK
        assert fm.function_addr_containing(PUTS_HOOK + 1) is None
        for addr in (-1, 0, 2**64, 2**70, "main", None, 1.5):
            assert fm.function_addr_containing(addr) is None  # type: ignore[arg-type]
            assert fm.function_containing(addr) is None  # type: ignore[arg-type]

    def test_all_blocks(self):
        for normalize in (True, False):
            proj = angr.Project(self.bin_path, auto_load_libs=False)
            proj.analyses.CFGFast(normalize=normalize)
            self._check_against_all_blocks(proj)

            # without a CFG, the function manager scans the blocks of all functions
            proj.kb.cfgs.cfgs.clear()
            self._check_against_all_blocks(proj)

    def test_overlapping_blocks(self):
        proj = angr.load_shellcode(b"\x90" * 0x20, "AMD64", load_address=0x1000)
        fm = proj.kb.functions
        fm.function(addr=0x1000, create=True).register_node(True, BlockNode(0x1000, 0x20, bytestr=b"\x90" * 0x20))
        fm.function(addr=0x1010, create=True).register_node(True, BlockNode(0x1010, 0x10, bytestr=b"\x90" * 0x10))

        assert fm.function_addr_containing(0x1000) == 0x1000
        # we prefer the block that starts at the address
        assert fm.function_addr_containing(0x1010) == 0x1010
        # then the block with the lowest start address
        assert fm.function_addr_containing(0x1018) == 0x1000
        assert fm.function_addr_containing(0x1020) is None

    def test_thumb_block(self):
        proj = angr.load_shellcode(b"\x00\xbf" * 4, "ARMCortexM", load_address=0x1000)
        fm = proj.kb.functions
        fm.function(addr=0x1001, create=True).register_node(True, BlockNode(0x1001, 8, bytestr=b"\x00\xbf" * 4))

        for addr in (0x1000, 0x1001, 0x1002, 0x1007):
            assert fm.function_addr_containing(addr) == 0x1001, hex(addr)
        assert fm.function_addr_containing(0xFFF) is None
        assert fm.function_addr_containing(0x1008) is None

    def test_spilled_functions_are_not_loaded(self):
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        fm = proj.kb.functions
        block_owners = [(block_addr, func.addr) for func in fm.values() for block_addr in func.block_addrs]

        fm.cache_limit = 3
        assert fm.spilled_function_count > 0
        function_map = fm._function_map
        with mock.patch.object(
            function_map, "_load_from_lmdb_core", wraps=function_map._load_from_lmdb_core
        ) as load_from_lmdb:
            for block_addr, func_addr in block_owners:
                assert fm.function_addr_containing(block_addr) == func_addr
            assert load_from_lmdb.call_count == 0

            cached = fm.cached_function_count
            for block_addr, func_addr in block_owners:
                func = fm.function_containing(block_addr, meta_only=True)
                assert func is not None and func.addr == func_addr
            assert load_from_lmdb.call_count > 0
            assert fm.cached_function_count == cached


if __name__ == "__main__":
    unittest.main()
