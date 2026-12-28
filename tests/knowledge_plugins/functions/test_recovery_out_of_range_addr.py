#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import networkx

import angr
from angr.codenode import BlockNode
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.functions.function_manager import FunctionManager
from angr.knowledge_plugins.functions.recovery import RecoveryFunctionManager
from tests.common import bin_location

FIRST, LAST = 0x400000, 0x400100
# 2**63 fits in a u64, so it is an ordinary unknown address
UNKNOWN = 2**63
OUT_OF_RANGE = (-8, 2**64)


class TestOutOfRangeAddr(unittest.TestCase):
    """
    An address that does not fit in a u64 is an unknown address to the function managers.
    """

    @classmethod
    def setUpClass(cls):
        cls.proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "fauxware"), auto_load_libs=False)

    def _recovery_manager(self) -> RecoveryFunctionManager:
        fm = RecoveryFunctionManager(self.proj.kb)
        fm.function(addr=FIRST, create=True)
        fm.function(addr=LAST, create=True)
        fm.callgraph.add_edge(FIRST, LAST)
        return fm

    def _plain_manager(self) -> FunctionManager:
        fm = FunctionManager(self.proj.kb)
        fm.function(addr=FIRST, create=True)
        fm.function(addr=LAST, create=True)
        return fm

    def _check_lookups(self, fm: FunctionManager):
        for addr in (*OUT_OF_RANGE, UNKNOWN):
            with self.assertRaises(KeyError):
                fm.get_by_addr(addr, meta_only=True)
            with self.assertRaises(KeyError):
                fm[addr]  # pylint:disable=pointless-statement
            assert addr not in fm
            assert not fm.contains_addr(addr)
            assert fm.get(addr) is None
            assert fm.function(addr=addr) is None
            assert addr not in fm.callgraph
            assert not fm.callgraph.has_edge(addr, FIRST)
            with self.assertRaises(networkx.NetworkXError):
                fm.callgraph.successors(addr)
            assert fm.get_func_name(addr) is None
            assert fm.get_func_block_count(addr) is None
            assert fm.get_func_size(addr) is None
            assert not fm.is_func_nonreturning(addr)
            assert not fm.is_syscall_cached(addr)
            assert not fm.is_plt_cached(addr)

    def _check_floor_ceiling(self, fm: FunctionManager):
        assert fm.floor_addr(-8) is None
        assert fm.floor_func(-8) is None
        assert fm.ceiling_addr(-8) == FIRST
        first = fm.ceiling_func(-8)
        assert first is not None and first.addr == FIRST
        for addr in (UNKNOWN, 2**64):
            assert fm.floor_addr(addr) == LAST
            last = fm.floor_func(addr)
            assert last is not None and last.addr == LAST
            assert fm.ceiling_addr(addr) is None
            assert fm.ceiling_func(addr) is None
        function_map = fm._function_map
        assert list(function_map.irange(minimum=-8)) == [FIRST, LAST]
        assert list(function_map.irange(maximum=2**64)) == [FIRST, LAST]
        assert not list(function_map.irange(maximum=-8))
        assert not list(function_map.irange(minimum=2**64))

    def test_recovery_manager_lookups(self):
        self._check_lookups(self._recovery_manager())

    def test_recovery_manager_floor_ceiling(self):
        self._check_floor_ceiling(self._recovery_manager())

    def _check_create(self, fm: FunctionManager):
        for addr in OUT_OF_RANGE:
            with self.assertRaises(ValueError):
                fm.function(addr=addr, create=True)
            with self.assertRaises(ValueError):
                fm._function_map[addr]  # pylint:disable=pointless-statement
            assert addr not in fm
        assert len(fm) == 2

    def test_recovery_manager_create(self):
        self._check_create(self._recovery_manager())

    def test_plain_manager_create(self):
        self._check_create(self._plain_manager())

    def test_plain_manager_lookups(self):
        self._check_lookups(self._plain_manager())

    def test_plain_manager_floor_ceiling(self):
        self._check_floor_ceiling(self._plain_manager())

    def _check_block_lookups(self, func: Function):
        for addr in (*OUT_OF_RANGE, UNKNOWN):
            assert func.get_node(addr) is None
            assert func.get_block_size(addr) is None
            assert func.get_call_target(addr) is None
            assert func.get_call_return(addr) is None
            assert addr not in func
            node = BlockNode(addr, 1)
            assert not func.has_node(node)
            assert func.local_successors(node) == []
            with self.assertRaises(networkx.NetworkXError):
                func.transition_out_edges(node)
            # no bytes are mapped at the address
            with self.assertRaises(angr.errors.SimEngineError):
                func.get_block(addr)

    def test_recovery_function_block_lookups(self):
        self._check_block_lookups(self._recovery_manager().get_by_addr(FIRST))

    def test_plain_function_block_lookups(self):
        self._check_block_lookups(self._plain_manager().get_by_addr(FIRST))

    def test_disassembly_operand_during_recovery(self):
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "fauxware"), auto_load_libs=False)
        proj.kb.functions = self._recovery_manager()
        # mov rax, qword ptr [rbp - 8]
        disasm = proj.analyses.Disassembly(ranges=[(FIRST, FIRST + 4)], block_bytes=bytes.fromhex("488b45f8"))
        rendered = disasm.render(show_bytes=False, ascii_only=True)
        assert "[rbp-0x8]" in rendered.replace(" ", ""), rendered


if __name__ == "__main__":
    unittest.main()
