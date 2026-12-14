from __future__ import annotations

import unittest
from unittest.mock import patch

import angr
from angr import claripy
from tests.common import minimal_project


class TestMemoryFind(unittest.TestCase):
    """Search concrete memory without changing the behavior of symbolic or observable reads."""

    def setUp(self):
        self.state = minimal_project("AMD64").factory.blank_state()
        self.addr = 0x200000

    def test_match_over_page_boundary(self):
        memory = self.state.memory
        needle = b"\x00ab"
        memory.store(self.addr, b"." * 4095 + needle * 2 + b"." * 256)
        with patch.object(memory, "load", wraps=memory.load) as load:
            for addr, target in ((self.addr, needle), (claripy.BVV(self.addr, 64), claripy.BVV(needle))):
                result, constraints, indices = memory.find(addr, target, 4096)
                assert result.concrete_value == self.addr + 4095
                assert not constraints
                assert indices == [4095]
            # No need to materialize an AST for every chunk of a concrete page.
            assert load.call_count <= 2

    def test_limit_excludes_lookahead(self):
        memory = self.state.memory
        memory.store(self.addr, b"." * 251 + b"end" + b"." * 128)
        result, constraints, indices = memory.find(self.addr, b"end", 251)
        assert result.concrete_value == 0
        assert len(constraints) == 1 and constraints[0].is_false()
        assert not indices
        assert memory.find(self.addr, b"end", 251, default=42) == (42, [], [])
        result, constraints, indices = memory.find(self.addr, b"end", 252)
        assert result.concrete_value == self.addr + 251
        assert not constraints
        assert indices == [251]

    def test_symbolic_lookahead_after_concrete_prefix(self):
        memory = self.state.memory
        byte = claripy.BVS("byte", 8)
        memory.store(self.addr, b"A" * 255 + b"B?xxxBC" + b"A" * 128)
        memory.store(self.addr + 256, byte)
        addr = claripy.BVV(self.addr, 64)
        result, constraints, indices = memory.find(addr, b"BC", 270, max_symbolic_bytes=1)
        assert indices == [255, 260]
        assert not constraints
        assert self.state.solver.eval_one(result, extra_constraints=[byte == ord("C")]) == self.addr + 255
        assert self.state.solver.eval_one(result, extra_constraints=[byte != ord("C")]) == self.addr + 260

        _, constraints, indices = memory.find(addr, b"BC", 270, max_symbolic_bytes=0)
        assert indices == [255]
        assert self.state.solver.eval_one(byte, extra_constraints=constraints) == ord("C")

    def test_resume_concrete_search_after_symbolic_chunk(self):
        memory = self.state.memory
        byte = claripy.BVS("byte", 8)
        memory.store(self.addr, b"." * 4095 + b"!...")
        memory.store(self.addr + 7, byte)
        with patch.object(memory, "load", wraps=memory.load) as load:
            result, constraints, indices = memory.find(self.addr, b"!", 4096)
            assert load.call_count == 1
        assert indices == [7, 4095]
        assert not constraints
        assert self.state.solver.eval_one(result, extra_constraints=[byte == ord("!")]) == self.addr + 7
        assert self.state.solver.eval_one(result, extra_constraints=[byte != ord("!")]) == self.addr + 4095

    def test_wide_character_indices(self):
        self.state.memory.store(self.addr, b"\x00A\x00B\x00C\x00D\x00E")
        result, _, indices = self.state.memory.find(self.addr, claripy.BVV(b"\x00C"), 5, char_size=2, chunk_size=2)
        assert indices == [2]
        assert result.concrete_value == self.addr + 4

    def test_read_breakpoint(self):
        reads = []

        def on_read(state):
            attrs = state.inspect.attrs
            reads.append((attrs.mem_read_address, attrs.mem_read_length))
            if attrs.mem_read_address == self.addr + 8:
                attrs.mem_read_expr = claripy.BVV(b"..!......")

        self.state.memory.store(self.addr, b"." * 64)
        self.state.inspect.b("mem_read", when=angr.BP_BEFORE, action=on_read)
        result, _, indices = self.state.memory.find(self.addr, b"!", 32, chunk_size=8)
        assert reads == [(self.addr, 9), (self.addr + 8, 9)]
        assert result.concrete_value == self.addr + 10
        assert indices == [10]

    def test_read_actions(self):
        self.state.memory.store(self.addr, b"." * 64)
        self.state.options.add(angr.options.AUTO_REFS)
        self.state.memory.find(self.addr, b"!", 16, chunk_size=8)
        reads = [a.actual_addrs for a in self.state.history.recent_actions if a.type == "mem" and a.action == "read"]
        assert reads == [[self.addr], [self.addr + 8]]

    def test_strict_page_access(self):
        addr = self.addr + 4096 - 256
        self.state.memory.store(addr, b"." * 249 + b"hello..")
        self.state.options.add(angr.options.STRICT_PAGE_ACCESS)
        result, _, indices = self.state.memory.find(addr, b"hello", 256)
        assert result.concrete_value == addr + 249
        assert indices == [249]
        with self.assertRaises(angr.errors.SimSegfaultException):
            self.state.memory.find(addr, b"zz", 256)

    def test_wrapping_address(self):
        self.state.memory.store(0xF8, b"." * 24)
        self.state.memory.store(0, b".!" + b"." * 12)
        result, _, indices = self.state.memory.find(claripy.BVV(0xF8, 8), b"!", 16, chunk_size=4)
        assert len(result) == 8 and result.concrete_value == 1
        assert indices == [9]

    def test_static_find_keeps_character_indices(self):
        state = minimal_project("AMD64").factory.blank_state(mode="static")
        state.memory.store(self.addr, b".AB!.AB!.....")
        _, constraints, indices = state.memory.find(self.addr, claripy.BVV(b"AB"), 8, chunk_size=4)
        assert not constraints
        assert indices == [1]

    def test_nonstandard_reads_keep_their_chunk_order(self):
        memory = self.state.memory
        memory.store(self.addr, b".AB!.AB!.....")
        # A byte search over raw storage cannot model a load with reversed byte order.
        with patch.object(memory, "concrete_load", wraps=memory.concrete_load) as direct:
            result, _, indices = memory.find(self.addr, b"BA", 8, chunk_size=4, endness="Iend_LE")
            assert result.concrete_value == self.addr
            assert indices == [0]
            result, _, indices = memory.find(self.addr, b"AB", 8, chunk_size=4, condition=claripy.true())
            assert result.concrete_value == self.addr + 1
            assert indices == [1]
            self.state.options.add(angr.options.MEMORY_CHUNK_INDIVIDUAL_READS)
            assert memory.find(self.addr, b"AB", 8, chunk_size=4)[2] == [1]
            assert not direct.called

    def test_symbolic_needle(self):
        memory = self.state.memory
        memory.store(self.addr, b"abca....")
        byte = claripy.BVS("needle", 8)
        result, constraints, indices = memory.find(self.addr, byte, 3, chunk_size=4)
        assert indices == [0, 1, 2]
        assert set(self.state.solver.eval_upto(byte, 4, extra_constraints=constraints)) == set(b"abc")
        assert self.state.solver.eval_one(result, extra_constraints=[byte == ord("b")]) == self.addr + 1

    def test_empty_search(self):
        result, constraints, indices = self.state.memory.find(self.addr, b"a", 0, default=13)
        assert (result, constraints, indices) == (13, [], [])
