from __future__ import annotations

from unittest.mock import patch

import pytest

import angr
from angr import claripy


def _search(state, addr, byte, length):
    return angr.SIM_PROCEDURES["libc"]["memrchr"]().execute(state, arguments=[addr, byte, length]).ret_expr


def test_concrete_search_avoids_per_byte_loads():
    data = bytes(range(256))
    state = angr.load_shellcode(data, arch="AMD64", load_address=0x1000).factory.blank_state()
    with patch.object(state.memory, "load", wraps=state.memory.load) as load:
        found = _search(state, 0x1000, claripy.BVV(0xFF, 32), len(data))
        assert load.call_count < len(data)
    assert state.solver.eval_one(found) == 0x10FF


def test_symbolic_byte_last_occurrence():
    data = b"\x80\xff\x00abcabc\x80\x00\xffxy"
    addr = 0x2FFD
    state = angr.load_shellcode(data, arch="AMD64", load_address=addr).factory.blank_state()
    c = claripy.BVS("needle", 32)
    found = _search(state, claripy.BVV(addr, 64), c, claripy.BVV(len(data) - 1, 64))
    for value in set(data) | {1}:
        i = data[:-1].rfind(value)
        assert state.solver.eval_one(found, extra_constraints=[c == 0x100 + value]) == (addr + i if i != -1 else 0)


def test_symbolic_length_limits_concrete_buffer():
    state = angr.load_shellcode(b"abcdab", arch="AMD64", load_address=0x1000).factory.blank_state()
    n = claripy.BVS("size", 64)
    state.add_constraints(n <= 6)
    found = _search(state, claripy.BVV(0x1000, 64), claripy.BVV(ord("a"), 32), n)
    assert set(state.solver.eval_upto(found, 4)) == {0, 0x1000, 0x1004}


def test_last_occurrences_across_pages():
    addr = 0x1FFE
    data = b"ab" + b"c" * 4095 + b"ab\0ca"
    state = angr.load_shellcode(data, arch="AMD64", load_address=addr).factory.blank_state()
    needle = claripy.BVS("needle", 32)
    n = len(data) - 1
    found = _search(state, addr, needle, n)
    for value in b"abc\0x":
        offset = data[:n].rfind(value)
        expected = addr + offset if offset >= 0 else 0
        assert state.solver.eval_one(found, extra_constraints=[needle == value]) == expected
        assert state.solver.eval_one(_search(state, addr, claripy.BVV(value, 32), n)) == expected


def test_search_across_wrapping_address():
    state = angr.load_shellcode(b"ca", arch="X86").factory.blank_state()
    addr = claripy.BVV(0xFFFFFFFE, 32)
    state.memory.store(addr, b"ab")
    needle = claripy.BVV(ord("a"), 32)
    assert state.solver.eval_one(_search(state, addr, needle, 2)) == 0xFFFFFFFE
    assert state.solver.eval_one(_search(state, addr, needle, 4)) == 1


def test_search_from_symbolic_address():
    state = angr.load_shellcode(b"aaab", arch="AMD64", load_address=0x1000).factory.blank_state()
    addr = claripy.BVS("addr", 64)
    state.add_constraints(claripy.Or(addr == 0x1000, addr == 0x1002))
    found = _search(state, addr, claripy.BVV(ord("a"), 32), 2)
    assert state.solver.eval_one(found, extra_constraints=[addr == 0x1000]) == 0x1001
    assert state.solver.eval_one(found, extra_constraints=[addr == 0x1002]) == 0x1002


def test_symbolic_tail_after_concrete_match():
    state = angr.load_shellcode(b"abca", arch="AMD64", load_address=0x1FFD).factory.blank_state()
    state.memory.store(0x2000, claripy.BVS("tail", 8))
    found = _search(state, claripy.BVV(0x1FFD, 64), claripy.BVV(ord("a"), 32), 4)
    assert set(state.solver.eval_upto(found, 3)) == {0x1FFD, 0x2000}


def test_concrete_search_boundary_and_permissions():
    state = angr.load_shellcode(b"abca", arch="AMD64", load_address=0x1FFC).factory.blank_state()
    state.options.add(angr.options.STRICT_PAGE_ACCESS)
    needle = claripy.BVV(0x161, 32)
    assert state.solver.eval_one(_search(state, 0x1FFC, needle, 3)) == 0x1FFC
    assert state.solver.eval_one(_search(state, 0x1FFC, needle, 4)) == 0x1FFF
    assert state.solver.eval_one(_search(state, 0x1FFC, claripy.BVV(0, 32), 4)) == 0
    with pytest.raises(angr.errors.SimSegfaultException):
        _search(state, 0x1FFC, needle, 5)


def test_memrchr_read_actions():
    state = angr.load_shellcode(b"abca", arch="AMD64", load_address=0x1000).factory.blank_state()
    state.options.add(angr.options.AUTO_REFS)
    found = _search(state, 0x1000, claripy.BVV(ord("a"), 32), 4)
    assert state.solver.eval_one(found) == 0x1003
    reads = [a.actual_addrs for a in state.history.recent_actions if a.type == "mem" and a.action == "read"]
    assert reads == [[0x1000], [0x1001], [0x1002], [0x1003]]


def test_memrchr_inspection():
    state = angr.load_shellcode(b"abca", arch="AMD64", load_address=0x1000).factory.blank_state()
    reads = []
    state.inspect.b("mem_read", when=angr.BP_AFTER, action=lambda s: reads.append(s.inspect.attrs.mem_read_length))
    found = _search(state, 0x1000, claripy.BVV(ord("a"), 32), 4)
    assert state.solver.eval_one(found) == 0x1003
    assert reads == [1] * 4
