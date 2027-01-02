#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.libc"  # pylint:disable=redefined-builtin

import unittest
from unittest.mock import patch

from cle.backends.externs.simdata.io_file import io_file_data_for_arch

import angr
from angr import SIM_LIBRARIES, claripy

BUF = 0x200000
DST = 0x300000
FILE_PTR = 0x220000
PTR_SLOTS = 0x230000
RET_ADDR = 0x1000


class TestLibcExtras(unittest.TestCase):
    """
    stpncpy, memrchr, rawmemchr, strchrnul, asprintf, getline and getdelim. Each test calls the procedure through
    the libc library with arguments in the AMD64 argument registers.
    """

    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", arch="amd64")

    def _call(self, name, *args, state=None):
        if state is None:
            state = self.proj.factory.blank_state()
        for reg, val in zip(("rdi", "rsi", "rdx", "rcx", "r8", "r9"), args):
            setattr(state.regs, reg, val)
        proc = SIM_LIBRARIES["libc.so.6"][0].get(name, self.proj.arch)
        assert not proc.is_stub, f"{name} is not implemented"
        succ = self.proj.factory.procedure_engine.process(state, procedure=proc, ret_to=RET_ADDR)
        assert len(succ.flat_successors) == 1
        return succ.flat_successors[0]

    @staticmethod
    def _ret(state, bits=64):
        ret = state.regs.rax[bits - 1 : 0]
        assert state.solver.unique(ret)
        return state.solver.eval(ret)

    @staticmethod
    def _bytes(state, addr, size):
        return state.solver.eval(state.memory.load(addr, size), cast_to=bytes)

    def _load_ptr(self, state, addr):
        return state.solver.eval(state.memory.load(addr, 8, endness=self.proj.arch.memory_endness))

    #
    # stpncpy
    #

    def test_stpncpy_pads_and_returns_nul_ptr(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"hi\x00")
        state.memory.store(DST, b"XXXXXXXXX")
        st = self._call("stpncpy", DST, BUF, 8, state=state)
        assert self._bytes(st, DST, 9) == b"hi" + b"\x00" * 6 + b"X"
        assert self._ret(st) == DST + 2

    def test_stpncpy_pads_large_window(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"hi\x00")
        state.memory.store(DST, b"Z" * 101)
        st = self._call("stpncpy", DST, BUF, 100, state=state)
        assert self._bytes(st, DST, 101) == b"hi" + b"\x00" * 98 + b"Z"
        assert self._ret(st) == DST + 2

    def test_stpncpy_truncates_and_returns_dst_plus_n(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"hello\x00")
        state.memory.store(DST, b"XXXX")
        st = self._call("stpncpy", DST, BUF, 3, state=state)
        assert self._bytes(st, DST, 4) == b"helX"
        assert self._ret(st) == DST + 3

    #
    # strnlen
    #

    def test_strnlen_stops_at_n(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"hello\x00")
        st = self._call("strnlen", BUF, 3, state=state)
        assert self._ret(st) == 3

    def test_strnlen_zero_length(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"hello\x00")
        st = self._call("strnlen", BUF, 0, state=state)
        assert self._ret(st) == 0

    def test_strnlen_shorter_string(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"hi\x00")
        st = self._call("strnlen", BUF, 8, state=state)
        assert self._ret(st) == 2

    #
    # strndup
    #

    def test_strndup_nul_terminates_copy(self):
        for n in (5, 10):
            state = self.proj.factory.blank_state()
            state.memory.store(BUF, b"hello\x00")
            st = self._call("strndup", BUF, n, state=state)
            new_s = self._ret(st)
            terminator = st.memory.load(new_s + 5, 1)
            assert st.solver.unique(terminator), f"strndup(s, {n}) leaves the terminator unconstrained"
            assert self._bytes(st, new_s, 6) == b"hello\x00"

    #
    # memrchr / rawmemchr / strchrnul
    #

    def test_memrchr_returns_last_match(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"AXcX")
        st = self._call("memrchr", BUF, ord("X"), 4, state=state)
        assert self._ret(st) == BUF + 3

    def test_memrchr_ignores_bytes_past_n(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"AXcX")
        st = self._call("memrchr", BUF, ord("X"), 3, state=state)
        assert self._ret(st) == BUF + 1

    def test_memrchr_not_found_and_zero_length(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"abcd")
        assert self._ret(self._call("memrchr", BUF, ord("X"), 4, state=state.copy())) == 0
        assert self._ret(self._call("memrchr", BUF, ord("a"), 0, state=state.copy())) == 0

    def test_memrchr_symbolic_byte(self):
        state = self.proj.factory.blank_state()
        sym = claripy.BVS("b", 8)
        state.memory.store(BUF, b"AXc")
        state.memory.store(BUF + 3, sym)
        state.solver.add(sym == ord("X"))
        st = self._call("memrchr", BUF, ord("X"), 4, state=state)
        assert self._ret(st) == BUF + 3

    def test_rawmemchr(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"ABXCD")
        st = self._call("rawmemchr", BUF, ord("X"), state=state)
        assert self._ret(st) == BUF + 2

    def test_rawmemchr_far_match(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"A" * 100 + b"X\x00")
        st = self._call("rawmemchr", BUF, ord("X"), state=state)
        assert self._ret(st) == BUF + 100

    def test_rawmemchr_nul_finds_end_of_string(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"A" * 100 + b"\x00")
        st = self._call("rawmemchr", BUF, 0, state=state)
        assert self._ret(st) == BUF + 100

    def test_strchrnul_found(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"abXd\x00")
        st = self._call("strchrnul", BUF, ord("X"), state=state)
        assert self._ret(st) == BUF + 2

    def test_strchrnul_not_found_returns_nul_ptr(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"ab\x00")
        st = self._call("strchrnul", BUF, ord("X"), state=state)
        # strchr would return NULL here; strchrnul points at the terminator
        assert self._ret(st) == BUF + 2

    def test_strchrnul_symbolic_terminator(self):
        # "a\0Xd": the 'X' after the terminator is not in the string
        state = self.proj.factory.blank_state()
        sym = claripy.BVS("s", 4 * 8)
        state.memory.store(BUF, sym)
        state.memory.store(BUF + 4, b"\x00")
        st = self._call("strchrnul", BUF, ord("X"), state=state)
        assert st.solver.satisfiable(extra_constraints=[sym == claripy.BVV(b"a\x00Xd")])
        assert st.solver.eval_one(st.regs.rax, extra_constraints=[sym == claripy.BVV(b"a\x00Xd")]) == BUF + 1

    #
    # asprintf
    #

    def test_asprintf(self):
        state = self.proj.factory.blank_state()
        state.memory.store(BUF, b"n=%d\x00")
        st = self._call("asprintf", PTR_SLOTS, BUF, 42, state=state)
        assert self._ret(st, bits=32) == 4
        buf = self._load_ptr(st, PTR_SLOTS)
        assert buf != 0
        assert self._bytes(st, buf, 5) == b"n=42\x00"

    #
    # getline / getdelim
    #

    def _stdin_state(self, content):
        stdin = angr.SimFileStream(name="stdin", content=content, has_end=True)
        state = self.proj.factory.blank_state(stdin=stdin)
        fd_offset = io_file_data_for_arch(state.arch)["fd"]
        state.mem[FILE_PTR + fd_offset :].int = 0
        # *lineptr = NULL, *n = 0: let the procedure allocate the buffer
        state.memory.store(PTR_SLOTS, claripy.BVV(0, 128))
        return state

    def test_getline(self):
        state = self._stdin_state(b"ab\ncd\n")
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        assert self._ret(st) == 3
        line = self._load_ptr(st, PTR_SLOTS)
        assert self._bytes(st, line, 4) == b"ab\n\x00"

    def test_getdelim(self):
        state = self._stdin_state(b"ab;cd")
        st = self._call("getdelim", PTR_SLOTS, PTR_SLOTS + 8, ord(";"), FILE_PTR, state=state)
        assert self._ret(st) == 3
        line = self._load_ptr(st, PTR_SLOTS)
        assert self._bytes(st, line, 4) == b"ab;\x00"

    def test_getdelim_exact_capacity(self):
        state = self._stdin_state(b"x" * 119 + b"\xffnext")
        st = self._call("getdelim", PTR_SLOTS, PTR_SLOTS + 8, 255, FILE_PTR, state=state)
        assert self._ret(st) == 120
        assert self._load_ptr(st, PTR_SLOTS + 8) == 241
        line = self._load_ptr(st, PTR_SLOTS)
        assert self._bytes(st, line, 121) == b"x" * 119 + b"\xff\0"
        assert st.solver.eval_one(st.posix.stdin.pos) == 120

    def test_fgets_batched_reads(self):
        state = self._stdin_state(b"x" * 4096 + b"z\ntrailing")
        reads = []
        original = angr.SimFileStream.read

        def record_read(stream, pos, size, **kwargs):
            reads.append(size)
            return original(stream, pos, size, **kwargs)

        with patch.object(angr.SimFileStream, "read", record_read):
            st = self._call("fgets", DST, 8192, FILE_PTR, state=state)
        assert reads == [4096, 2]
        assert self._bytes(st, DST, 4099) == b"x" * 4096 + b"z\n\0"
        assert st.solver.eval_one(st.posix.stdin.pos) == 4098

    def test_gets_limit_and_newline(self):
        state = self._stdin_state(b"abcdef\nnext")
        state.libc.max_gets_size = 5
        st = self._call("gets", DST, state=state)
        assert self._ret(st) == DST
        assert self._bytes(st, DST, 5) == b"abcd\0"
        st = self._call("gets", DST, state=st)
        assert self._bytes(st, DST, 4) == b"ef\n\0"
        assert st.solver.eval_one(st.posix.stdin.pos) == 7

    def test_fgets_at_file_offset(self):
        # The descriptor tracks the position when reading from a regular file.
        stdin = angr.SimFile(name="stdin", content=b"skip\0first\nsecond\n", has_end=True)
        state = self.proj.factory.blank_state(stdin=stdin)
        state.mem[FILE_PTR + io_file_data_for_arch(state.arch)["fd"] :].int = 0
        fd = state.posix.get_fd(0)
        assert fd is not None
        fd.read_data(5)
        st = self._call("fgets", DST, 64, FILE_PTR, state=state)
        assert self._bytes(st, DST, 7) == b"first\n\0"
        fd = st.posix.get_fd(0)
        assert fd is not None
        assert st.solver.eval_one(fd.read_pos) == 11

    def test_fgets_limit_and_eof(self):
        state = self._stdin_state(b"ab\x00cd\nef")
        st = self._call("fgets", DST, 4, FILE_PTR, state=state)
        assert self._bytes(st, DST, 4) == b"ab\x00\x00"
        assert st.solver.eval_one(st.posix.stdin.pos) == 3
        st = self._call("fgets", DST, 8, FILE_PTR, state=st)
        assert self._bytes(st, DST, 4) == b"cd\n\x00"
        st = self._call("fgets", DST, 8, FILE_PTR, state=st)
        assert self._bytes(st, DST, 3) == b"ef\x00"
        assert st.solver.eval_one(st.posix.stdin.pos) == 8

    def test_getline_mostly_concrete_file(self):
        state = self._stdin_state(b"abc?def\nmore")
        byte = claripy.BVS("byte", 8)
        state.posix.stdin.store(3, byte)
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        line = self._load_ptr(st, PTR_SLOTS)
        assert self._ret(st) == 8
        assert st.memory.load(line + 3, 1) is byte
        assert self._bytes(st, line + 4, 5) == b"def\n\0"
        assert st.solver.eval_one(st.posix.stdin.pos) == 8

    def test_fgets_write_breakpoint(self):
        state = self._stdin_state(b"abc\nmore")
        writes = []

        def record_write(st):
            writes.append((st.solver.eval_one(st.inspect.attrs.mem_write_address), st.posix.stdin.pos.concrete_value))

        state.inspect.b("mem_write", when=angr.BP_BEFORE, action=record_write)
        self._call("fgets", DST, 10, FILE_PTR, state=state)
        assert writes == [(DST, 1), (DST + 1, 2), (DST + 2, 3), (DST + 3, 4), (DST + 4, 4)]

    def test_fgets_reverse_hash_mapping(self):
        state = self._stdin_state(b"aba\nnext")
        state.options.add(angr.options.REVERSE_MEMORY_HASH_MAP)
        st = self._call("fgets", DST, 10, FILE_PTR, state=state)
        assert set(st.memory.addrs_for_hash(claripy.BVV(b"a").hash())) == {DST, DST + 2}

    def test_fgets_fault_keeps_read_position(self):
        state = self._stdin_state(b"abcdef\n")
        addr = DST + 4094
        state.memory.store(addr, b"..")
        state.options.add(angr.options.STRICT_PAGE_ACCESS)
        proc = angr.SIM_PROCEDURES["libc"]["fgets"]()
        with self.assertRaises(angr.errors.SimSegfaultException):
            proc.execute(state, arguments=[claripy.BVV(addr, 64), claripy.BVV(8, 32), claripy.BVV(FILE_PTR, 64)])
        assert self._bytes(state, addr, 2) == b"ab"
        # The third byte was read before the store faulted.
        assert state.solver.eval_one(state.posix.stdin.pos) == 3

    def test_fgets_symbolic_destination(self):
        state = self._stdin_state(b"abc\nnext")
        addr = claripy.BVS("dst", state.arch.bits)
        state.add_constraints(addr == DST)
        proc = angr.SIM_PROCEDURES["libc"]["fgets"]()
        proc.execute(state, arguments=[addr, claripy.BVV(8, 32), claripy.BVV(FILE_PTR, 64)])
        assert self._bytes(state, DST, 5) == b"abc\n\0"
        assert state.solver.eval_one(state.posix.stdin.pos) == 4

    def test_fgets_negative_destination(self):
        # A failed store should consume only the byte that would have been stored.
        state = self._stdin_state(b"abc\nnext")
        proc = angr.SIM_PROCEDURES["libc"]["fgets"]()
        with self.assertRaises(ValueError):
            proc.execute(state, arguments=[-1, claripy.BVV(8, 32), claripy.BVV(FILE_PTR, 64)])
        assert state.solver.eval_one(state.posix.stdin.pos) == 1

    def test_fgets_narrow_destination(self):
        state = self._stdin_state(b"abc\nnext")
        proc = angr.SIM_PROCEDURES["libc"]["fgets"]()
        proc.execute(state, arguments=[claripy.BVV(0xFE, 8), claripy.BVV(8, 32), claripy.BVV(FILE_PTR, 64)])
        assert self._bytes(state, 0xFE, 2) == b"ab"
        assert self._bytes(state, 0, 3) == b"c\n\0"

    def test_getline_symbolic_input(self):
        state = self._stdin_state(claripy.BVS("line", 8 * 8))
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        ret = st.regs.rax
        line = self._load_ptr(st, PTR_SLOTS)
        assert line != 0
        # the buffer holds the line plus its NUL terminator
        n = st.memory.load(PTR_SLOTS + 8, 8, endness=self.proj.arch.memory_endness)
        assert st.solver.is_true(n == ret + 1)
        assert st.solver.satisfiable(extra_constraints=[st.memory.load(line, 2) == b"ab"])

    def test_getline_caller_buffer(self):
        state = self._stdin_state(b"ab\ncd\n")
        old_buf = 0x240000
        state.memory.store(old_buf, b"Q" * 16)
        state.memory.store(PTR_SLOTS, claripy.BVV(old_buf, 64), endness=self.proj.arch.memory_endness)
        state.memory.store(PTR_SLOTS + 8, claripy.BVV(16, 64), endness=self.proj.arch.memory_endness)
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        assert self._ret(st) == 3
        line = self._load_ptr(st, PTR_SLOTS)
        # the caller's buffer is big enough, so it is reused as is
        assert line == old_buf
        assert self._bytes(st, line, 4) == b"ab\n\x00"
        assert self._bytes(st, line + 4, 12) == b"Q" * 12
        assert self._load_ptr(st, PTR_SLOTS + 8) == 16

    def test_getline_grows_small_caller_buffer(self):
        state = self._stdin_state(b"abcdef\n")
        old_buf = 0x240000
        state.memory.store(old_buf, b"QQ")
        state.memory.store(PTR_SLOTS, claripy.BVV(old_buf, 64), endness=self.proj.arch.memory_endness)
        state.memory.store(PTR_SLOTS + 8, claripy.BVV(2, 64), endness=self.proj.arch.memory_endness)
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        assert self._ret(st) == 7
        line = self._load_ptr(st, PTR_SLOTS)
        assert line != old_buf
        assert self._bytes(st, line, 8) == b"abcdef\n\x00"
        # *n is the capacity of the grown buffer, not the line length
        assert self._load_ptr(st, PTR_SLOTS + 8) >= 8

    def test_getline_symbolic_long_line(self):
        # with a symbolic input length, the allocation must not pin the line length
        size = claripy.BVS("size", 64)
        stdin = angr.SimFileStream(name="stdin", content=claripy.BVS("line", 200 * 8), size=size, has_end=True)
        state = self.proj.factory.blank_state(stdin=stdin)
        state.solver.add(claripy.ULE(size, 200))
        fd_offset = io_file_data_for_arch(state.arch)["fd"]
        state.mem[FILE_PTR + fd_offset :].int = 0
        state.memory.store(PTR_SLOTS, claripy.BVV(0, 128))
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        assert st.solver.satisfiable(extra_constraints=[st.regs.rax == 200])

    def test_getline_symbolic_reuses_large_caller_buffer(self):
        state = self._stdin_state(claripy.BVS("line", 8 * 8))
        old_buf = 0x240000
        state.memory.store(PTR_SLOTS, claripy.BVV(old_buf, 64), endness=self.proj.arch.memory_endness)
        state.memory.store(PTR_SLOTS + 8, claripy.BVV(2048, 64), endness=self.proj.arch.memory_endness)
        st = self._call("getline", PTR_SLOTS, PTR_SLOTS + 8, FILE_PTR, state=state)
        assert self._load_ptr(st, PTR_SLOTS) == old_buf
        assert self._load_ptr(st, PTR_SLOTS + 8) == 2048

    def test_getdelim_compares_delimiter_as_unsigned_char(self):
        # getdelim(..., -1, ...) stops at byte 0xff, as glibc compares against (unsigned char)delim
        state = self._stdin_state(b"ab\xffcd")
        st = self._call("getdelim", PTR_SLOTS, PTR_SLOTS + 8, 0xFFFFFFFFFFFFFFFF, FILE_PTR, state=state)
        assert self._ret(st) == 3
        line = self._load_ptr(st, PTR_SLOTS)
        assert self._bytes(st, line, 4) == b"ab\xff\x00"

    def test_getdelim_both_names_hooked(self):
        # The public name is getdelim; glibc also exports __getdelim.
        libc = SIM_LIBRARIES["libc.so.6"][0]
        assert libc.has_implementation("getdelim")
        assert libc.has_implementation("__getdelim")


if __name__ == "__main__":
    unittest.main()
