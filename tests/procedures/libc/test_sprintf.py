#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

__package__ = __package__ or "tests.procedures.libc"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr import claripy
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestSprintf(unittest.TestCase):
    def test_sprintf(self):
        p = angr.Project(
            os.path.join(test_location, "x86_64", "sprintf_test"),
            auto_load_libs=False,
        )
        a = p.factory.simulation_manager().explore(find=0x4005C0)
        state = a.found[0]

        str1 = state.solver.eval(state.memory.load(0x600AD0, 13), cast_to=bytes)
        assert str1 == b"Immediate: 3\n"

        str2 = state.solver.eval(state.memory.load(0x600A70, 7), cast_to=bytes)
        assert str2 == b"Int: 3\n"

        str3 = state.solver.eval(state.memory.load(0x600AB0, 8), cast_to=bytes)
        assert str3 == b"Char: c\n"

        str4 = state.solver.eval(state.memory.load(0x600A50, 14), cast_to=bytes)
        assert str4 == b"Uninit int: 0\n"

        str5 = state.solver.eval(state.memory.load(0x600A90, 24), cast_to=bytes)
        assert str5 == b"Str on stack: A string.\n"

        str6 = state.solver.eval(state.memory.load(0x600A30, 21), cast_to=bytes)
        assert str6 == b"Global str: GLOB_STR\n"

    def _sprintf(self, fmt, value):
        p = angr.load_shellcode(b"\x90", arch="amd64")
        state = p.factory.blank_state()
        fmt_addr, out = 0x200000, 0x300000
        state.memory.store(fmt_addr, fmt + b"\x00")
        sprintf = angr.SIM_PROCEDURES["libc"]["sprintf"]()
        sprintf.execute(state, arguments=[out, fmt_addr, claripy.BVV(value, 64)])
        return state.solver.eval(state.memory.load(out, 32), cast_to=bytes).split(b"\x00")[0]

    def _run_snprintf(self, fmt, size, *values, checked=False):
        p = angr.load_shellcode(b"\x90", arch="amd64")
        state = p.factory.blank_state()
        fmt_addr, out = 0x200000, 0x300000
        state.memory.store(fmt_addr, fmt + b"\x00")
        state.memory.store(out, b"\xff" * 16)
        if state.solver.symbolic(size):
            state.add_constraints(claripy.Or(size == 0, size == 4))
        if checked:
            proc = angr.SIM_PROCEDURES["libc"]["__snprintf_chk"]()
            # maxlen bounds the output; slen describes the destination's capacity.
            args = [out, size, 0, 16, fmt_addr]
        else:
            proc = angr.SIM_PROCEDURES["libc"]["snprintf"]()
            args = [out, size, fmt_addr]
        result = proc.execute(state, arguments=[*args, *(claripy.BVV(value, 64) for value in values)])
        return state, result, out

    def _snprintf(self, fmt, size, *values, checked=False):
        state, result, out = self._run_snprintf(fmt, size, *values, checked=checked)
        return (
            state.solver.eval(state.memory.load(out, 16), cast_to=bytes),
            state.solver.eval(result.ret_expr),
        )

    def test_snprintf_truncates_and_returns_full_length(self):
        out, ret = self._snprintf(b"abcdef", 4)
        assert ret == 6
        assert out[:5] == b"abc\x00\xff"

    def test_snprintf_size_zero_writes_nothing(self):
        out, ret = self._snprintf(b"abc", 0)
        assert ret == 3
        assert out[0] == 0xFF

    def test_snprintf_size_one_only_terminates(self):
        out, ret = self._snprintf(b"abc", 1)
        assert ret == 3
        assert out[:2] == b"\x00\xff"

    def test_snprintf_preserves_format_substitution(self):
        out, ret = self._snprintf(b"%d", 4, 42)
        assert ret == 2
        assert out[:4] == b"42\x00\xff"

    def test_snprintf_chk_bounds_and_varargs(self):
        for size in (0, 1, 4, 7, 9):
            with self.subTest(size=size):
                out, ret = self._snprintf(b"%d-%d", size, 123, 45, checked=True)
                expected = b"123-45"[: max(0, size - 1)] + (b"\x00" if size else b"")
                assert ret == 6
                assert out == expected.ljust(16, b"\xff")

    def test_snprintf_chk_calling_convention(self):
        p = angr.load_shellcode(b"\x90", arch="amd64")
        state = p.factory.blank_state()
        fmt, dst = 0x200000, 0x300000
        state.memory.store(fmt, b"%d-%d\x00")
        state.memory.store(dst, b"\xff" * 16)
        # The second variadic argument is passed on the stack on AMD64.
        state.regs.rdi, state.regs.rsi, state.regs.rdx = dst, 5, 0
        state.regs.rcx, state.regs.r8, state.regs.r9 = 16, fmt, 123
        state.memory.store(state.regs.rsp + 8, claripy.BVV(45, 64), endness=state.arch.memory_endness)
        proc = angr.SIM_LIBRARIES["libc.so.6"][0].get("__snprintf_chk", p.arch)
        succ = p.factory.procedure_engine.process(state, procedure=proc, ret_to=0x1000)
        assert len(succ.flat_successors) == 1
        result = succ.flat_successors[0]
        assert result.solver.eval_one(result.regs.eax) == 6
        assert result.solver.eval_one(result.memory.load(dst, 16), cast_to=bytes) == b"123-\x00" + b"\xff" * 11

    def test_snprintf_empty_format(self):
        for checked in (False, True):
            with self.subTest(checked=checked):
                out, ret = self._snprintf(b"", 4, checked=checked)
                assert ret == 0
                assert out == b"\x00" + b"\xff" * 15

    def test_snprintf_symbolic_size_is_constrained(self):
        for checked in (False, True):
            with self.subTest(checked=checked):
                size = claripy.BVS("size", 64)
                state, result, out = self._run_snprintf(b"abcdef", size, checked=checked)
                sizes = state.solver.eval_upto(size, 2)
                assert len(sizes) == 1
                assert sizes[0] in (0, 4)
                expected = b"abc\x00" if sizes[0] else b""
                assert state.solver.eval(result.ret_expr) == 6
                assert state.solver.eval(state.memory.load(out, 16), cast_to=bytes) == expected.ljust(16, b"\xff")

    def test_sprintf_hex_octal(self):
        # f"{c_val:x}"[2:] used to drop the first two digits (0xff -> "")
        assert self._sprintf(b"%x", 0xFF) == b"ff"
        assert self._sprintf(b"%x", 0xDEAD) == b"dead"
        assert self._sprintf(b"%X", 0xFF) == b"FF"
        assert self._sprintf(b"%08X", 0xAB) == b"000000AB"
        assert self._sprintf(b"%lX", 0xAB) == b"AB"
        assert self._sprintf(b"%o", 0o755) == b"755"

    def test_sprintf_unsigned_conversions(self):
        # unsigned conversions must not be printed as negative numbers
        assert self._sprintf(b"%x", 0xFFFFFFFF) == b"ffffffff"
        assert self._sprintf(b"%x", 0x80000000) == b"80000000"
        assert self._sprintf(b"%hhX", 0xAB) == b"AB"
        assert self._sprintf(b"%u", 0xFFFFFFFF) == b"4294967295"
        assert self._sprintf(b"%o", 0xFFFFFFFF) == b"37777777777"
        assert self._sprintf(b"%d", 0xFFFFFFFF) == b"-1"

    def test_sprintf_pointer(self):
        assert self._sprintf(b"%p", 0x401000) == b"0x401000"
        assert self._sprintf(b"%p", 0xFFFF800000000000) == b"0xffff800000000000"
        assert self._sprintf(b"%p", 0) == b"(nil)"

    def test_sprintf_char_above_0x7f(self):
        assert self._sprintf(b"%c", 0xC1) == b"\xc1"

    def test_sprintf_zero_padded_negative(self):
        assert self._sprintf(b"%05d", 0xFFFFFFFF) == b"-0001"
        assert self._sprintf(b"%05d", 42) == b"00042"

    def test_sprintf_ptrdiff_unsigned(self):
        assert self._sprintf(b"%tu", 0xFFFFFFFFFFFFFFFF) == b"18446744073709551615"
        assert self._sprintf(b"%td", 0xFFFFFFFFFFFFFFFF) == b"-1"


if __name__ == "__main__":
    unittest.main()
