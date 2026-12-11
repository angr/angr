#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

import unittest

import angr

CF = 1 << 0
OF = 1 << 11

# Each rotate count is masked to 5 bits (6 bits with REX.W), and the masked value is 0 here.
ZERO_COUNT_AMD64 = {
    "rcl r8b, 0x20": b"\x41\xc0\xd0\x20",
    "rcr r8b, 0x20": b"\x41\xc0\xd8\x20",
    "rcl r8w, 0x20": b"\x66\x41\xc1\xd0\x20",
    "rcr r8w, 0x20": b"\x66\x41\xc1\xd8\x20",
    "rcl r8d, 0x80": b"\x41\xc1\xd0\x80",
    "rcr r8d, 0x80": b"\x41\xc1\xd8\x80",
    "rcl r8d, 0x20": b"\x41\xc1\xd0\x20",
    "rcr r8d, 0x20": b"\x41\xc1\xd8\x20",
    "rcl r8, 0x40": b"\x49\xc1\xd0\x40",
    "rcr r8, 0x40": b"\x49\xc1\xd8\x40",
}

ZERO_COUNT_X86 = {
    "rcl al, 0x20": b"\xc0\xd0\x20",
    "rcr al, 0x20": b"\xc0\xd8\x20",
    "rcl ax, 0x20": b"\x66\xc1\xd0\x20",
    "rcr ax, 0x20": b"\x66\xc1\xd8\x20",
    "rcl eax, 0x80": b"\xc1\xd0\x80",
    "rcr eax, 0x80": b"\xc1\xd8\x80",
}


def _step(arch, code, reg, value, flags):
    p = angr.load_shellcode(code, arch)
    state = p.factory.blank_state()
    setattr(state.regs, reg, value)
    state.regs.eflags = flags
    succ = state.step(num_inst=1).successors[0]
    return succ.solver.eval(getattr(succ.regs, reg)), succ.solver.eval(succ.regs.eflags)


class TestRclRcr(unittest.TestCase):
    def _check_zero_count(self, arch, cases, reg, value):
        # The value's MSB is set in every operand size, so a recomputed OF would differ from the incoming one
        for insn, code in cases.items():
            for flags in (OF, CF, OF | CF, 0):
                with self.subTest(insn=insn, flags=hex(flags)):
                    _, flags_out = _step(arch, code, reg, value, flags)
                    assert flags_out & (CF | OF) == flags

    def test_zero_count_keeps_flags_amd64(self):
        self._check_zero_count("amd64", ZERO_COUNT_AMD64, "r8", 0xFFFFFFFFFFFFFFFF)

    def test_zero_count_keeps_flags_x86(self):
        self._check_zero_count("x86", ZERO_COUNT_X86, "eax", 0xFFFFFFFF)

    def test_nonzero_count_updates_flags(self):
        # rcl r8d, 1 with r8d = 0x80000000 and CF = 0: the MSB moves into CF, and OF = CF ^ MSB(result) = 1
        reg_out, flags_out = _step("amd64", b"\x41\xc1\xd0\x01", "r8", 0x80000000, 0)
        assert reg_out == 0
        assert flags_out & (CF | OF) == CF | OF

        # rcl eax, 1 behaves the same on x86
        reg_out, flags_out = _step("x86", b"\xc1\xd0\x01", "eax", 0x80000000, 0)
        assert reg_out == 0
        assert flags_out & (CF | OF) == CF | OF


if __name__ == "__main__":
    unittest.main()
