#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.linux_kernel"  # pylint:disable=redefined-builtin

import unittest

import archinfo

import angr
from angr.calling_conventions import SimCCN32LinuxSyscall, SimCCO32LinuxSyscall, SimRegArg
from angr.procedures.definitions import SIM_LIBRARIES


class TestSyscallCC(unittest.TestCase):
    def test_mips_default_syscall_ccs(self):
        default_ccs = SIM_LIBRARIES["linux"][0].default_ccs
        assert default_ccs["MIPS32"] is SimCCO32LinuxSyscall
        assert default_ccs["MIPSN32"] is SimCCN32LinuxSyscall

    def test_mips32_six_argument_syscall(self):
        # li $v0, 4238 (futex); syscall; jr $ra; nop
        code = bytes.fromhex("2402108e0000000c03e0000800000000")
        proj = angr.load_shellcode(code, archinfo.ArchMIPS32(archinfo.Endness.BE), simos="linux", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000])
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, kb=cfg.kb, workers=0)

        futex = cfg.kb.functions["futex"]
        assert isinstance(futex.calling_convention, SimCCO32LinuxSyscall)
        assert futex.prototype is not None and len(futex.prototype.args) == 6
        for loc in futex.calling_convention.arg_locs(futex.prototype):
            if isinstance(loc, SimRegArg):
                assert loc.reg_name in proj.arch.registers


if __name__ == "__main__":
    unittest.main()
