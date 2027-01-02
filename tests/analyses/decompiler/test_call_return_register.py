#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
"""The register an AIL call statement defines with its result."""

from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import archinfo
import pyvex

from angr import ailment
from angr.analyses import Decompiler
from angr.calling_conventions import SimRegArg, default_cc
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestCallReturnRegister(unittest.TestCase):
    def test_ret_offset_is_the_return_register_of_the_default_calling_convention(self):
        # The lifter, Clinic and FactCollector take the result register of a call from Arch.ret_offset.
        for arch in (
            archinfo.ArchX86(),
            archinfo.ArchAMD64(),
            archinfo.ArchARMEL(),
            archinfo.ArchARMHF(),
            archinfo.ArchAArch64(),
            archinfo.ArchMIPS32(),
            archinfo.ArchMIPS64(),
            archinfo.ArchPPC32(),
            archinfo.ArchPPC64(),
            archinfo.ArchS390X(),
            archinfo.ArchRISCV64(),
        ):
            cc = default_cc(arch.name, platform="Linux")
            assert cc is not None and isinstance(cc.RETURN_VAL, SimRegArg)
            assert arch.ret_offset == arch.registers[cc.RETURN_VAL.reg_name][0], arch.name

    def test_riscv64_call_statement_defines_a0(self):
        arch = archinfo.ArchRISCV64()
        # jal ra, 0x40
        block = ailment.IRSBConverter.convert(pyvex.lift(b"\xef\x00\x00\x04", 0x1000, arch), ailment.Manager())
        call = block.statements[-1]
        assert isinstance(call, ailment.Stmt.SideEffectStatement)
        assert call.ret_expr.reg_offset == arch.registers["a0"][0]

    def test_riscv64_caller_reads_the_call_result(self):
        # sub_40101c loads through the pointer that sub_400c20 returns in a0. angr used to print `sub_400c20();` and
        # then read a0 into a variable that nothing assigned.
        bin_path = os.path.join(test_location, "riscv", "libdevel-leak-perl-Leak.so")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x40101C, include_plt=True)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x40101C], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text
        assert re.search(r"= (?:\([^()]+\))?\*\([^;]*\)sub_400c20\(\);", text) is not None
        assert re.search(r"^\s*sub_400c20\(\);$", text, re.MULTILINE) is None

    def test_riscv64_caller_returns_the_call_result(self):
        # sub_40762e returns the value of qCleanupResources_resursas() in a0
        bin_path = os.path.join(test_location, "riscv", "abgate-libabGateQt.so")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x40762E)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x40762E], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert "return qCleanupResources_resursas();" in dec.codegen.text

    def test_s390x_call_result_is_passed_on(self):
        # main passes the file descriptor that open() returns in r2 to read()
        bin_path = os.path.join(test_location, "s390x", "fauxware")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x400A00, include_plt=True)
        func = cfg.functions["authenticate"]
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert "read(open(" in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
