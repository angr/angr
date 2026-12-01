#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.unpacker"  # pylint:disable=redefined-builtin

import os
import time
import unittest

import pefile

import angr
from angr.analyses.unpacker import GenericUnpacker, VMProtectUnpacker
from angr.analyses.unpacker.emulation import StopReason
from angr.analyses.unpacker.emulation.icicle_environment import IcicleWindowsEmulator
from angr.analyses.unpacker.generic_unpacker import Engine, GenericUnpackerCore
from angr.analyses.unpacker.protected_unpackers import vmprotect_original_sections
from tests.common import bin_location

from .samples import IMAGE_BASE, sample, sample_path
from .test_vmprotect_static import not_packed_code

TEXT_RVA, STUB_RVA = 0x1000, 0x3000
OEP_RVA = TEXT_RVA + 0x800
XOR_KEY = 0x5A
ENGINES: tuple[Engine, ...] = ("unicorn", "icicle")


def xor_packed_code(name: str) -> bytes:
    """
    This function returns the code that the XOR-packed sample holds encrypted in the .text section.
    """
    return bytes(b ^ XOR_KEY for b in pefile.PE(data=sample(name)).sections[0].get_data()[:0x1000])


class TestGenericUnpacker(unittest.TestCase):
    def test_xor_packed(self):
        # .text is XOR-encrypted on disk. The entry stub decrypts .text in place and jumps to the OEP.
        self._check("xor_packed.exe")

    def test_xor_packed_with_seh(self):
        # The entry stub first faults on purpose. The SEH handler of the entry stub skips the faulting instruction.
        self._check("xor_packed_seh.exe")

    def _check(self, name: str):
        code = xor_packed_code(name)
        proj = angr.Project(sample_path(name), auto_load_libs=False)
        for engine in ENGINES:
            unpacker = proj.analyses.GenericUnpacker(timeout=30, settle_timeout=5, engine=engine)

            assert unpacker.oep == IMAGE_BASE + OEP_RVA
            assert len(unpacker.layers) == 1
            assert unpacker.stop is not None
            assert unpacker.stop.reason is StopReason.RETURNED
            assert unpacker.unpacked is not None
            pe = pefile.PE(data=unpacker.unpacked)
            assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == OEP_RVA
            assert pe.sections[0].get_data()[: len(code)] == code

    def test_entry_point_in_packed_section(self):
        # The entry stub is inside the packed .text. The loader decrypts .text, restores the original entry code,
        # calls an API and jumps back to the entry point.
        name = "xor_packed_entry_in_text.exe"
        cell = IMAGE_BASE + STUB_RVA + 0x100
        oep = IMAGE_BASE + OEP_RVA
        assert vmprotect_original_sections(sample(name)) == {0}
        for engine in ENGINES:
            core = GenericUnpackerCore(sample_path(name), {0}, engine=engine)
            api = core.emu.resolve_export(core.emu.load_module("kernel32.dll"), "GetTickCount")
            assert api is not None
            core.emu.write_u32(cell, api)
            core.run(timeout=30, settle_timeout=0)
            assert [layer.oep for layer in core.layers] == [oep]

    def test_snapshot_without_transfer(self):
        # The entry stub decrypts .text but returns instead of jumping to the OEP.
        name = "xor_packed_no_transfer.exe"
        code = xor_packed_code(name)
        proj = angr.Project(sample_path(name), auto_load_libs=False)
        for engine in ENGINES:
            unpacker = proj.analyses.GenericUnpacker(timeout=30, engine=engine)
            assert unpacker.oep is None
            assert unpacker.unpacked is not None
            pe = pefile.PE(data=unpacker.unpacked)
            assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == STUB_RVA
            assert pe.sections[0].get_data()[: len(code)] == code


class TestLayerBelowEntryStackLevel(unittest.TestCase):
    """
    The samples whose packed .text is first entered with more on the stack than at the process entry.
    """

    HELPER = IMAGE_BASE + TEXT_RVA + 0x900
    OEP = IMAGE_BASE + OEP_RVA

    def _run(
        self, name: str, engine: Engine, settle_timeout: float, return_timeout: float = 20.0
    ) -> GenericUnpackerCore:
        core = GenericUnpackerCore(sample_path(name), engine=engine)
        core.run(timeout=30, settle_timeout=settle_timeout, return_timeout=return_timeout)
        return core

    def test_helper_call_then_jump_to_oep(self):
        # The entry stub decrypts .text, calls a helper function of .text and then jumps to the OEP.
        name = "xor_packed_helper_then_entry.exe"
        code = xor_packed_code(name)
        for engine in ENGINES:
            # we find the OEP without any time to settle because the entry stub called the first layer
            core = self._run(name, engine, settle_timeout=0)
            assert [layer.oep for layer in core.layers] == [self.HELPER, self.OEP]
            assert core.stop is not None
            assert core.stop.reason is StopReason.EXEC_TRAP
            final = core.final_layer
            assert final is not None
            assert final.oep == self.OEP
            pe = pefile.PE(data=final.rebuild(IMAGE_BASE))
            assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == OEP_RVA
            assert pe.sections[0].get_data()[: len(code)] == code

    def test_helper_calls_only(self):
        # The entry stub calls two helper functions of .text and returns. The second call starts with less on the
        # stack than the first call, and nothing jumps to the OEP.
        for engine in ENGINES:
            core = self._run("xor_packed_helper_then_return.exe", engine, settle_timeout=5)
            assert [layer.oep for layer in core.layers] == [self.HELPER]
            assert core.stop is not None
            assert core.stop.reason is StopReason.RETURNED

    def test_helper_calls_another_packed_section(self):
        # The entry stub calls a helper function of the second packed section and returns. The helper function calls
        # a function of .text.
        name = "xor_packed_helper_calls_other_section.exe"
        helper = IMAGE_BASE + 0x2900
        for engine in ENGINES:
            # after the time to settle, a layer must start at the stack level of the entry point
            core = self._run(name, engine, settle_timeout=0)
            assert [layer.oep for layer in core.layers] == [helper]
            assert core.stop is not None
            assert core.stop.reason is StopReason.RETURNED
            # within the time to settle, the first jump into each packed section is a layer
            core = self._run(name, engine, settle_timeout=5)
            assert [layer.oep for layer in core.layers] == [helper, self.HELPER]

    def test_return_timeout(self):
        # The entry stub calls a helper function of .text and then loops forever.
        for engine in ENGINES:
            core = GenericUnpackerCore(sample_path("xor_packed_helper_then_spin.exe"), engine=engine)
            started = time.monotonic()
            core.run(timeout=30, settle_timeout=0, return_timeout=0.5)
            seconds = time.monotonic() - started
            assert [layer.oep for layer in core.layers] == [self.HELPER]
            assert core.stop is not None
            assert core.stop.reason is StopReason.BUDGET
            assert core.layers[0].seconds + 0.5 <= seconds < core.layers[0].seconds + 10

    def test_no_wait_for_a_layer_that_nothing_called(self):
        # The entry stub pushes the registers and jumps to the second stage. The top of the stack is not a return
        # address in the entry stub, so we stop at the second stage when there is no time to settle.
        for engine in ENGINES:
            core = self._run("xor_packed_two_stages.exe", engine, settle_timeout=0)
            assert [layer.oep for layer in core.layers] == [IMAGE_BASE + TEXT_RVA + 0x1FFC]
            assert core.stop is not None
            assert core.stop.reason is StopReason.EXEC_TRAP

    def test_second_stage_in_the_packed_section(self):
        # The second stage is in the second page of .text and its first instruction ends in the third page. The
        # second stage pops the registers and jumps to the OEP in the first page. The OEP calls a function.
        proj = angr.Project(sample_path("xor_packed_two_stages.exe"), auto_load_libs=False)
        for engine in ENGINES:
            unpacker = proj.analyses.GenericUnpacker(timeout=30, settle_timeout=5, engine=engine)
            assert [layer.oep for layer in unpacker.layers] == [IMAGE_BASE + TEXT_RVA + 0x1FFC, self.OEP]
            assert unpacker.oep == self.OEP
            assert unpacker.stop is not None
            assert unpacker.stop.reason is StopReason.RETURNED

    def test_watches_end_with_the_run(self):
        # After the run we watch neither the entry stub nor the section of the layer.
        for engine in ENGINES:
            core = self._run("xor_packed_helper_then_spin.exe", engine, settle_timeout=0, return_timeout=0.2)
            stop = core.emu.run(max_blocks=64)
            assert stop.reason is StopReason.BUDGET


class TestUnpackerFacade(unittest.TestCase):
    def _project(self, name: str) -> angr.Project:
        return angr.Project(sample_path(name), auto_load_libs=False)

    def test_generic(self):
        unpacker = self._project("xor_packed.exe").analyses.Unpacker(timeout=30)
        assert unpacker.info is not None
        assert unpacker.info.protector is None
        assert unpacker.oep == IMAGE_BASE + OEP_RVA

    def test_results_come_from_the_unpacker_that_ran(self):
        unpacker = self._project("xor_packed.exe").analyses.Unpacker(timeout=30)
        inner = unpacker.unpacker
        assert isinstance(inner, GenericUnpacker)
        assert unpacker.layers is inner.layers
        assert unpacker.stop is inner.stop
        assert unpacker.core is inner.core
        assert unpacker.unpacked is inner.unpacked
        assert unpacker.static_unpacker is None
        assert unpacker.unlisted_exports is inner.unlisted_exports

    def test_icicle_options(self):
        project = self._project("xor_packed.exe")
        for jit, threshold, thread_slice in ((True, 32, 4_000_000), (False, 32, 1000), (True, 1, 4_000_000)):
            unpacker = project.analyses.Unpacker(
                timeout=30,
                engine="icicle",
                icicle_jit=jit,
                icicle_jit_threshold=threshold,
                icicle_thread_slice=thread_slice,
            )
            assert unpacker.core is not None
            emu = unpacker.core.emu
            assert isinstance(emu, IcicleWindowsEmulator)
            assert emu.vm.jit is jit
            assert emu.vm.jit_threshold == threshold
            assert emu.thread_slice == thread_slice
            assert unpacker.oep == IMAGE_BASE + OEP_RVA

    def test_vmprotect_falls_back_to_static(self):
        # The synthetic loader stub cannot run, so only the static unpacker can succeed.
        unpacker = self._project("vmprotect_like_plain_table.exe").analyses.Unpacker(timeout=30)
        assert unpacker.info is not None
        assert unpacker.info.protector == "VMProtect"
        assert isinstance(unpacker.unpacker, VMProtectUnpacker)
        assert unpacker.unpacker.unpacked is None
        assert unpacker.static_unpacker is not None
        assert unpacker.unpacked is unpacker.static_unpacker.unpacked
        code = not_packed_code()
        assert pefile.PE(data=unpacker.unpacked).sections[0].get_data()[: len(code)] == code

    def test_not_packed(self):
        unpacker = self._project("not_packed.exe").analyses.Unpacker()
        assert unpacker.unpacker is None
        assert unpacker.unpacked is None
        assert unpacker.oep is None
        assert unpacker.layers == []
        assert unpacker.unlisted_exports == []


class TestVirtualizedProgram(unittest.TestCase):
    """
    A program that VMProtect virtualized without packing. The entry point is in .vmp1, and the original sections are
    readable on disk.
    """

    PATH = os.path.join(bin_location, "tests", "x86_64", "windows", "Project1.vmp.exe")

    def test_nothing_to_unpack(self):
        unpacker = angr.Project(self.PATH, auto_load_libs=False).analyses.Unpacker()
        assert unpacker.info is not None
        assert unpacker.info.protector == "VMProtect"
        assert unpacker.info.packed is False
        assert unpacker.unpacker is None
        assert unpacker.unpacked is None

    def test_runs_to_its_exit(self):
        # The start-up of VMProtect and the virtualized code run until the program shows a dialog and exits.
        with open(self.PATH, "rb") as f:
            watch = vmprotect_original_sections(f.read())
        core = GenericUnpackerCore(self.PATH, watch, engine="icicle")
        core.run(timeout=60, settle_timeout=0)
        assert core.stop is not None
        assert core.stop.reason is StopReason.EXITED
        assert core.stop.detail == "ExitProcess(0x0)"
        emu = core.emu
        assert emu.exceptions.count == 0
        # The start-up of VMProtect makes .rdata writable with direct system calls instead of calls into ntdll.
        assert emu.api_counts["NtProtectVirtualMemory"] == 6
        # WinMain: DialogBoxParamA(hInstance, 101, NULL, DialogProc, 0)
        dialogs = [args for name, _, args in emu.api_trace if name == "DialogBoxParamA"]
        assert dialogs == [(IMAGE_BASE, 101, 0, IMAGE_BASE + 0x1000, 0)]
        # The program never ran a section that the program wrote, so there is no unpacked layer.
        assert core.layers == []

    def test_system_calls_of_its_own_on_unicorn(self):
        # The start-up of VMProtect changes page protections with direct sysenter instructions before writing .rdata.
        # Unicorn takes too long to reach the exit, so we stop after three system calls.
        with open(self.PATH, "rb") as f:
            watch = vmprotect_original_sections(f.read())
        emu = GenericUnpackerCore(self.PATH, watch, engine="unicorn").emu
        emu.start()
        stop = emu.run(max_blocks=10_000)
        while stop.reason is StopReason.BUDGET and emu.api_counts["NtProtectVirtualMemory"] < 3 and emu.blocks < 10**7:
            stop = emu.run(max_blocks=10_000)
        assert stop.reason is StopReason.BUDGET, stop
        assert emu.api_counts["NtProtectVirtualMemory"] >= 3
        assert emu.exceptions.count == 0


if __name__ == "__main__":
    unittest.main()
