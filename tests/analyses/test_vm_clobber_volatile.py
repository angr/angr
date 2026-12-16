#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest
from unittest import mock

import angr
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.calling_conventions import SimCCMicrosoftAMD64
from angr.engines.vm_deobfuscation import PushanUberEngine
from angr.engines.vm_deobfuscation.context import vm_context
from tests.common import bin_location


class _Stub(angr.SimProcedure):
    def run(self):  # pylint:disable=arguments-differ
        return self.state.solver.BVS("ret", 64)


class TestClobberVolatile(unittest.TestCase):
    """
    In CNICdriver halt_cleanup_helper, rdx differs on each path after a stubbed call and breaks the merge at a join.
    """

    def _after_call(self, add_options=None, engine=None, flag=None):
        # call 0x2005
        proj = angr.load_shellcode(
            b"\xe8\x00\x10\x00\x00\xc3", arch="amd64", load_address=0x1000, engine=engine, selfmodifying_code=True
        )
        proj.hook(0x2005, _Stub(cc=SimCCMicrosoftAMD64(proj.arch)))
        vm_context(proj).active = True
        if flag is not None:
            vm_context(proj).options.vm_deob_clobber_volatile = flag
        state = proj.factory.blank_state(addr=0x1000, add_options=add_options)
        state.regs.rdx, state.regs.r11, state.regs.rdi = 0x52F50, 7, 9
        for _ in range(2):
            state = proj.factory.successors(state).successors[0]
        assert state.addr == 0x1005
        return state

    def test_caller_saved_registers_are_clobbered(self):
        state = self._after_call({angr.options.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS})
        assert state.solver.eval_one(state.regs.rdx) == 0 and state.solver.eval_one(state.regs.r11) == 0
        assert state.solver.eval_one(state.regs.rdi) == 9  # rdi is callee-saved in the Microsoft x64 convention
        assert state.regs.rax.symbolic  # the return value

    def test_caller_saved_register_order(self):
        # the registers are clobbered and enumerated in this order
        assert SimCCMicrosoftAMD64.CALLER_SAVED_REGS == ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"]

    def test_off_by_default(self):
        # the state option alone selects the behaviour
        state = self._after_call(flag=True)
        assert state.solver.eval_one(state.regs.rdx) == 0x52F50

    def test_vm_engine_translates_the_project_attribute(self):
        state = self._after_call(engine=PushanUberEngine, flag=True)
        assert state.solver.eval_one(state.regs.rdx) == 0
        state = self._after_call(engine=PushanUberEngine)
        assert state.solver.eval_one(state.regs.rdx) == 0x52F50

    def test_vm_deobfuscation_turns_it_on_only_when_asked(self):
        path = os.path.join(bin_location, "tests", "x86_64", "windows", "fauxware.exe")

        class _Stop(Exception):
            pass

        def stop(*args, **kwargs):
            raise _Stop

        for asked in (False, True):
            proj = angr.Project(path, auto_load_libs=False, selfmodifying_code=True)
            state = proj.factory.blank_state(addr=proj.entry)
            with (
                tempfile.TemporaryDirectory() as d,
                mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop),
                self.assertRaises(_Stop),
            ):
                proj.analyses.VMDeobfuscation(
                    None, start_addr=proj.entry, start_state=state, artifacts_dir=d, clobber_volatile_regs=asked
                )
            assert vm_context(proj).options.vm_deob_clobber_volatile is asked


if __name__ == "__main__":
    unittest.main()
