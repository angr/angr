#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.linux_kernel"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy
from tests.common import minimal_project

TLOC = 0x8000


class TestTime(unittest.TestCase):
    @staticmethod
    def _time(state, tloc):
        proc = angr.SIM_PROCEDURES["linux_kernel"]["time"]()
        state.scratch.sim_procedure = proc
        return proc.execute(state, arguments=[claripy.BVV(tloc, state.arch.bits)]).ret_expr

    def test_time_stores_the_returned_value(self):
        # time(&t) must leave the same time_t in t that it returns, in the target's byte order
        for arch in ("AMD64", "X86", "AARCH64", "MIPS32"):
            for use_system_times in (True, False):
                with self.subTest(arch=arch, use_system_times=use_system_times):
                    state = angr.SimState(project=minimal_project(arch), mode="symbolic")
                    if use_system_times:
                        state.options.add(angr.options.USE_SYSTEM_TIMES)
                    ret = self._time(state, TLOC)
                    stored = state.mem[TLOC].long.resolved
                    assert state.solver.is_true(stored == ret)


if __name__ == "__main__":
    unittest.main()
