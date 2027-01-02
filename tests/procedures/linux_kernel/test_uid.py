#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.linux_kernel"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy
from tests.common import minimal_project

BUF = 0x8000


class TestGetres(unittest.TestCase):
    def test_getres_stores_three_ids(self):
        # getresuid/getresgid fill three adjacent 32-bit ids in the target's byte order, and nothing past them
        for name, attr in (("getresuid", "uid"), ("getresgid", "gid")):
            for arch in ("AMD64", "X86", "AARCH64", "MIPS32"):
                with self.subTest(name=name, arch=arch):
                    state = angr.SimState(project=minimal_project(arch), mode="symbolic")
                    setattr(state.posix, attr, 1000)
                    state.memory.store(BUF, b"\xaa" * 16)
                    proc = angr.SIM_PROCEDURES["linux_kernel"][name]()
                    state.scratch.sim_procedure = proc
                    args = [claripy.BVV(BUF + 4 * i, state.arch.bits) for i in range(3)]
                    proc.execute(state, arguments=args)
                    assert [state.mem[BUF + 4 * i].uint32_t.concrete for i in range(3)] == [1000] * 3
                    assert state.solver.eval(state.memory.load(BUF + 12, 4), cast_to=bytes) == b"\xaa" * 4


if __name__ == "__main__":
    unittest.main()
