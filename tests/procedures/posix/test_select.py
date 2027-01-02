#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.posix"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy
from tests.common import minimal_project

READFDS = 0x8000


class TestSelect(unittest.TestCase):
    def test_select_marks_every_requested_fd(self):
        # Every fd below nfds that is set in readfds may or may not be ready afterwards; the other bits and the
        # memory after the fd_set are left alone.
        for nfds, fds in ((1, (0,)), (4, (0, 3)), (64, (5, 63))):
            with self.subTest(nfds=nfds, fds=fds):
                state = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
                state.mem[READFDS].uint64_t = sum(1 << fd for fd in fds)
                state.mem[READFDS + 8].uint64_t = 0x4141414141414141
                proc = angr.SIM_PROCEDURES["posix"]["select"]()
                state.scratch.sim_procedure = proc
                null = claripy.BVV(0, 64)
                proc.execute(state, arguments=[claripy.BVV(nfds, 64), claripy.BVV(READFDS, 64), null, null, null])

                fd_set = state.mem[READFDS].uint64_t.resolved
                for fd in range(64):
                    bit = fd_set[fd]
                    if fd in fds:
                        assert state.solver.satisfiable([bit == 0]) and state.solver.satisfiable([bit == 1])
                    else:
                        assert state.solver.is_true(bit == 0)
                assert state.mem[READFDS + 8].uint64_t.concrete == 0x4141414141414141


if __name__ == "__main__":
    unittest.main()
