#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.posix"  # pylint:disable=redefined-builtin

import unittest

import angr
from tests.common import minimal_project


class TestDup(unittest.TestCase):
    @staticmethod
    def _dup(state, oldfd):
        dup = angr.SIM_PROCEDURES["posix"]["dup"]()
        state.scratch.sim_procedure = dup
        return state.solver.eval(dup.execute(state, arguments=[oldfd]).ret_expr)

    def test_dup_returns_next_fd(self):
        state = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        stdin = state.posix.fd[0]
        assert self._dup(state, 0) == 3
        assert state.posix.fd[3] is stdin

    def test_dup_reuses_lowest_free_fd(self):
        # close(1); dup(fd) is the classic way to redirect stdout
        state = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        fd = state.posix.open(b"out", 1)
        assert fd == 3
        stderr = state.posix.fd[2]
        state.posix.close(1)

        assert self._dup(state, fd) == 1
        assert state.posix.fd[1] is state.posix.fd[fd]
        assert state.posix.fd[2] is stderr

    def test_dup_picks_lowest_of_several_free_fds(self):
        state = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        for _ in range(4):
            state.posix.open(b"f", 1)  # fds 3, 4, 5, 6
        state.posix.close(3)
        state.posix.close(5)
        fd4, fd6 = state.posix.fd[4], state.posix.fd[6]

        assert self._dup(state, 0) == 3
        assert state.posix.fd[4] is fd4
        assert state.posix.fd[6] is fd6


if __name__ == "__main__":
    unittest.main()
