#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.linux_kernel"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy
from tests.common import minimal_project

IOVEC = 0x1000
BUF0 = 0x2000
BUF1 = 0x3000


class TestIovec(unittest.TestCase):
    @staticmethod
    def _state():
        return angr.SimState(project=minimal_project("AMD64"), mode="symbolic")

    @staticmethod
    def _store_iovecs(state, *iovecs):
        for i, (base, length) in enumerate(iovecs):
            state.mem[IOVEC + i * 16].uint64_t = base
            state.mem[IOVEC + i * 16 + 8].uint64_t = length

    @staticmethod
    def _call(state, name, fd, iovcnt):
        proc = angr.SIM_PROCEDURES["linux_kernel"][name]()
        state.scratch.sim_procedure = proc
        args = [claripy.BVV(fd, 64), claripy.BVV(IOVEC, 64), claripy.BVV(iovcnt, 64)]
        return state.solver.eval(proc.execute(state, arguments=args).ret_expr)

    def test_readv_returns_total_bytes_read(self):
        state = self._state()
        state.fs.insert("/in", angr.SimFile(name="in", content=b"ABCDEFGHIJ"))
        fd = state.posix.open(b"/in", 0)
        self._store_iovecs(state, (BUF0, 4), (BUF1, 3))

        assert self._call(state, "readv", fd, 2) == 7
        assert state.solver.eval(state.memory.load(BUF0, 4), cast_to=bytes) == b"ABCD"
        assert state.solver.eval(state.memory.load(BUF1, 3), cast_to=bytes) == b"EFG"

    def test_writev_returns_total_bytes_written(self):
        state = self._state()
        fd = state.posix.open(b"/out", 2)
        state.memory.store(BUF0, b"hello ")
        state.memory.store(BUF1, b"world")
        self._store_iovecs(state, (BUF0, 6), (BUF1, 5))

        assert self._call(state, "writev", fd, 2) == 11
        data, _, _ = state.posix.fd[fd].file.read(0, 11)
        assert state.solver.eval(data, cast_to=bytes) == b"hello world"


if __name__ == "__main__":
    unittest.main()
