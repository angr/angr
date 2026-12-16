#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

import time
import unittest

import angr
from tests.common import minimal_project


class TestSimTime(unittest.TestCase):
    def test_gettimeofday(self):
        proc = angr.SIM_PROCEDURES["posix"]["gettimeofday"]()

        s = angr.SimState(project=minimal_project("amd64"))
        s.regs.rdi = 0x8000
        s.regs.rsi = 0

        s.options.add(angr.options.USE_SYSTEM_TIMES)
        proc.execute(s)
        assert not s.mem[0x8000].qword.resolved.symbolic
        assert not s.mem[0x8008].qword.resolved.symbolic

        s.options.discard(angr.options.USE_SYSTEM_TIMES)
        proc.execute(s)
        assert s.mem[0x8000].qword.resolved.symbolic
        assert s.mem[0x8008].qword.resolved.symbolic

    def test_clock_gettime(self):
        proc = angr.SIM_PROCEDURES["posix"]["clock_gettime"]()

        s = angr.SimState(project=minimal_project("amd64"))
        s.regs.rdi = 0
        s.regs.rsi = 0x8000

        s.options.add(angr.options.USE_SYSTEM_TIMES)
        proc.execute(s)
        assert not s.mem[0x8000].qword.resolved.symbolic
        assert not s.mem[0x8008].qword.resolved.symbolic

        s.options.discard(angr.options.USE_SYSTEM_TIMES)
        proc.execute(s)
        assert s.mem[0x8000].qword.resolved.symbolic
        assert s.mem[0x8008].qword.resolved.symbolic

    def test_gettimeofday_system_time_fields(self):
        proc = angr.SIM_PROCEDURES["posix"]["gettimeofday"]()

        s = angr.SimState(project=minimal_project("amd64"))
        s.regs.rdi = 0x8000
        s.regs.rsi = 0
        s.options.add(angr.options.USE_SYSTEM_TIMES)

        before = int(time.time())
        proc.execute(s)
        after = int(time.time())

        tv = s.mem[0x8000].struct.timeval.concrete
        assert before <= tv.tv_sec <= after
        assert 0 <= tv.tv_usec < 1000000

    def test_clock_gettime_system_time_fields(self):
        proc = angr.SIM_PROCEDURES["posix"]["clock_gettime"]()

        s = angr.SimState(project=minimal_project("amd64"))
        s.regs.rdi = 0
        s.regs.rsi = 0x8000
        s.options.add(angr.options.USE_SYSTEM_TIMES)

        before = int(time.time())
        proc.execute(s)
        after = int(time.time())

        ts = s.mem[0x8000].struct.timespec.concrete
        assert before <= ts.tv_sec <= after
        assert 0 <= ts.tv_nsec < 1000000000


if __name__ == "__main__":
    unittest.main()
