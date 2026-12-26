#!/usr/bin/env python3
# pylint: disable=missing-class-docstring
from __future__ import annotations

__package__ = __package__ or "tests.procedures.libc"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy

DST = 0x3000


class TestGets(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", arch="amd64")

    def _check_lines(self, content, lines, constraints=()):
        stdin = angr.SimFileStream(name="stdin", content=content, has_end=True)
        state = self.proj.factory.blank_state(stdin=stdin)
        state.add_constraints(*constraints)
        for line in lines:
            state.memory.store(DST, b"_" * 6)
            proc = angr.SIM_PROCEDURES["libc"]["gets"]().execute(state, arguments=[DST])
            # at the end of the file, gets returns NULL and leaves the buffer alone
            expected = b"" if line is None else line + b"\0"
            assert state.solver.eval_upto(state.memory.load(DST, 6), 2, cast_to=bytes) == [expected.ljust(6, b"_")]
            assert state.solver.eval_upto(proc.ret_expr, 2) == [0 if line is None else DST]

    def test_concrete(self):
        self._check_lines(b"abc\n\nde", (b"abc", b"", b"de", None))
        self._check_lines(b"abc\n", (b"abc", None))
        self._check_lines(b"", (None,))

    def test_symbolic(self):
        for data in (b"abc\n", b"\n", b"abcd"):
            with self.subTest(data=data):
                content = claripy.BVS("stdin", len(data) * 8)
                self._check_lines(content, (data.rstrip(b"\n"), None), constraints=[content == data])


if __name__ == "__main__":
    unittest.main()
