from __future__ import annotations

import unittest

from angr import claripy

a, b, c = (claripy.BVS(n, 32, explicit_name=True) for n in "abc")

# (expression builder, the result with linear term cancellation)
CANCELLATION = [
    (lambda: a + a, "<BV32 a * 0x2>"),
    (lambda: a - a, "<BV32 0x0>"),
    (lambda: a * 3 - a, "<BV32 a * 0x2>"),
    (lambda: a + b - b, "<BV32 a>"),
    (lambda: -(a - b) - b, "<BV32 -a>"),
    (lambda: -(a + a), "<BV32 -(a * 0x2)>"),
    (lambda: a + b + a, "<BV32 a * 0x2 + b>"),
    (lambda: (a + 1) - (a + 2), "<BV32 0xffffffff>"),
    (lambda: a - (b + c) + c, "<BV32 a - b>"),
    (lambda: a * 2 + a * 3, "<BV32 a * 0x5>"),
    (lambda: (a ^ b) + (a ^ b), "<BV32 (a ^ b) * 0x2>"),
    (lambda: a * 0x80000000 + a * 0x80000000, "<BV32 0x0>"),
    (lambda: 5 - (7 + a) + a + 7, "<BV32 0x5>"),
    (lambda: a - (-a), "<BV32 a * 0x2>"),
    # nothing cancels
    (lambda: a + b - c, "<BV32 a + b - c>"),
    (lambda: -(-a), "<BV32 a>"),
]

# (expression builder, the result when an extract keeps wide arithmetic)
NARROWING = [
    (lambda: ((a ^ b) + 1)[7:0], "<BV8 (a ^ b) + 0x1[7:0]>"),
    (lambda: ((a ^ b) - c)[7:0], "<BV8 (a ^ b) - c[7:0]>"),
    (lambda: (claripy.Concat(a[23:0], b[7:0]) + 1)[7:0], "<BV8 (a[23:0] .. b[7:0]) + 0x1[7:0]>"),
    (lambda: (a * b + 1)[15:0], "<BV16 a * b + 0x1[15:0]>"),
    (lambda: (a + (b & c))[15:0], "<BV16 a + (b & c)[15:0]>"),
    (lambda: ((a + b) + (a ^ c))[7:0], "<BV8 a + b + (a ^ c)[7:0]>"),
    (lambda: ((a << 3) - b)[7:0], "<BV8 (a << 0x3) - b[7:0]>"),
    # every operand is a leaf or an extension
    (lambda: (a + 1)[7:0], "<BV8 a[7:0] + 1>"),
    (lambda: (a - 0x25)[15:0], "<BV16 a[15:0] - 0x25>"),
    (lambda: (a + b)[7:0], "<BV8 a[7:0] + b[7:0]>"),
    (lambda: (claripy.ZeroExt(24, a[7:0]) + 1)[7:0], "<BV8 a[7:0] + 1>"),
]


class TestSimplifyLinearSwitch(unittest.TestCase):
    def _check(self, cases, column):
        for idx, case in enumerate(cases):
            with self.subTest(case=idx):
                e = case[0]()
                self.assertEqual(repr(e), case[column])
                self.assertIs(claripy.simplify(e), e)

    def test_cancellation(self):
        self._check(CANCELLATION, 1)

    def test_narrowing(self):
        self._check(NARROWING, 1)


if __name__ == "__main__":
    unittest.main()
