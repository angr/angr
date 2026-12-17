from __future__ import annotations

import unittest

from angr import claripy


class TestScalarBounds(unittest.TestCase):
    def test_mixed_orders_reversed_operands_and_exclusions(self):
        for make in (claripy.Solver, claripy.SolverComposite):
            with self.subTest(solver=make):
                x = claripy.BVS("key", 64)
                s = make()
                s.add(
                    [
                        claripy.And(claripy.ULT(claripy.BVV(7, 64), x), x.SLE(15)),
                        claripy.SLE(claripy.BVV(-8, 64), x),
                        x != 8,
                        x != 9,
                        x != -1,
                        x != -8,
                    ]
                )
                self.assertTrue(s.satisfiable())
                self.assertEqual((s.min(x), s.max(x)), (10, 2**64 - 2))
                self.assertEqual((s.min(x, signed=True), s.max(x, signed=True)), (-7, 15))
                self.assertFalse(s.satisfiable(extra_constraints=[x >= 16, x.SGE(0)]))
                self.assertTrue(s.satisfiable(extra_constraints=[x == -2]))
                self.assertEqual(s.min(x, extra_constraints=[x.SLT(0)]), 2**64 - 7)
                self.assertEqual(s.max(x, extra_constraints=[x < 100]), 15)
                self.assertEqual(s.min(x), 10)

    def test_closed_endpoints_and_empty_domains(self):
        for width in (1, 2, 7, 32, 63, 64):
            with self.subTest(width=width):
                x = claripy.BVS("x", width)
                top = (1 << width) - 1
                sign = 1 << (width - 1)
                s = claripy.Solver()
                self.assertEqual((s.min(x), s.max(x)), (0, top))
                self.assertEqual((s.min(x, signed=True), s.max(x, signed=True)), (-sign, sign - 1))
                for impossible in (x > top, x < 0, x.SLT(-sign), x.SGT(sign - 1)):
                    self.assertFalse(s.satisfiable(extra_constraints=[impossible]))
                s.add([x >= top - 1, x != top])
                self.assertEqual((s.min(x), s.max(x)), (top - 1, top - 1))
                child = s.branch()
                child.add(x != top - 1)
                self.assertFalse(child.satisfiable())
                with self.assertRaises(claripy.UnsatError):
                    child.min(x)
                self.assertTrue(s.satisfiable())

    def test_register_slice_and_overlapping_views(self):
        reg = claripy.BVS("reg", 64)
        field = reg[35:4]
        s = claripy.SolverComposite()
        s.add([field > 4, field < 20])
        self.assertEqual((s.min(field), s.max(field)), (5, 19))
        self.assertFalse(s.satisfiable(extra_constraints=[reg == 0]))
        self.assertFalse(s.satisfiable(extra_constraints=[reg[11:4] == 4]))
        self.assertTrue(s.satisfiable(extra_constraints=[reg[11:4] == 12]))
        self.assertEqual(s.min(reg), 5 << 4)

    def test_other_expressions_fall_back(self):
        x, y = claripy.BVS("x", 32), claripy.BVS("y", 32)
        s = claripy.Solver()
        s.add(x >= 4)
        self.assertFalse(s.satisfiable(extra_constraints=[(x << 1) == 3]))
        self.assertFalse(s.satisfiable(extra_constraints=[x == y, y < 3]))
        s.add(x <= 9)
        self.assertEqual(s.min(x * 2), 8)
        self.assertEqual(s.max(x * 2), 18)
        self.assertTrue(s.satisfiable())


if __name__ == "__main__":
    unittest.main()
