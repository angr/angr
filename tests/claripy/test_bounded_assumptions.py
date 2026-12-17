from __future__ import annotations

import unittest

from angr import claripy


class TestBoundedAssumptions(unittest.TestCase):
    def test_temporary_arithmetic_branches(self):
        for make in (claripy.SolverCacheless, claripy.Solver, claripy.SolverComposite):
            for width in (32, 64):
                with self.subTest(solver=make, width=width):
                    x = claripy.BVS("x", width)
                    mask = (1 << width) - 1
                    first = mask - 9
                    s = make()
                    s.add(x >= first)
                    product = (x * x + 3) * x
                    digit = product[7:4]

                    def reference(value):
                        return (((value * value + 3) * value) >> 4) & 15

                    expected = {reference(v) for v in range(first, mask + 1)}
                    actual = {i for i in range(16) if s.satisfiable(extra_constraints=[digit == i])}
                    self.assertEqual(actual, expected)
                    self.assertEqual(len(s.constraints), 1)
                    child = s.branch()
                    child.add(x < first + 2)
                    expected_child = {reference(first), reference(first + 1)}
                    actual_child = {i for i in range(16) if child.satisfiable(extra_constraints=[digit == i])}
                    self.assertEqual(actual_child, expected_child)
                    self.assertTrue(s.satisfiable(extra_constraints=[x == mask]))
                    child.add(x > first + 2)
                    self.assertFalse(child.satisfiable(extra_constraints=[digit == reference(first)]))
                    self.assertTrue(s.satisfiable(extra_constraints=[digit == reference(mask)]))

    def test_hole_and_second_variable(self):
        x, y = claripy.BVS("x", 32), claripy.BVS("y", 32)
        mixed = x * 1664525 + 1013904223
        mixed = (mixed ^ claripy.LShR(mixed, 16)) * 1664525
        digit = mixed[7:4]
        s = claripy.SolverCacheless()
        s.add([x >= 2, x <= 4])

        def reference(value):
            v = (value * 1664525 + 1013904223) & 0xFFFFFFFF
            return (((v ^ (v >> 16)) * 1664525) >> 4) & 15

        self.assertEqual(len({reference(i) for i in range(2, 5)}), 3)
        self.assertTrue(s.satisfiable(extra_constraints=[digit == reference(3)]))
        self.assertTrue(s.satisfiable(extra_constraints=[digit == y[3:0]]))
        self.assertFalse(s.satisfiable(extra_constraints=[digit == reference(3), x != 3]))
        s.add(x != 3)
        self.assertFalse(s.satisfiable(extra_constraints=[digit == reference(3)]))
        self.assertTrue(s.satisfiable(extra_constraints=[digit == reference(2)]))


if __name__ == "__main__":
    unittest.main()
