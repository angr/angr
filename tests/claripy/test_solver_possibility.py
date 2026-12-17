from __future__ import annotations

import unittest

from angr import claripy


class TestSolverPossibility(unittest.TestCase):
    def test_candidate_checks_do_not_change_the_model(self):
        for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite):
            with self.subTest(solver=make):
                s = make()
                x = claripy.BVS("index", 32)
                s.add([x >= 2, x < 8])
                offset = x * 3 + 1
                before = [c.hash() for c in s.constraints]
                self.assertTrue(s.satisfiable())
                for n in (7, 8, 19, 22, 25, 7):
                    self.assertEqual(s.solution(offset, n), n in range(7, 23, 3))
                self.assertTrue(s.has_true(offset == 13))
                self.assertTrue(s.has_false(offset == 13))
                self.assertFalse(s.has_true(offset == 99))
                self.assertFalse(s.has_false(offset < 23))
                self.assertEqual([c.hash() for c in s.constraints], before)
                self.assertTrue(s.satisfiable())
                self.assertEqual(set(s.eval(x, 8)), set(range(2, 8)))

    def test_append_and_fork_after_temporary_checks(self):
        for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite):
            with self.subTest(solver=make):
                s = make()
                x = claripy.BVS("score", 32)
                s.add(x < 8)
                self.assertTrue(s.solution(x + 1, 6))
                self.assertFalse(s.solution(x + 1, 6, extra_constraints=[x < 5]))
                child = s.branch()
                child.add(x == 2)
                s.add(x == 5)
                self.assertFalse(child.solution(x + 1, 6))
                self.assertTrue(s.solution(x + 1, 6))
                self.assertEqual(child.eval(x, 1), [2])
                self.assertEqual(s.eval(x, 1), [5])
                child.add(x == 5)
                self.assertFalse(child.has_false(x + 1 == 6))
                self.assertFalse(child.has_true(x + 1 == 6))
                self.assertTrue(s.satisfiable())


if __name__ == "__main__":
    unittest.main()
