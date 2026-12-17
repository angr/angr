from __future__ import annotations

import unittest

from angr import claripy


class TestConstraintDedup(unittest.TestCase):
    """add() must not store a constraint that is already held (claripy's ConstraintDeduplicatorMixin)."""

    def test_duplicate_add_is_not_stored(self):
        for make in (claripy.Solver, lambda: claripy.SolverReplacement(auto_replace=False)):
            s = make()
            x = claripy.BVS("x", 32)
            c = x > 5
            self.assertEqual(len(s.add(c)), 1)
            self.assertEqual(s.add(c), [])
            self.assertEqual(s.add([c, c, x < 100]), [x < 100])
            self.assertEqual(len(s.constraints), 2)

    def test_branch_deduplicates_independently(self):
        x = claripy.BVS("x", 8)
        for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite, claripy.SolverReplacement):
            with self.subTest(solver=make):
                parent = make()
                parent.add(x > 0)
                child = parent.branch()
                self.assertEqual(child.add([x > 0, x < 5, x < 5]), [x < 5])
                self.assertEqual(parent.add(x < 5), [x < 5])
                self.assertEqual(child.add(x < 5), [])
                self.assertEqual(parent.blank_copy().add(x > 0), [x > 0])

    def test_rebuild_after_simplify_and_restore(self):
        x = claripy.BVS("x", 8)
        solver = claripy.Solver()
        empty = solver.__getstate__()
        original = x + 1 == 3
        solver.add(original)
        solver.simplify()
        self.assertEqual(solver.add(solver.constraints), [])
        self.assertEqual(solver.add(original), [original])
        solver.__setstate__(empty)
        self.assertEqual(solver.add(original), [original])

    def test_rebuild_after_composite_merge(self):
        x, y = claripy.BVS("x", 8), claripy.BVS("y", 8)
        solver = claripy.SolverComposite()
        solver.add([x == 4, y * 2 == 8])
        # Z3 can reorder y * 2 to 2 * y. Merging the two children passes
        # that constraint through the expression simplifier again.
        solver.simplify()
        solver.add(x == y)
        self.assertEqual(solver.add(solver.constraints), [])
        self.assertEqual(len(solver.constraints), 3)

    def test_unstored_constraints_are_only_deduplicated_within_batch(self):
        for make in (claripy.SolverComposite, claripy.SolverConcrete, claripy.SolverVSA):
            with self.subTest(solver=make):
                solver = make()
                constraint = claripy.false()
                self.assertEqual(solver.add([constraint, constraint]), [constraint])
                self.assertEqual(solver.constraints, [])
                self.assertEqual(solver.add(constraint), [constraint])

    def test_merge_readd_does_not_double(self):
        # a state merge that re-adds the union of both sides' constraint lists
        s = claripy.SolverReplacement(auto_replace=False)
        x = claripy.BVS("x", 32)
        s.add([x > 5, x < 100])
        for _ in range(8):
            merged = s.blank_copy()
            merged.add(list(s.constraints) + list(s.branch().constraints))
            s = merged
        self.assertEqual(len(s.constraints), 2)
        self.assertEqual(sorted(s.eval(x, 200)), list(range(6, 100)))


if __name__ == "__main__":
    unittest.main()
