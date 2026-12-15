from __future__ import annotations

import unittest

from angr import claripy


class TestCompositeUnsat(unittest.TestCase):
    def test_independent_branches_and_merge(self):
        x, y, z = (claripy.BVS(name, 8) for name in ("x", "y", "z"))
        parent = claripy.SolverComposite()
        parent.add([x < 10, y == 12, z == 3])
        self.assertTrue(parent.satisfiable())
        left, right = parent.branch(), parent.branch()
        left.add(x == 4)
        right.add(x == 5)
        self.assertEqual(left.eval(x, 1), [4])
        self.assertEqual(right.eval(x, 1), [5])
        self.assertFalse(left.satisfiable(extra_constraints=[x == 5]))
        self.assertTrue(left.satisfiable())

        left.add(x == y)
        self.assertFalse(left.satisfiable())
        self.assertFalse(left.satisfiable(extra_constraints=[z == 3]))
        right.simplify()
        self.assertTrue(right.satisfiable())
        self.assertTrue(parent.satisfiable(extra_constraints=[x == 6]))
        self.assertEqual(len(parent.constraints), 3)

    def test_repeated_byte_constraints_keep_models_independent(self):
        xs = [claripy.BVS("input", 8) for _ in range(12)]
        solver = claripy.SolverComposite()
        solver.add([claripy.And(b >= 32, b < 127) for b in xs])
        # Check the unaffected children even when the request has an assumption.
        self.assertTrue(solver.satisfiable(extra_constraints=[xs[0] == 32]))
        self.assertTrue(solver.satisfiable())
        self.assertFalse(solver.satisfiable(extra_constraints=[xs[-1] == 31]))
        self.assertTrue(solver.satisfiable(extra_constraints=[xs[1] != xs[-1]]))
        child = solver.branch()
        child.add([xs[1] == 40, xs[2] == 41])
        self.assertTrue(child.satisfiable())
        self.assertEqual(child.eval(xs[1], 1), [40])
        self.assertEqual(child.eval(xs[2], 1), [41])
        child.add(xs[1] == xs[2])
        self.assertFalse(child.satisfiable())
        self.assertTrue(solver.satisfiable())

    def test_distinct_predicates_do_not_reuse_a_verdict(self):
        x, y = claripy.BVS("x", 8), claripy.BVS("y", 8)
        for constraints in (
            [x < 4, x == 2, y < 4, y == 5],
            [x < 4, x != 4, y < 4, y == 4],
            [x < 4, x == 2, claripy.ULT(claripy.BVV(4, 8), y), y == 2],
            [x.SLT(4), x == 255, y < 4, y == 255],
            [x != 0, y != 0, y + 1 == 1],
        ):
            with self.subTest(constraints=constraints):
                solver = claripy.SolverComposite()
                solver.add(constraints)
                self.assertFalse(solver.satisfiable())

    def test_add_false_does_not_raise(self):
        # claripy's CompositeFrontend records the unsat state instead of
        # raising from add(); it surfaces through satisfiable().
        solver = claripy.SolverComposite()
        solver.add(claripy.BoolV(False))
        self.assertFalse(solver.satisfiable())

    def test_contradictory_concrete_constraints(self):
        solver = claripy.SolverComposite()
        x = claripy.BVS("x", 32)
        solver.add(x == 1)
        solver.add(x == 2)
        self.assertFalse(solver.satisfiable())

    def test_satisfiable_when_consistent(self):
        solver = claripy.SolverComposite()
        x = claripy.BVS("x", 32)
        solver.add(x == 5)
        self.assertTrue(solver.satisfiable())
        self.assertEqual(tuple(solver.eval(x, 1)), (5,))

    def test_false_makes_otherwise_sat_solver_unsat(self):
        solver = claripy.SolverComposite()
        x = claripy.BVS("x", 32)
        solver.add(x == 5)
        self.assertTrue(solver.satisfiable())
        solver.add(claripy.BoolV(False))
        self.assertFalse(solver.satisfiable())

    def test_false_survives_assumptions_on_existing_partitions(self):
        solver = claripy.SolverComposite()
        x, y = claripy.BVS("x", 8), claripy.BVS("y", 8)
        solver.add([x < 8, y < 8, claripy.false()])
        self.assertFalse(solver.satisfiable(extra_constraints=[x == 1]))
        self.assertFalse(solver.branch().satisfiable(extra_constraints=[x == y]))
