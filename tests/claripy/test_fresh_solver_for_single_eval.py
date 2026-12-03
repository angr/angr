# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import pickle
import unittest

from angr import claripy

Z3_SOLVERS = {
    "Solver": claripy.Solver,
    "SolverCacheless": claripy.SolverCacheless,
    "SolverComposite": claripy.SolverComposite,
    "SolverHybrid": claripy.SolverHybrid,
    "SolverReplacement": claripy.SolverReplacement,
}


def _derived(solver):
    """
    The solvers that `solver` creates.
    """
    x, y = claripy.BVS("fresh_x", 8), claripy.BVS("fresh_y", 8)
    solver.add([x > 1, y > 2])
    merged = solver.merge([solver.branch()], [x == 3, x == 4])[1]
    with_ancestor = solver.branch().merge([solver.branch()], [x == 3, x == 4], common_ancestor=solver)[1]
    return [
        solver.branch(),
        solver.blank_copy(),
        *solver.split(),
        merged,
        with_ancestor,
        pickle.loads(pickle.dumps(solver)),
    ]


class TestFreshSolverForSingleEval(unittest.TestCase):
    def test_off_by_default(self):
        assert claripy.get_fresh_solver_for_single_eval() is False
        for cls in (*Z3_SOLVERS.values(), claripy.SolverZ3):
            solver = cls()
            assert solver.fresh_solver_for_single_eval is False
            assert not any(s.fresh_solver_for_single_eval for s in _derived(solver))

    def test_derived_solvers_keep_the_flag(self):
        for name, cls in Z3_SOLVERS.items():
            solver = cls(fresh_solver_for_single_eval=True)
            assert solver.fresh_solver_for_single_eval is True
            derived = _derived(solver)
            assert all(s.fresh_solver_for_single_eval for s in derived), name
            assert all(type(s) is cls for s in derived), name

    def test_property_sets_and_clears_the_flag(self):
        for name, cls in Z3_SOLVERS.items():
            solver = cls()
            solver.fresh_solver_for_single_eval = True
            assert all(s.fresh_solver_for_single_eval for s in _derived(solver)), name
            solver.fresh_solver_for_single_eval = False
            assert not any(s.fresh_solver_for_single_eval for s in _derived(solver)), name

    def test_composite_children_get_the_flag(self):
        x, y, z = (claripy.BVS(f"fresh_child_{i}", 8) for i in range(3))
        solver = claripy.SolverComposite()
        solver.add([x > 1, y > 2])
        solver.fresh_solver_for_single_eval = True
        solver.add(z > 3)
        children = solver.split()
        assert len(children) == 3
        assert all(child.fresh_solver_for_single_eval for child in children)

    def test_solvers_without_z3_ignore_the_flag(self):
        for cls in (claripy.SolverConcrete, claripy.SolverVSA):
            solver = cls()
            solver.fresh_solver_for_single_eval = True
            assert solver.fresh_solver_for_single_eval is False

    def test_evaluation_under_either_flag(self):
        x = claripy.BVS("fresh_eval", 8)
        for name, cls in Z3_SOLVERS.items():
            for fresh in (False, True):
                solver = cls(fresh_solver_for_single_eval=fresh)
                if cls is claripy.SolverReplacement:
                    solver = cls(auto_replace=False, fresh_solver_for_single_eval=fresh)
                assert solver.eval(x + 1, 1, extra_constraints=[x == 4]) == [5], name
                solver.add([x > 250, x < 253])
                assert solver.eval(x, 1)[0] in (251, 252), name
                assert solver.eval(x, 1) == solver.eval(x, 1), name
                assert sorted(solver.eval(x, 5)) == [251, 252], name
                solver.add(x == 7)
                assert solver.eval(x, 1) == [], name

    def test_process_setting_reaches_new_solvers(self):
        before = claripy.Solver()
        with claripy.fresh_solver_for_single_eval():
            assert claripy.get_fresh_solver_for_single_eval() is True
            created = [cls() for cls in Z3_SOLVERS.values()]
            unpickled = pickle.loads(pickle.dumps(before))
            blank = before.blank_copy()
            with claripy.fresh_solver_for_single_eval(False):
                assert claripy.get_fresh_solver_for_single_eval() is False
                assert claripy.Solver().fresh_solver_for_single_eval is False
            assert claripy.get_fresh_solver_for_single_eval() is True
        assert claripy.get_fresh_solver_for_single_eval() is False
        # the solvers that were created under the setting keep the flag
        assert all(s.fresh_solver_for_single_eval for s in (*created, unpickled, blank))
        assert before.fresh_solver_for_single_eval is False
        assert claripy.Solver().fresh_solver_for_single_eval is False

    def test_process_setting_is_restored_after_an_exception(self):
        with self.assertRaises(ValueError), claripy.fresh_solver_for_single_eval():
            raise ValueError
        assert claripy.get_fresh_solver_for_single_eval() is False
        assert claripy.set_fresh_solver_for_single_eval(True) is False
        assert claripy.set_fresh_solver_for_single_eval(False) is True


if __name__ == "__main__":
    unittest.main()
