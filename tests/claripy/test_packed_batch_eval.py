# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import json
import pickle
import subprocess
import sys
import unittest

from angr import claripy

Z3_SOLVERS = {
    "Solver": claripy.Solver,
    "SolverCacheless": claripy.SolverCacheless,
    "SolverComposite": claripy.SolverComposite,
    "SolverHybrid": claripy.SolverHybrid,
    "SolverReplacement": claripy.SolverReplacement,
}
FLAGS = ("fresh_solver_for_single_eval", "packed_batch_eval")
COMBINATIONS = [(False, False), (True, False), (False, True), (True, True)]


def _derived(solver):
    """
    The solvers that `solver` creates.
    """
    x, y = claripy.BVS("packed_x", 8), claripy.BVS("packed_y", 8)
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


def _first_query(fresh: bool, packed: bool, query: str) -> list:
    x = claripy.BVS("packed_first", 16, explicit_name=True)
    y = claripy.BVS("packed_second", 16, explicit_name=True)
    solver = claripy.Solver(fresh_solver_for_single_eval=fresh, packed_batch_eval=packed)
    solver.add([x > 10, x < 1000, x & 1 == 1, x % 7 == 3, y == x * 3])
    if query == "single":
        return solver.eval(x, 1)
    if query == "values":
        return solver.eval(x, 4)
    return solver.batch_eval([x, y], 3)


class TestPackedBatchEval(unittest.TestCase):
    def test_off_by_default(self):
        assert claripy.get_packed_batch_eval() is False
        for cls in (*Z3_SOLVERS.values(), claripy.SolverZ3):
            solver = cls()
            assert solver.packed_batch_eval is False
            assert not any(s.packed_batch_eval for s in _derived(solver))

    def test_derived_solvers_keep_each_flag(self):
        for name, cls in Z3_SOLVERS.items():
            for fresh, packed in COMBINATIONS:
                solver = cls(fresh_solver_for_single_eval=fresh, packed_batch_eval=packed)
                derived = [solver, *_derived(solver)]
                assert all(s.fresh_solver_for_single_eval is fresh for s in derived), name
                assert all(s.packed_batch_eval is packed for s in derived), name
                assert all(type(s) is cls for s in derived), name

    def test_property_sets_and_clears_the_flag(self):
        for name, cls in Z3_SOLVERS.items():
            solver = cls()
            solver.packed_batch_eval = True
            assert all(s.packed_batch_eval for s in _derived(solver)), name
            assert solver.fresh_solver_for_single_eval is False
            solver.packed_batch_eval = False
            assert not any(s.packed_batch_eval for s in _derived(solver)), name

    def test_composite_children_get_the_flag(self):
        x, y, z = (claripy.BVS(f"packed_child_{i}", 8) for i in range(3))
        solver = claripy.SolverComposite()
        solver.add([x > 1, y > 2])
        solver.packed_batch_eval = True
        solver.add(z > 3)
        children = solver.split()
        assert len(children) == 3
        assert all(child.packed_batch_eval for child in children)
        assert not any(child.fresh_solver_for_single_eval for child in children)

    def test_solvers_without_z3_ignore_the_flag(self):
        for cls in (claripy.SolverConcrete, claripy.SolverVSA):
            solver = cls()
            solver.packed_batch_eval = True
            assert solver.packed_batch_eval is False

    def test_state_without_the_flag_takes_the_fresh_solver_flag(self):
        # `fresh_solver_for_single_eval` used to select the packed enumeration too
        solver = claripy.Solver()
        solver.__setstate__(("Z3", [], True, False, True))
        assert solver.fresh_solver_for_single_eval is True
        assert solver.packed_batch_eval is True
        solver.__setstate__(("Z3", [], True, False, False))
        assert solver.packed_batch_eval is False
        solver.__setstate__(("Z3", [], True, False, True, False))
        assert solver.fresh_solver_for_single_eval is True
        assert solver.packed_batch_eval is False

    def test_evaluation_under_each_combination(self):
        x, y = claripy.BVS("packed_eval_x", 8), claripy.BVS("packed_eval_y", 8)
        for name, cls in Z3_SOLVERS.items():
            for fresh, packed in COMBINATIONS:
                kwargs = {"fresh_solver_for_single_eval": fresh, "packed_batch_eval": packed}
                if cls is claripy.SolverReplacement:
                    kwargs["auto_replace"] = False
                solver = cls(**kwargs)
                assert solver.eval(x + 1, 1, extra_constraints=[x == 4]) == [5], name
                assert solver.eval(x, 0) == [], name
                solver.add([x > 250, x < 253, y == x - 250])
                assert solver.eval(x, 1)[0] in (251, 252), name
                assert solver.eval(x, 1) == solver.eval(x, 1), name
                assert sorted(solver.eval(x, 5)) == [251, 252], name
                assert solver.batch_eval([x, y], 1)[0] in ((251, 1), (252, 2)), name
                assert sorted(solver.batch_eval([x, y], 5)) == [(251, 1), (252, 2)], name
                assert solver.batch_eval([], 3) == [()], name
                assert solver.eval(y - x, 2) == [6], name
                solver.add(x == 7)
                assert solver.eval(x, 1) == [], name
                assert solver.eval(x, 3) == [], name
                assert solver.batch_eval([x, y], 3) == [], name

    def test_each_flag_selects_its_own_evaluations(self):
        # the first query of a process, because a value depends on the queries that the process solved before
        script = (
            "import json, sys; sys.path.insert(0, sys.argv[1]); import test_packed_batch_eval as t; "
            "print(json.dumps(t._first_query(sys.argv[2] == '1', sys.argv[3] == '1', sys.argv[4])))"
        )
        procs = {
            (fresh, packed, query): subprocess.Popen(
                [sys.executable, "-c", script, __file__.rsplit("/", 1)[0], str(int(fresh)), str(int(packed)), query],
                stdout=subprocess.PIPE,
                text=True,
            )
            for fresh, packed in COMBINATIONS
            for query in ("single", "values", "rows")
        }
        results = {}
        for key, proc in procs.items():
            out, _ = proc.communicate(timeout=120)
            assert proc.returncode == 0, key
            results[key] = json.loads(out.splitlines()[-1])

        # `fresh_solver_for_single_eval` decides a single value
        assert results[True, False, "single"] == results[True, True, "single"]
        assert results[False, True, "single"] == results[False, False, "single"]
        # `packed_batch_eval` decides several values and rows
        for query in ("values", "rows"):
            assert results[False, True, query] == results[True, True, query], query
            assert results[True, False, query] == results[False, False, query], query

    def test_process_setting_reaches_new_solvers(self):
        before = claripy.Solver()
        with claripy.packed_batch_eval():
            assert claripy.get_packed_batch_eval() is True
            assert claripy.get_fresh_solver_for_single_eval() is False
            created = [cls() for cls in Z3_SOLVERS.values()]
            unpickled = pickle.loads(pickle.dumps(before))
            blank = before.blank_copy()
            with claripy.packed_batch_eval(False):
                assert claripy.get_packed_batch_eval() is False
                assert claripy.Solver().packed_batch_eval is False
            assert claripy.get_packed_batch_eval() is True
        assert claripy.get_packed_batch_eval() is False
        # the solvers that were created under the setting keep the flag
        assert all(s.packed_batch_eval for s in (*created, unpickled, blank))
        assert not any(s.fresh_solver_for_single_eval for s in (*created, unpickled, blank))
        assert before.packed_batch_eval is False
        assert claripy.Solver().packed_batch_eval is False

        with claripy.fresh_solver_for_single_eval():
            assert claripy.get_packed_batch_eval() is False
            assert claripy.Solver().packed_batch_eval is False

    def test_process_setting_is_restored_after_an_exception(self):
        with self.assertRaises(ValueError), claripy.packed_batch_eval():
            raise ValueError
        assert claripy.get_packed_batch_eval() is False
        assert claripy.set_packed_batch_eval(True) is False
        assert claripy.set_packed_batch_eval(False) is True


if __name__ == "__main__":
    unittest.main()
