#!/usr/bin/env python3
# pylint:disable=no-self-use
from __future__ import annotations

import struct
import unittest
from unittest import mock

import angr
from angr import claripy
from tests.common import minimal_project


class TestSolverEvalCasting(unittest.TestCase):
    """
    Basic test cases of SimSolver::eval's `cast_to` function.
    """

    def test_eval_cast_bvv_to_bytes(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        assert s.solver.eval(claripy.BVV(0, 0), cast_to=bytes) == b""
        assert s.solver.eval(claripy.BVV(0, 8), cast_to=bytes) == b"\x00"
        assert s.solver.eval(claripy.BVV(0x12345678, 32), cast_to=bytes) == b"\x12\x34\x56\x78"

    def test_eval_cast_bvv_to_bytes__non_8bit_length_multiple(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        for nbits in [1, 2, 7]:
            with self.subTest(nbits=nbits), self.assertRaises(ValueError):
                s.solver.eval(claripy.BVV(0, nbits), cast_to=bytes)

    def test_eval_cast_fpv_to_bytes(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        value = 1.23456
        fpv = claripy.FPV(value, claripy.FSORT_FLOAT)
        assert s.solver.eval(fpv, cast_to=bytes) == struct.pack(">f", value)
        fpv = claripy.FPV(value, claripy.FSORT_DOUBLE)
        assert s.solver.eval(fpv, cast_to=bytes) == struct.pack(">d", value)

    def test_eval_cast_fpv_to_int(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        value = 1.23456
        fpv = claripy.FPV(value, claripy.FSORT_FLOAT)
        assert s.solver.eval(fpv, cast_to=int) == int.from_bytes(struct.pack(">f", value), "big")
        fpv = claripy.FPV(value, claripy.FSORT_DOUBLE)
        assert s.solver.eval(fpv, cast_to=int) == int.from_bytes(struct.pack(">d", value), "big")

    def test_eval_cast_bool_to_bytes(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        assert s.solver.eval(claripy.BoolV(False), cast_to=bytes) == b"\x00"
        assert s.solver.eval(claripy.BoolV(True), cast_to=bytes) == b"\x01"

    def test_eval_cast_bool_to_int(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        assert s.solver.eval(claripy.BoolV(False), cast_to=int) == 0
        assert s.solver.eval(claripy.BoolV(True), cast_to=int) == 1


class TestSolverEvalConcreteShortcut(unittest.TestCase):
    """
    The eval* family short-circuits values that are already concrete Python primitives.
    """

    def test_eval_python_primitives(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        for value in [7, True, 1.5, "abc"]:
            with self.subTest(value=value):
                assert s.solver.eval(value) == value
                assert s.solver.eval_one(value) == value
                assert s.solver.eval_upto(value, 2) == [value]

    def test_eval_string_ast(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        assert s.solver.eval(claripy.StringV("abc")) == "abc"
        assert s.solver.eval_upto(claripy.StringV("abc"), 2) == ["abc"]


class TestSolverErrors(unittest.TestCase):
    """Solver interrupts must remain distinguishable from unsat and other errors."""

    def test_interrupt_preserved(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        for method, args in (("satisfiable", ()), ("eval", (claripy.BVS("x", 8),))):
            error = claripy.ClaripySolverInterruptError("timeout")
            with self.subTest(method=method), mock.patch.object(claripy.Solver, method, side_effect=error):
                with self.assertRaises(claripy.ClaripySolverInterruptError) as caught:
                    getattr(s.solver, method)(*args)
                assert caught.exception is error

    def test_error_conversion(self):
        s = angr.SimState(project=minimal_project("AMD64"), mode="symbolic")
        for error_type, expected in (
            (claripy.UnsatError, angr.errors.SimUnsatError),
            (claripy.ClaripyError, angr.errors.SimSolverModeError),
        ):
            error = error_type("solver error")
            with self.subTest(error=error_type), mock.patch.object(claripy.Solver, "satisfiable", side_effect=error):
                with self.assertRaises(expected) as caught:
                    s.solver.satisfiable()
                assert caught.exception.__cause__ is error

    def test_interrupted_successors(self):
        project = angr.load_shellcode(b"\xff\xe0", arch="amd64")
        for lazy, method in ((False, "satisfiable"), (True, "eval")):
            with self.subTest(lazy=lazy):
                state = project.factory.blank_state(add_options={angr.options.LAZY_SOLVES} if lazy else set())
                state.regs.rax = claripy.BVS("target", 64)
                state.solver.add(state.regs.rax == 0x10)
                simgr = project.factory.simgr(state, save_unsat=True)
                error = claripy.ClaripySolverInterruptError("timeout")
                with mock.patch.object(claripy.Solver, method, side_effect=error):
                    simgr.step()
                assert simgr.stashes.get("interrupted", []) == [state]
                assert not simgr.errored
                assert not simgr.active
                assert not simgr.unsat
                assert not simgr.pruned
                simgr.move(from_stash="interrupted", to_stash="active").step()
                assert [s.addr for s in simgr.active] == [0x10]


class TestSolverMergeReplacements(unittest.TestCase):
    """
    Merging states with replacement solvers.
    """

    @staticmethod
    def _states():
        x, y, z = claripy.BVS("x", 8), claripy.BVS("y", 8), claripy.BVS("z", 8)
        states = []
        for replacements in ({x: 1, y: 10}, {x: 2, z: 20}, {x: 3}):
            s = angr.SimState(
                project=minimal_project("AMD64"), mode="fastpath", add_options={angr.options.REPLACEMENT_SOLVER}
            )
            assert isinstance(s.solver._solver, claripy.SolverReplacement)
            for old, new in replacements.items():
                s.solver._solver.add_replacement(old, claripy.BVV(new, 8))
            states.append(s)
        return states, (x, y, z)

    def test_merged_solver_does_not_inherit_replacements(self):
        states, _ = self._states()
        merged, _, _ = states[0].merge(*states[1:], plugin_whitelist=["solver"])
        assert isinstance(merged.solver._solver, claripy.SolverReplacement)
        assert merged.solver._solver.replacement_count == 0

    def test_merge_solver_replacements_option(self):
        states, (x, y, z) = self._states()
        states[0].options.add(angr.options.MERGE_SOLVER_REPLACEMENTS)
        merged, _, _ = states[0].merge(*states[1:], plugin_whitelist=["solver"])

        # the replacement of the last state wins
        expected = {}
        for s in states:
            expected.update({h: r.hash() for h, r in s.solver._solver.replacements.items()})
        merged_solver = merged.solver._solver
        assert {h: r.hash() for h, r in merged_solver.replacements.items()} == expected
        assert merged_solver.replacement_count == 3
        assert merged_solver.get_replacement(x).concrete_value == 3
        assert merged_solver.get_replacement(y).concrete_value == 10
        assert merged_solver.get_replacement(z).concrete_value == 20
        assert merged.solver.eval_upto(x + y + z, 2) == [33]
        # the merged states keep their own replacements
        assert [s.solver._solver.replacement_count for s in states] == [2, 2, 1]


class TestFreshSolverForSingleEval(unittest.TestCase):
    # the solver options of a symbolic state, and the claripy solver that each option selects
    SOLVERS = (
        ((), claripy.Solver),
        ((angr.options.REPLACEMENT_SOLVER,), claripy.SolverReplacement),
        ((angr.options.CACHELESS_SOLVER,), claripy.SolverCacheless),
        ((angr.options.COMPOSITE_SOLVER,), claripy.SolverComposite),
        ((angr.options.HYBRID_SOLVER,), claripy.SolverHybrid),
    )

    @staticmethod
    def _state(proj, *options):
        # symbolic states have COMPOSITE_SOLVER by default
        state = proj.factory.blank_state(add_options=set(options))
        if angr.options.COMPOSITE_SOLVER not in options:
            state.options.discard(angr.options.COMPOSITE_SOLVER)
        return state

    def test_default_reads_the_persistent_solver(self):
        proj = minimal_project()
        for options, cls in self.SOLVERS:
            state = self._state(proj, *options)
            assert type(state.solver._solver) is cls
            assert not state.solver._solver.fresh_solver_for_single_eval
            assert not state.copy().solver._solver.fresh_solver_for_single_eval
            assert not state.solver._solver.packed_batch_eval
            assert not state.copy().solver._solver.packed_batch_eval

    def test_option_reaches_every_solver_of_the_state(self):
        proj = minimal_project()
        assert angr.options.FRESH_SOLVER_FOR_SINGLE_EVAL not in proj.factory.blank_state().options
        for options, cls in self.SOLVERS:
            state = self._state(proj, angr.options.FRESH_SOLVER_FOR_SINGLE_EVAL, *options)
            assert type(state.solver._solver) is cls
            assert state.solver._solver.fresh_solver_for_single_eval
            assert state.copy().solver._solver.fresh_solver_for_single_eval
            merged, _, _ = state.copy().merge(state.copy(), plugin_whitelist=["solver"])
            assert merged.solver._solver.fresh_solver_for_single_eval
            state.solver.reload_solver()
            assert state.solver._solver.fresh_solver_for_single_eval
            state.solver._reload_frontend_preserve_replacements()
            assert state.solver._solver.fresh_solver_for_single_eval
            assert not state.solver._solver.packed_batch_eval

    def test_packed_batch_eval_option_reaches_every_solver_of_the_state(self):
        proj = minimal_project()
        assert angr.options.PACKED_BATCH_EVAL not in proj.factory.blank_state().options
        for options, cls in self.SOLVERS:
            state = self._state(proj, angr.options.PACKED_BATCH_EVAL, *options)
            assert type(state.solver._solver) is cls
            assert state.solver._solver.packed_batch_eval
            assert not state.solver._solver.fresh_solver_for_single_eval
            assert state.copy().solver._solver.packed_batch_eval
            merged, _, _ = state.copy().merge(state.copy(), plugin_whitelist=["solver"])
            assert merged.solver._solver.packed_batch_eval
            state.solver.reload_solver()
            assert state.solver._solver.packed_batch_eval
            state.solver._reload_frontend_preserve_replacements()
            assert state.solver._solver.packed_batch_eval

    def test_vm_deobfuscation_adopts_existing_solvers(self):
        from angr.analyses.vm_deobfuscation.vm_deobfuscation import (  # pylint:disable=import-outside-toplevel
            prepare_state_for_vm_deobfuscation,
        )

        proj = minimal_project()
        for options, _ in self.SOLVERS:
            state = self._state(proj, *options)
            x = claripy.BVS("x", 8)
            state.solver.add(x > 3)
            state.register_plugin(
                "partial_symbolic_constraint_solver",
                angr.state_plugins.solver.SimSolver(claripy.SolverReplacement(auto_replace=False)),
            )
            state.globals["no_constraints_solver"] = claripy.SolverReplacement(auto_replace=False)
            state.globals["not_a_solver"] = 5

            prepare_state_for_vm_deobfuscation(state)
            assert angr.options.FRESH_SOLVER_FOR_SINGLE_EVAL in state.options
            assert angr.options.PACKED_BATCH_EVAL in state.options
            child = state.copy()
            for s in (state, child):
                for flag in ("fresh_solver_for_single_eval", "packed_batch_eval"):
                    assert getattr(s.solver._solver, flag)
                    assert getattr(s.partial_symbolic_constraint_solver._solver, flag)
                    assert getattr(s.globals["no_constraints_solver"], flag)
            state.solver.reload_solver()
            assert state.solver._solver.fresh_solver_for_single_eval
            assert state.solver._solver.packed_batch_eval


class TestReplacementSolverIgnoreAnnotations(unittest.TestCase):
    @staticmethod
    def _state(*options):
        proj = minimal_project()
        return proj.factory.blank_state(add_options={angr.options.REPLACEMENT_SOLVER, *options})

    def test_default_matches_exactly(self):
        state = self._state()
        assert not state.solver._solver.ignore_annotations
        assert not state.copy().solver._solver.ignore_annotations

    def test_option_reaches_every_solver_of_the_state(self):
        state = self._state(angr.options.REPLACEMENT_SOLVER_IGNORE_ANNOTATIONS)
        assert state.solver._solver.ignore_annotations
        assert state.copy().solver._solver.ignore_annotations
        merged, _, _ = state.copy().merge(state.copy(), plugin_whitelist=["solver"])
        assert merged.solver._solver.ignore_annotations
        state.solver.reload_solver()
        assert state.solver._solver.ignore_annotations
        state.solver._reload_frontend_preserve_replacements()
        assert state.solver._solver.ignore_annotations

    def test_vm_deobfuscation_adopts_existing_solvers(self):
        from angr.analyses.vm_deobfuscation.vm_deobfuscation import (  # pylint:disable=import-outside-toplevel
            prepare_state_for_vm_deobfuscation,
        )

        state = self._state()
        x = claripy.BVS("x", 8)
        state.solver._solver.add_replacement(x, claripy.BVV(5, 8))
        state.register_plugin(
            "partial_symbolic_constraint_solver",
            angr.state_plugins.solver.SimSolver(claripy.SolverReplacement(auto_replace=False)),
        )
        state.globals["no_constraints_solver"] = claripy.SolverReplacement(auto_replace=False)

        prepare_state_for_vm_deobfuscation(state)
        child = state.copy()
        for s in (state, child):
            assert s.solver._solver.ignore_annotations
            assert s.partial_symbolic_constraint_solver._solver.ignore_annotations
            assert s.globals["no_constraints_solver"].ignore_annotations
        assert child.solver.eval_upto(x.annotate(claripy.annotation.UninitializedAnnotation()), 2) == [5]
        child.solver.reload_solver()
        assert child.solver._solver.ignore_annotations


if __name__ == "__main__":
    unittest.main()
