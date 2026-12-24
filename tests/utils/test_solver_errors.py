#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr.claripy.errors import ClaripyOperationError, ClaripySolverInterruptError, UnsatError
from angr.utils.solver_errors import SOLVER_EVAL_ERRORS


class TestSolverEvalErrors(unittest.TestCase):
    def test_sim_solver_errors(self):
        state = angr.load_shellcode(b"\xc3", "AMD64").factory.blank_state()
        x = claripy.BVS("x", 64)
        # more than one solution
        with self.assertRaises(SOLVER_EVAL_ERRORS):
            state.solver.eval_one(x)
        state.solver.add(x == 1, x == 2)
        # unsatisfiable
        with self.assertRaises(SOLVER_EVAL_ERRORS):
            state.solver.eval_one(x)

    def test_claripy_errors(self):
        for cls in (ClaripySolverInterruptError, UnsatError, ClaripyOperationError):
            assert issubclass(cls, SOLVER_EVAL_ERRORS)

    def test_unrelated_errors(self):
        for cls in (KeyboardInterrupt, MemoryError, AttributeError, TypeError, KeyError, ZeroDivisionError):
            assert not issubclass(cls, SOLVER_EVAL_ERRORS)


if __name__ == "__main__":
    unittest.main()
