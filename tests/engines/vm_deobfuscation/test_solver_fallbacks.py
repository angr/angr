#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest
from types import SimpleNamespace

from angr import claripy
from angr.analyses.cfg.cfg_vm_deobfuscation import CFGVMDeobfuscation
from angr.engines.vm_deobfuscation.eval_top_merger_mixin import EvalTopMergerMixin
from angr.engines.vm_deobfuscation.heavy import VMStateStorageMixin
from angr.engines.vm_deobfuscation.vip_finder import VMPointerTrackingMixin
from angr.errors import SimValueError


class _Solver:
    def __init__(self, error=None, values=(7,)):
        self.error = error
        self.values = list(values)

    def eval_upto(self, expr, n):  # pylint:disable=unused-argument
        if self.error is not None:
            raise self.error
        return self.values[:n]

    def eval_one(self, expr):
        return self.eval_upto(expr, 1)[0]


def _state(partial, solver=None):
    return SimpleNamespace(partial_symbolic_constraint_solver=partial, solver=solver, globals={})


X = claripy.BVS("x", 64)


class TestSolverFallbacks(unittest.TestCase):
    def test_solver_errors_fall_back(self):
        failing = _Solver(SimValueError("two solutions"))

        state = _state(failing, _Solver())
        assert CFGVMDeobfuscation._ctf_eval_state_one(state, X) == 7
        assert VMPointerTrackingMixin._ctf_eval_one_uncached(SimpleNamespace(state=state), X) == 7

        # the address does not have exactly two solutions, so we keep the symbolic address
        ambiguous = _Solver(values=(7, 8, 9))
        ambiguous.eval_one = failing.eval_one
        assert VMStateStorageMixin._concretize_store_addr(SimpleNamespace(state=_state(ambiguous)), X, X) is X

        merger = SimpleNamespace(state=_state(failing))
        values = [(X, None), (X, None)]
        assert EvalTopMergerMixin._latest_value_index(merger, values, [_state(_Solver()), _state(failing)]) == 0

    def test_other_errors_propagate(self):
        broken = _Solver(AttributeError("bug"))
        state = _state(broken, _Solver())

        with self.assertRaises(AttributeError):
            CFGVMDeobfuscation._ctf_eval_state_one(state, X)
        with self.assertRaises(AttributeError):
            VMPointerTrackingMixin._ctf_eval_one_uncached(SimpleNamespace(state=state), X)
        with self.assertRaises(AttributeError):
            VMStateStorageMixin._concretize_store_addr(SimpleNamespace(state=state), X, X)
        with self.assertRaises(AttributeError):
            EvalTopMergerMixin._latest_value_index(SimpleNamespace(state=state), [(X, None)], [state])


if __name__ == "__main__":
    unittest.main()
