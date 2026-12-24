#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Call, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, SideEffectStatement
from angr.analyses.decompiler.region_simplifiers.expr_folding import (
    ExpressionLocation,
    InterferenceChecker,
    StatementLocation,
)
from angr.analyses.decompiler.structurer_nodes import SequenceNode
from angr.analyses.decompiler.variable_map import VariableMap
from angr.sim_variable import SimRegisterVariable

A = 0x1000


class TestInterferenceChecker(unittest.TestCase):
    def _check(self, same_variable: bool) -> set[int]:
        # v68 = v21 + 1; v69 = v21 + 8; v85 = v68 -- folding v68 into the last statement reads v21 after v69 is written
        m = Manager()

        def vv(varid: int) -> VirtualVariable:
            return VirtualVariable(m.next_atom(), varid, 32, category=VirtualVariableCategory.REGISTER, oident=16)

        v21_a, v21_b = vv(21), vv(21)
        v68_def, v68_use, v69, v85 = vv(68), vv(68), vv(69), vv(85)
        add1 = BinaryOp(m.next_atom(), BinaryOpKind.Add, [v21_a, Const(m.next_atom(), 1, 32)], False, bits=32)
        add8 = BinaryOp(m.next_atom(), BinaryOpKind.Add, [v21_b, Const(m.next_atom(), 8, 32)], False, bits=32)
        block = Block(
            A,
            0x10,
            statements=[
                Assignment(m.next_atom(), v68_def, add1),
                Assignment(m.next_atom(), v69, add8),
                Assignment(m.next_atom(), v85, v68_use),
            ],
        )
        variable_map = VariableMap()
        iterator = SimRegisterVariable(16, 4, ident="iter")
        for expr in (v21_a, v21_b, v69):
            variable_map.set_variable(expr, iterator)
        if not same_variable:
            variable_map.set_variable(v69, SimRegisterVariable(16, 4, ident="other"))
        checker = InterferenceChecker(
            {68: (add1, StatementLocation(A, None, 0))},
            {68: (v68_use, ExpressionLocation(A, None, 2, 0))},
            SequenceNode(A, nodes=[block]),
            variable_map,
        )
        return checker.interfered_assignments

    def test_write_to_a_read_variable_interferes(self):
        assert self._check(same_variable=True) == {68}

    def test_write_to_another_variable_does_not_interfere(self):
        assert self._check(same_variable=False) == set()

    def test_a_call_does_not_interfere_with_its_arguments(self):
        # v68 = callee(); target(v68) -- the arguments of a call are evaluated before the call
        for target in ("printf", 0x2000):
            m = Manager()
            v68_def, v68_use = (
                VirtualVariable(m.next_atom(), 68, 32, category=VirtualVariableCategory.REGISTER, oident=16)
                for _ in range(2)
            )
            definition = Call(m.next_atom(), Const(m.next_atom(), 0x3000, 32), args=[], bits=32)
            call_target = Const(m.next_atom(), target, 32) if isinstance(target, int) else target
            call = Call(m.next_atom(), call_target, args=[v68_use], bits=32)
            block = Block(
                A,
                0x10,
                statements=[
                    Assignment(m.next_atom(), v68_def, definition),
                    SideEffectStatement(m.next_atom(), call),
                ],
            )
            checker = InterferenceChecker(
                {68: (definition, StatementLocation(A, None, 0))},
                {68: (v68_use, ExpressionLocation(A, None, 1, 0))},
                SequenceNode(A, nodes=[block]),
                VariableMap(),
            )
            assert checker.interfered_assignments == set(), target


if __name__ == "__main__":
    unittest.main()
