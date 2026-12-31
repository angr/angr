#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from types import SimpleNamespace

from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    MultiStatementExpression,
    Symbol,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.region_simplifiers.expr_folding import ExpressionReplacer


class TestExpressionFoldingMultiStatement(unittest.TestCase):
    def test_folded_definition_leaves_the_multi_statement_expression(self):
        # `(v = f(), v != 0)` becomes `f() != 0`, and the call appears once
        m = Manager()
        call = Call(m.next_atom(), Symbol(None, "f"), args=[], bits=32)
        definition = Assignment(
            m.next_atom(), VirtualVariable(m.next_atom(), 7, 32, VirtualVariableCategory.REGISTER, oident=16), call
        )
        use = VirtualVariable(m.next_atom(), 7, 32, VirtualVariableCategory.REGISTER, oident=16)
        cond = BinaryOp(m.next_atom(), BinaryOpKind.CmpNE, [use, Const(m.next_atom(), 0, 32)], False, bits=1)
        mse = MultiStatementExpression(m.next_atom(), [definition], cond)

        variable_map = SimpleNamespace(variable=lambda atom: "v")
        replacer = ExpressionReplacer({7: (call, None)}, {7: {(use, None)}}, variable_map)
        folded = replacer._handle_expr(0, mse, 0, None, None)

        assert not isinstance(folded, MultiStatementExpression)
        assert isinstance(folded, BinaryOp)
        assert isinstance(folded.operands[0], Call)


if __name__ == "__main__":
    unittest.main()
