from __future__ import annotations

from angr.ailment.expression import ITE, BinaryOp, BinaryOpKind, UnaryOp, UnaryOpKind
from angr.analyses.decompiler.x87_fsw import LOGIC_OPS, simplify_fp_logic
from angr.rustylib.ailment import expr_has_fp_source  # pylint:disable=import-error

from .base import PeepholeOptimizationExprBase


class X87FpLogicFold(PeepholeOptimizationExprBase):
    """
    Folds boolean combinations of float comparisons and NaN tests of one operand pair into one comparison, e.g.,
    `a < b || isunordered(a, b)` into `!(a >= b)`. This optimization only looks at the expression itself.
    X87StatusWordSimplifier rewrites the tests of status words.
    """

    __slots__ = ()

    NAME = "Folding float comparisons and NaN tests"
    expr_classes = (BinaryOp, ITE, UnaryOp)
    expr_ops = (*LOGIC_OPS, BinaryOpKind.CmpUN, UnaryOpKind.IsNaN, UnaryOpKind.Not)

    def optimize(self, expr: BinaryOp | ITE | UnaryOp, **kwargs):
        if not expr_has_fp_source(expr):
            return None
        return simplify_fp_logic(expr, self.manager)
