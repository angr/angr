from __future__ import annotations

from angr.ailment.expression import ITE
from angr.utils.ail import is_side_effect_free

from .base import PeepholeOptimizationExprBase


class RedundantITE(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "expr?a:b"
    expr_classes = (ITE,)

    def optimize(self, expr: ITE, **kwargs):
        if (
            expr.iffalse.likes(expr.iftrue)
            and is_side_effect_free(expr.cond)
            and is_side_effect_free(expr.iftrue)
        ):
            return expr.iftrue
        return None
