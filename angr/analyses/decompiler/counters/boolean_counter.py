from __future__ import annotations

import typing

from angr.ailment import AILBlockViewer, BinaryOpKind
from angr.ailment.expression import BinaryOp

if typing.TYPE_CHECKING:
    from angr.ailment.block import Block
    from angr.ailment.expression import Expression
    from angr.ailment.statement import Statement


class BooleanCounter(AILBlockViewer):
    """
    This class counts the number of Boolean operators an expression has.
    In the case of: `if (a || (b && c))`, it will count 2 Boolean operators.
    """

    def __init__(self):
        super().__init__()
        self.boolean_cnt = 0

    def _enter_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement, block: Block | None):
        if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.LogicalAnd, BinaryOpKind.LogicalOr}:
            self.boolean_cnt += 1
        return expr
