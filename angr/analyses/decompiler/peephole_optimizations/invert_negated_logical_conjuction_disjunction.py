from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase


class InvertNegatedLogicalConjunctionsAndDisjunctions(PeepholeOptimizationExprBase):
    """
    Push negations into subexpressions of logical conjunctions and logical disjunctions.
    """

    __slots__ = ()

    NAME = "!(A && B) => A || B; !(A || B) => A && B"
    expr_classes = (UnaryOp,)  # all expressions are allowed
    expr_ops = (UnaryOpKind.Not,)

    def optimize(self, expr: UnaryOp, **kwargs):
        if expr.op == UnaryOpKind.Not and isinstance(expr.operand, BinaryOp):
            if expr.operand.op == BinaryOpKind.LogicalAnd:
                inner_operands = [
                    UnaryOp(
                        self.manager.next_atom(),
                        UnaryOpKind.Not,
                        expr.operand.operands[0],
                        **expr.operand.operands[0].tags,
                    ),
                    UnaryOp(
                        self.manager.next_atom(),
                        UnaryOpKind.Not,
                        expr.operand.operands[1],
                        **expr.operand.operands[1].tags,
                    ),
                ]
                return BinaryOp(
                    expr.operand.idx,
                    BinaryOpKind.LogicalOr,
                    inner_operands,
                    expr.operand.signed,
                    bits=expr.operand.bits,
                    **expr.tags,
                )
            if expr.operand.op == BinaryOpKind.LogicalOr:
                inner_operands = [
                    UnaryOp(
                        self.manager.next_atom(),
                        UnaryOpKind.Not,
                        expr.operand.operands[0],
                        **expr.operand.operands[0].tags,
                    ),
                    UnaryOp(
                        self.manager.next_atom(),
                        UnaryOpKind.Not,
                        expr.operand.operands[1],
                        **expr.operand.operands[1].tags,
                    ),
                ]
                return BinaryOp(
                    expr.idx,
                    BinaryOpKind.LogicalAnd,
                    inner_operands,
                    expr.operand.signed,
                    bits=expr.operand.bits,
                    **expr.tags,
                )

        return None
