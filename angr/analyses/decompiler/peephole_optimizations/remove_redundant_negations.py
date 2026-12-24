from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase


class RemoveRedundantNegations(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "Remove redundant Negations"
    expr_classes = (UnaryOp,)  # all expressions are allowed

    @staticmethod
    def _complement_without_new_negation(expr, bits):
        if getattr(expr, "bits", None) != bits:
            return None

        if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.BitwiseNeg:
            return expr.operand

        if isinstance(expr, Const):
            return Const(expr.idx, (~expr.value) & ((1 << bits) - 1), bits, **expr.tags)

        return None

    def optimize(self, expr: UnaryOp, **kwargs):
        # Neg(Neg(expr)) ==> expr
        if (
            expr.op == UnaryOpKind.BitwiseNeg
            and isinstance(expr.operand, UnaryOp)
            and expr.operand.op == UnaryOpKind.BitwiseNeg
        ):
            return expr.operand.operand

        # Neg(Const + Neg(expr)) ==> expr - Const
        if (
            expr.op == UnaryOpKind.BitwiseNeg
            and isinstance(expr.operand, BinaryOp)
            and expr.operand.op == BinaryOpKind.Add
            and isinstance(expr.operand.operands[0], Const)
            and isinstance(expr.operand.operands[1], UnaryOp)
            and expr.operand.operands[1].op == UnaryOpKind.BitwiseNeg
        ):
            expr_0 = expr.operand.operands[1].operand
            expr_1 = expr.operand.operands[0]
            return BinaryOp(expr.idx, BinaryOpKind.Sub, [expr_0, expr_1], False, bits=expr_0.bits, **expr.tags)

        # Neg(Neg(expr) - other) ==> expr + other
        #
        # This rule mirrors the rule above. `~(~x - y)` is `x + y`, while `~(y + ~x)` is `x - y`.
        # The subtrahend can be any expression.
        if (
            expr.op == UnaryOpKind.BitwiseNeg
            and isinstance(expr.operand, BinaryOp)
            and expr.operand.op == BinaryOpKind.Sub
            and isinstance(expr.operand.operands[0], UnaryOp)
            and expr.operand.operands[0].op == UnaryOpKind.BitwiseNeg
        ):
            expr_0 = expr.operand.operands[0].operand
            expr_1 = expr.operand.operands[1]
            if expr_0.bits == expr.bits and expr_1.bits == expr.bits:
                return BinaryOp(expr.idx, BinaryOpKind.Add, [expr_0, expr_1], False, bits=expr.bits, **expr.tags)

        # Neg(Const - expr) ==> expr - (Const + 1)
        if (
            expr.op == UnaryOpKind.BitwiseNeg
            and isinstance(expr.operand, BinaryOp)
            and expr.operand.op == BinaryOpKind.Sub
            and isinstance(expr.operand.operands[0], Const)
            and isinstance(expr.operand.operands[0].value, int)
            and expr.operand.bits == expr.bits
        ):
            const, expr_1 = expr.operand.operands
            if expr_1.bits == expr.bits:
                total = (const.value + 1) & ((1 << expr.bits) - 1)
                return BinaryOp(
                    expr.idx,
                    BinaryOpKind.Sub,
                    [expr_1, Const(const.idx, total, expr.bits, **const.tags)],
                    False,
                    bits=expr.bits,
                    **expr.tags,
                )

        # Neg(a | b) ==> Neg(a) & Neg(b)
        # Neg(a & b) ==> Neg(a) | Neg(b)
        #
        # Keep this conservative: only apply it when both complements can be
        # materialized without introducing new BitwiseNeg nodes. The exception is
        # Neg(K | b) with a constant K, which becomes the mask Neg(b) & Neg(K).
        if (
            expr.op == UnaryOpKind.BitwiseNeg
            and isinstance(expr.operand, BinaryOp)
            and expr.operand.op in {BinaryOpKind.And, BinaryOpKind.Or}
        ):
            operand_0, operand_1 = expr.operand.operands
            new_operand_0 = self._complement_without_new_negation(operand_0, expr.bits)
            new_operand_1 = self._complement_without_new_negation(operand_1, expr.bits)
            if expr.operand.op == BinaryOpKind.Or and (new_operand_0 is None) != (new_operand_1 is None):
                if isinstance(new_operand_0, Const) and operand_1.bits == expr.bits:
                    new_operand_1 = UnaryOp(self.manager.next_atom(), UnaryOpKind.BitwiseNeg, operand_1, bits=expr.bits)
                elif isinstance(new_operand_1, Const) and operand_0.bits == expr.bits:
                    new_operand_0 = UnaryOp(self.manager.next_atom(), UnaryOpKind.BitwiseNeg, operand_0, bits=expr.bits)

            if new_operand_0 is not None and new_operand_1 is not None:
                new_op = BinaryOpKind.And if expr.operand.op == BinaryOpKind.Or else BinaryOpKind.Or
                return BinaryOp(
                    expr.idx,
                    new_op,
                    [new_operand_0, new_operand_1],
                    expr.operand.signed,
                    bits=expr.bits,
                    **expr.tags,
                )

        return None
