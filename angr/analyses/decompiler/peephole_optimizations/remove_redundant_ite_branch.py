from __future__ import annotations

from angr.ailment.expression import ITE, BinaryOp, BinaryOpKind

from .base import PeepholeOptimizationExprBase

_SWAPPED = {
    BinaryOpKind.CmpEQ: BinaryOpKind.CmpEQ,
    BinaryOpKind.CmpNE: BinaryOpKind.CmpNE,
    BinaryOpKind.CmpLT: BinaryOpKind.CmpGT,
    BinaryOpKind.CmpLE: BinaryOpKind.CmpGE,
    BinaryOpKind.CmpGT: BinaryOpKind.CmpLT,
    BinaryOpKind.CmpGE: BinaryOpKind.CmpLE,
}


class RemoveRedundantITEBranches(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "Remove redundant ITE branches"
    expr_classes = (ITE,)

    @staticmethod
    def _is_negation(cond0: BinaryOp, cond1: BinaryOp) -> bool:
        negated = BinaryOp.COMPARISON_NEGATION.get(cond0.op)
        # a signed comparison is not negated by an unsigned one
        if negated is None or cond1.signed != cond0.signed:
            return False
        lhs, rhs = cond0.operands
        if cond1.op == negated and lhs.likes(cond1.operands[0]) and rhs.likes(cond1.operands[1]):
            return True
        # `0 <= a` is the negation of `a < 0`
        return cond1.op == _SWAPPED.get(negated) and lhs.likes(cond1.operands[1]) and rhs.likes(cond1.operands[0])

    def optimize(self, expr: ITE, **kwargs):
        # ITE(cond, a, ITE(!cond, b, c)) ==> ITE(cond, a, b)
        if (
            isinstance(expr.iffalse, ITE)
            and isinstance(expr.cond, BinaryOp)
            and isinstance(expr.iffalse.cond, BinaryOp)
            and self._is_negation(expr.cond, expr.iffalse.cond)
        ):
            return ITE(expr.idx, expr.cond, expr.iftrue, expr.iffalse.iftrue, **expr.tags)

        return None
