from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert

from .base import PeepholeOptimizationExprBase


class CoalesceAdjacentShiftRights(PeepholeOptimizationExprBase):
    """
    Coalesce adjacent SHR/SAR operations if possible.
    """

    __slots__ = ()

    NAME = "Coalesce adjacent shr/sars"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Shr, BinaryOpKind.Sar)

    def optimize(self, expr: BinaryOp, **kwargs):
        # this peephole optimization is probably incorrect...

        if (
            expr.op in {BinaryOpKind.Sar, BinaryOpKind.Shr}
            and isinstance(expr.operands[1], Const)
            and isinstance(expr.operands[1].value, int)
        ):
            inner = expr.operands[0]
            convert = None
            if isinstance(inner, Convert) and inner.from_bits > inner.to_bits:
                convert = inner
                inner = convert.operand

            if (
                isinstance(inner, BinaryOp)
                and inner.op == BinaryOpKind.Shr
                and isinstance(inner.operands[1], Const)
                and isinstance(inner.operands[1].value, int)
            ):
                # merge them
                new_shift = inner.operands[1].value + expr.operands[1].value
                r = BinaryOp(
                    expr.idx,
                    expr.op,
                    [inner.operands[0], Const(self.manager.next_atom(), new_shift, 8)],
                    expr.signed,
                    **expr.tags,
                )
                if convert is not None:
                    return Convert(
                        convert.idx, convert.from_bits, convert.to_bits, convert.is_signed, r, **convert.tags
                    )
                return r

        return None
