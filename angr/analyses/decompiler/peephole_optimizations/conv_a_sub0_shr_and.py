from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert

from .base import PeepholeOptimizationExprBase


class ConvASub0ShrAnd(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "Conv(M->1, (expr >> N) & 1) => expr < 0"
    expr_classes = (Convert,)  # all expressions are allowed

    def optimize(self, expr: Convert, **kwargs):
        # Conv(M->1, ((expr) >> N) & 1) => expr < 0
        # Conv(M->1, ((expr - 0) >> N) & 1) => expr < 0
        if expr.to_bits == 1 and (
            isinstance(expr.operand, BinaryOp)
            and expr.operand.op == BinaryOpKind.And
            and isinstance(expr.operand.operands[1], Const)
            and expr.operand.operands[1].value == 1
        ):
            # taking a single bit
            inner_expr = expr.operand.operands[0]
            if (
                isinstance(inner_expr, BinaryOp)
                and inner_expr.op == BinaryOpKind.Shr
                and isinstance(inner_expr.operands[1], Const)
            ):
                # right-shifting with a constant
                shr_amount = inner_expr.operands[1].value
                if shr_amount == 7:
                    # int8_t
                    to_bits = 8
                elif shr_amount == 15:
                    # int16_t
                    to_bits = 16
                elif shr_amount == 31:
                    # int32_t
                    to_bits = 32
                elif shr_amount == 63:
                    # int64_t
                    to_bits = 64
                else:
                    # unsupported
                    return None

                real_expr = inner_expr.operands[0]

                if (
                    isinstance(real_expr, BinaryOp)
                    and real_expr.op == BinaryOpKind.Sub
                    and isinstance(real_expr.operands[1], Const)
                    and real_expr.operands[1].value == 0
                ):
                    real_expr = real_expr.operands[0]

                cvt = Convert(expr.idx, real_expr.bits, to_bits, False, real_expr, **expr.tags)
                return BinaryOp(
                    self.manager.next_atom(),
                    BinaryOpKind.CmpLT,
                    (
                        cvt,
                        Const(self.manager.next_atom(), 0, to_bits),
                    ),
                    True,
                    **expr.tags,
                )

        return None
