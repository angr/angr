# pylint:disable=no-self-use,too-many-boolean-expressions
from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert

from .base import PeepholeOptimizationExprBase
from .utils import get_expr_shift_left_amount


class RemoveRedundantShifts(PeepholeOptimizationExprBase):
    """
    Remove redundant bitshift operations.
    """

    __slots__ = ()

    NAME = "Remove redundant bitshifts"
    expr_classes = (BinaryOp,)  # all expressions are allowed
    expr_ops = (BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar)

    def optimize(self, expr: BinaryOp, **kwargs):
        # (expr << N) >> N  ==> Convert((M-N)->M, Convert(M->(M-N), expr))
        #
        # For a *logical* right shift (Shr) the outer conversion zero-extends, which the C backend renders as a
        # bitmask (e.g. `& 0xfff`) that is correct for any width. For an *arithmetic* right shift (Sar) the outer
        # conversion must sign-extend the low (M-N) bits; that is only rendered faithfully by the C backend when
        # (M-N) is a standard integer width (8/16/32/64). For non-standard widths we leave the Sar/Shl pair intact
        # (which renders as a signed `(expr << N) >> N`) rather than emit a bogus zero-extend mask that silently
        # drops the sign bit.
        if expr.op in (BinaryOpKind.Shr, BinaryOpKind.Sar) and isinstance(expr.operands[1], Const):
            expr_a = expr.operands[0]
            n0 = expr.operands[1].value
            if (
                isinstance(expr_a, BinaryOp)
                and expr_a.op in {BinaryOpKind.Shl, BinaryOpKind.Mul}
                and isinstance(expr_a.operands[1], Const)
            ):
                n1 = get_expr_shift_left_amount(expr_a)
                if n0 == n1 and (expr.op == BinaryOpKind.Shr or (expr_a.bits - n0) in (8, 16, 32, 64)):
                    inner_expr = expr_a.operands[0]
                    conv_inner_expr = Convert(
                        self.manager.next_atom(),
                        expr_a.bits,
                        expr_a.bits - n0,
                        expr.op == BinaryOpKind.Sar,  # is_signed
                        inner_expr,
                        **expr.tags,
                    )
                    return Convert(
                        self.manager.next_atom(),
                        expr_a.bits - n0,
                        expr.bits,
                        expr.op == BinaryOpKind.Sar,  # sign-extend for arithmetic shift, zero-extend for logical shift
                        conv_inner_expr,
                        **expr.tags,
                    )

        # expr << 0  ==>  expr
        # expr >> 0  ==>  expr
        if (
            expr.op in {BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar}
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == 0
        ):
            return expr.operands[0]

        mask_hi32bits = 0xFFFFFFFF_00000000
        exp_32bits = 0x1_00000000
        if (
            expr.op == BinaryOpKind.Shr
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == 32
            and isinstance(expr.operands[0], BinaryOp)
            and expr.operands[0].op == BinaryOpKind.Or
        ):
            for op0, op1 in [expr.operands[0].operands, expr.operands[0].operands[::-1]]:
                if (
                    isinstance(op1, Convert)
                    and op1.from_bits == 32
                    and op1.to_bits == 64
                    and op1.from_type == Convert.TYPE_INT
                    and op1.to_type == Convert.TYPE_INT
                    and isinstance(op0, BinaryOp)
                    and op0.op == BinaryOpKind.And
                ):
                    # (expr<64-bits> & 0xffffffff_00000000) | Conv(32->64, expr<32-bits>)) >> 32  ==>
                    #     expr<64-bits> >> 32
                    inner_op0, inner_op1 = op0.operands
                    if isinstance(inner_op1, Const) and inner_op1.value == mask_hi32bits:
                        if (
                            isinstance(inner_op0, BinaryOp)
                            and isinstance(inner_op0.operands[1], Const)
                            and inner_op0.operands[1].value == exp_32bits
                        ):
                            return inner_op0.operands[0]
                        return BinaryOp(
                            expr.idx, BinaryOpKind.Shr, [inner_op0, expr.operands[1]], expr.signed, **expr.tags
                        )
                    return BinaryOp(expr.idx, BinaryOpKind.Shr, [op0, expr.operands[1]], expr.signed, **expr.tags)

            for op0, op1 in [expr.operands[0].operands, expr.operands[0].operands[::-1]]:
                # ((v11 & 0xffff_ffff | 10.0 * 0x1_00000000) >> 32)   ==>   10.0
                if (
                    isinstance(op1, BinaryOp)
                    and op1.op == BinaryOpKind.Mul
                    and isinstance(op1.operands[1], Const)
                    and op1.operands[1].value == 0x1_0000_0000
                ):
                    if (
                        isinstance(op0, BinaryOp)
                        and op0.op == BinaryOpKind.And
                        and isinstance(op0.operands[1], Const)
                        and op0.operands[1].value == 0xFFFF_FFFF
                    ):
                        return op1.operands[0]
                    if (
                        isinstance(op0, Convert)
                        and op0.from_bits == 32
                        and op0.to_bits == 64
                        and op0.from_type == Convert.TYPE_INT
                        and op0.to_type == Convert.TYPE_INT
                    ):
                        return op1.operands[0]

        return None
