from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert

from .base import PeepholeOptimizationExprBase

_MASK_TO_BITS = {
    0xFF: 8,
    0xFFFF: 16,
    0xFFFF_FFFF: 32,
}


class ExtendedByteAndMask(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "extended byte & 0xff..ff => extended byte"
    expr_classes = (BinaryOp,)  # all expressions are allowed
    expr_ops = (BinaryOpKind.And,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op == BinaryOpKind.And and isinstance(expr.operands[1], Const):
            mask = expr.operands[1].value
            to_bits = _MASK_TO_BITS.get(mask)
            if to_bits is None:
                return None

            if isinstance(expr.operands[0], Convert):
                conv: Convert = expr.operands[0]
                atom = conv.operand
                if conv.from_bits <= to_bits:
                    signed = conv.is_signed
                    if signed and to_bits < expr.bits:
                        # The mask clears the bits a sign extension copied from the top bit. What is left is a zero
                        # extension, but only when the mask is exactly as wide as the operand.
                        if conv.from_bits < to_bits:
                            return None
                        signed = False
                    # the mask keeps every bit the extension took from the operand
                    return Convert(self.manager.next_atom(), conv.from_bits, expr.bits, signed, atom, **conv.tags)

            elif (
                isinstance(expr.operands[0], BinaryOp)
                and expr.operands[0].op in {BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar}
                and isinstance(expr.operands[0].operands[0], Convert)
            ):
                binop_expr = expr.operands[0]
                conv: Convert = expr.operands[0].operands[0]
                atom = conv.operand
                if conv.from_bits <= to_bits:
                    # this masking is useless
                    # apply the binary operation
                    atom = BinaryOp(
                        self.manager.next_atom(),
                        binop_expr.op,
                        (atom, binop_expr.operands[1]),
                        binop_expr.signed,
                        **binop_expr.tags,
                    )
                    return Convert(
                        self.manager.next_atom(), conv.from_bits, expr.bits, conv.is_signed, atom, **conv.tags
                    )

        return None
