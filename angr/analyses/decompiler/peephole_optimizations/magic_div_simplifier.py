# pylint:disable=too-many-boolean-expressions
from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert, Expression

from .base import PeepholeOptimizationExprBase


def _is_const(e, value: int | None = None) -> bool:
    return isinstance(e, Const) and isinstance(e.value, int) and (value is None or e.value == value)


class MagicDivisionSimplifier(PeepholeOptimizationExprBase):
    """
    Restore divisions by powers of two that compilers lower into shifts.

    - ``(x + ((x >>a (n-1)) >> (n-k))) >>a k`` and ``(x + (x >> (n-1))) >>a 1``  =>  ``x /s 2**k``
    - ``x - ((x + <same bias>) & -2**k)``  =>  ``x %s 2**k``

    OptimizedDivisionSimplifier handles divisions by other constants.
    """

    __slots__ = ()

    NAME = "Simplify divisions by constants lowered to shifts and multiply-high"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op == BinaryOpKind.Sar and _is_const(expr.operands[1]):
            return self._match_signed_pow2(expr)
        if expr.op == BinaryOpKind.Sub:
            return self._match_signed_pow2_mod(expr)
        return None

    def _div(self, expr: Expression, x: Expression, divisor: int, signed: bool) -> Expression:
        r = BinaryOp(
            expr.idx,
            BinaryOpKind.Div,
            [x, Const(self.manager.next_atom(), divisor, x.bits)],
            signed,
            bits=x.bits,
            **expr.tags,
        )
        if r.bits != expr.bits:
            r = Convert(self.manager.next_atom(), r.bits, expr.bits, False, r, **expr.tags)
        return r

    # signed division by a power of two

    def _match_signed_pow2(self, expr: BinaryOp):
        k = expr.operands[1].value_int
        add = expr.operands[0]
        if not (isinstance(add, BinaryOp) and add.op == BinaryOpKind.Add) or k <= 0:
            return None
        n = add.bits
        for x, bias in (add.operands, add.operands[::-1]):
            if x.bits != n or k >= n:
                continue
            if self._is_sign_bias(bias, x, k):
                return self._div(expr, x, 1 << k, True)
        return None

    @staticmethod
    def _is_sign_bias(bias, x: Expression, k: int) -> bool:
        # (x >> (n-1)) for k == 1, ((x >>a (n-1)) >> (n-k)) otherwise
        n = x.bits
        if not (isinstance(bias, BinaryOp) and bias.op == BinaryOpKind.Shr and _is_const(bias.operands[1])):
            return False
        shift = bias.operands[1].value_int
        inner = bias.operands[0]
        if k == 1 and shift == n - 1 and inner.likes(x):
            return True
        return (
            shift == n - k
            and isinstance(inner, BinaryOp)
            and inner.op == BinaryOpKind.Sar
            and _is_const(inner.operands[1], n - 1)
            and inner.operands[0].likes(x)
        )

    def _match_signed_pow2_mod(self, expr: BinaryOp):
        # x - ((x + bias) & -2**k)  =>  x %s 2**k
        x, masked = expr.operands
        n = expr.bits
        if not (
            isinstance(masked, BinaryOp)
            and masked.op == BinaryOpKind.And
            and _is_const(masked.operands[1])
            and isinstance(masked.operands[0], BinaryOp)
            and masked.operands[0].op == BinaryOpKind.Add
        ):
            return None
        neg = -masked.operands[1].value_int & ((1 << n) - 1)
        if neg == 0 or neg & (neg - 1):
            return None
        k = neg.bit_length() - 1
        if not 0 < k < n:
            return None
        add = masked.operands[0]
        for a, bias in (add.operands, add.operands[::-1]):
            if a.likes(x) and self._is_sign_bias(bias, x, k):
                return BinaryOp(
                    expr.idx,
                    BinaryOpKind.Mod,
                    [x, Const(self.manager.next_atom(), 1 << k, n)],
                    True,
                    bits=n,
                    **expr.tags,
                )
        return None
