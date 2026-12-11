from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Expression, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase, skip_side_effects
from .bool_scaled_mask import _int_const

# A literal is `(expression, complemented)` or `(None, constant value)`.
_Lit = tuple[Expression | None, int]


def _is_not(e: Expression) -> bool:
    return isinstance(e, UnaryOp) and e.op == UnaryOpKind.BitwiseNeg and e.operand.bits == e.bits


def _lit(e: Expression) -> _Lit:
    c = _int_const(e)
    if c is not None:
        return None, c & ((1 << e.bits) - 1)
    if _is_not(e):
        return e.operand, 1
    return e, 0


def _flip(lit: _Lit, bits: int) -> _Lit:
    if lit[0] is None:
        return None, ~lit[1] & ((1 << bits) - 1)
    return lit[0], 1 - lit[1]


def _complements(a: _Lit, b: _Lit, bits: int) -> bool:
    if a[0] is None or b[0] is None:
        return a[0] is None and b[0] is None and a[1] == ~b[1] & ((1 << bits) - 1)
    return a[1] != b[1] and a[0].likes(b[0])


def _bitwise(e: Expression, op: BinaryOpKind) -> bool:
    return (
        isinstance(e, BinaryOp)
        and e.op == op
        and not e.vector_count
        and e.operands[0].bits == e.bits
        and e.operands[1].bits == e.bits
    )


def _pair(e: Expression, op: BinaryOpKind) -> tuple[_Lit, _Lit] | None:
    """Get the two literals of `l0 op l1`, also when it is spelled `~(~l0 dual ~l1)`."""
    if _bitwise(e, op):
        return _lit(e.operands[0]), _lit(e.operands[1])
    dual = BinaryOpKind.And if op == BinaryOpKind.Or else BinaryOpKind.Or
    if _is_not(e) and _bitwise(e.operand, dual):
        a, b = e.operand.operands
        return _flip(_lit(a), e.bits), _flip(_lit(b), e.bits)
    return None


class _Base(PeepholeOptimizationExprBase):
    __slots__ = ()

    def _value(self, lit: _Lit, flip: int, like: Expression) -> Expression:
        # build the literal, complemented when `flip` is set
        e, n = lit
        if e is None:
            v = n ^ ((1 << like.bits) - 1) if flip else n
            return Const(self.manager.next_atom(), v, like.bits, **like.tags)
        if n ^ flip:
            return UnaryOp(self.manager.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=e.bits, **like.tags)
        return e


class XorFromAndOr(_Base):
    """
    Rewrite the and/or spellings of exclusive or, where either side may be written through De Morgan::

        (a | b) & (~a | ~b)  ==>  a ^ b          (a | b) & ~(a & b), (K | a) & (~K | ~a)
        (a & b) | (~a & ~b)  ==>  ~(a ^ b)       (a & b) | ~(a | b), (~K & a) | (K & ~a) ==> a ^ K
    """

    __slots__ = ()

    NAME = "(a | b) & (~a | ~b) => a ^ b"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        if not (_bitwise(expr, BinaryOpKind.And) or _bitwise(expr, BinaryOpKind.Or)):
            return None
        inner = BinaryOpKind.Or if expr.op == BinaryOpKind.And else BinaryOpKind.And
        p, q = _pair(expr.operands[0], inner), _pair(expr.operands[1], inner)
        if p is None or q is None:
            return None
        bits = expr.bits
        if not (
            (_complements(p[0], q[0], bits) and _complements(p[1], q[1], bits))
            or (_complements(p[0], q[1], bits) and _complements(p[1], q[0], bits))
        ):
            return None
        a, b = p
        if a[0] is None:
            a, b = b, a
        if a[0] is None:
            return None
        # `p0 ^ p1`, complemented for the or-of-ands spelling
        flip = a[1] ^ (0 if b[0] is None else b[1]) ^ (expr.op == BinaryOpKind.Or)
        if b[0] is None:
            return BinaryOp(
                expr.idx, BinaryOpKind.Xor, [a[0], self._value(b, flip, expr)], False, bits=bits, **expr.tags
            )
        if not flip:
            return BinaryOp(expr.idx, BinaryOpKind.Xor, [a[0], b[0]], False, bits=bits, **expr.tags)
        xor = BinaryOp(self.manager.next_atom(), BinaryOpKind.Xor, [a[0], b[0]], False, bits=bits, **expr.tags)
        return UnaryOp(expr.idx, UnaryOpKind.BitwiseNeg, xor, bits=bits, **expr.tags)


class XorAbsorb(_Base):
    """
    Simplify an exclusive or next to one of its own operands. Where `b` decides the result, `a ^ b` is `a` or `~a`::

        (a ^ b) & b ==> ~a & b      (a ^ b) & ~b ==> a & ~b      (a ^ b) | b ==> a | b      ~(a ^ b) | b ==> ~a | b
    """

    __slots__ = ()

    NAME = "(a ^ b) & b => ~a & b"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        if not (_bitwise(expr, BinaryOpKind.And) or _bitwise(expr, BinaryOpKind.Or)):
            return None
        for t, u in (expr.operands, expr.operands[::-1]):
            neg = 0
            if _is_not(t):
                t, neg = t.operand, 1
            if not _bitwise(t, BinaryOpKind.Xor):
                continue
            lit = _lit(u)
            if lit[0] is None:
                continue
            for a, b in (t.operands, t.operands[::-1]):
                if not b.likes(lit[0]):
                    continue
                # The result only matters where `u` is set for And, or clear for Or. `b` is known there.
                b_value = 1 - lit[1] if expr.op == BinaryOpKind.And else lit[1]
                other = self._value(_lit(a), neg ^ b_value, expr)
                return BinaryOp(expr.idx, expr.op, [other, u], False, bits=expr.bits, **expr.tags)
        return None
