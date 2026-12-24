from __future__ import annotations

from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Expression,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.utils.ail_float import FLOAT_FLAGGED_OPS

from .base import PeepholeOptimizationExprBase, skip_side_effects
from .flags_word_bit import VVarDefReader, _pure_vvars, frame_regs

_COMMUTATIVE = frozenset(
    {
        BinaryOpKind.Add,
        BinaryOpKind.And,
        BinaryOpKind.Or,
        BinaryOpKind.Xor,
        BinaryOpKind.Mul,
        BinaryOpKind.CmpEQ,
        BinaryOpKind.CmpNE,
        BinaryOpKind.LogicalAnd,
        BinaryOpKind.LogicalOr,
    }
)
_MIRROR = {
    BinaryOpKind.CmpLT: BinaryOpKind.CmpGT,
    BinaryOpKind.CmpGT: BinaryOpKind.CmpLT,
    BinaryOpKind.CmpLE: BinaryOpKind.CmpGE,
    BinaryOpKind.CmpGE: BinaryOpKind.CmpLE,
}
_NEGATED = {
    BinaryOpKind.CmpLT: BinaryOpKind.CmpGE,
    BinaryOpKind.CmpGE: BinaryOpKind.CmpLT,
    BinaryOpKind.CmpLE: BinaryOpKind.CmpGT,
    BinaryOpKind.CmpGT: BinaryOpKind.CmpLE,
}


def _same(a: Expression, b: Expression) -> bool:
    """Same as `likes()`, except that the floating-point marker of an integer complement does not matter."""
    if a.likes(b):
        return True
    if a.bits != b.bits:
        return False
    if isinstance(a, UnaryOp) and isinstance(b, UnaryOp):
        return a.op == b.op == UnaryOpKind.BitwiseNeg and _same(a.operand, b.operand)
    if isinstance(a, Convert) and isinstance(b, Convert):
        return (
            a.from_bits == b.from_bits
            and a.is_signed == b.is_signed
            and a.from_type == b.from_type
            and a.to_type == b.to_type
            and _same(a.operand, b.operand)
        )
    if isinstance(a, BinaryOp) and isinstance(b, BinaryOp):
        if a.op != b.op or a.signed != b.signed:
            return False
        a0, a1 = a.operands
        b0, b1 = b.operands
        if _same(a0, b0) and _same(a1, b1):
            return True
        return a.op in _COMMUTATIVE and _same(a0, b1) and _same(a1, b0)
    return False


def _const(e: Expression) -> int | None:
    return e.value_int if isinstance(e, Const) and isinstance(e.value, int) else None


def _strip(e: Expression) -> Expression:
    """a & a ==> a"""
    while isinstance(e, BinaryOp) and e.op in (BinaryOpKind.And, BinaryOpKind.Or) and _same(*e.operands):
        e = e.operands[0]
    return e


def _complemented(e: Expression) -> Expression | None:
    """Return `x` when `e` is `~x`."""
    e = _strip(e)
    if isinstance(e, UnaryOp) and e.op == UnaryOpKind.BitwiseNeg and e.operand.bits == e.bits:
        return _strip(e.operand)
    if isinstance(e, BinaryOp) and e.op == BinaryOpKind.Xor:
        for i in (0, 1):
            if _const(e.operands[i]) == (1 << e.bits) - 1:
                return _strip(e.operands[1 - i])
    return None


def _xor(e: Expression) -> tuple[Expression, Expression] | None:
    e = _strip(e)
    if isinstance(e, BinaryOp) and e.op == BinaryOpKind.Xor and e.operands[0].bits == e.operands[1].bits == e.bits:
        return e.operands[0], e.operands[1]
    return None


class _Linear:
    """An expression as a constant plus the sum of `coefficient * term`, modulo `2**bits`."""

    __slots__ = ("bits", "const", "terms")

    def __init__(self, bits: int, const: int = 0, terms: list[tuple[Expression, int]] | None = None):
        self.bits = bits
        self.const = const & ((1 << bits) - 1)
        self.terms = terms or []

    @staticmethod
    def of(e: Expression) -> _Linear:
        e = _strip(e)
        bits = e.bits
        c = _const(e)
        if c is not None:
            return _Linear(bits, c)
        inner = _complemented(e)
        if inner is not None:
            # ~x == -x - 1
            return _Linear.of(inner).scaled(-1).plus(_Linear(bits, -1))
        if isinstance(e, UnaryOp) and e.op == UnaryOpKind.Neg and e.operand.bits == bits:
            return _Linear.of(e.operand).scaled(-1)
        if (
            isinstance(e, BinaryOp)
            and e.op not in FLOAT_FLAGGED_OPS
            and e.operands[0].bits == e.operands[1].bits == bits
        ):
            if e.op in (BinaryOpKind.Add, BinaryOpKind.Sub):
                rhs = _Linear.of(e.operands[1])
                return _Linear.of(e.operands[0]).plus(rhs if e.op == BinaryOpKind.Add else rhs.scaled(-1))
            if e.op == BinaryOpKind.Mul:
                for i in (0, 1):
                    c = _const(e.operands[i])
                    if c is not None:
                        return _Linear.of(e.operands[1 - i]).scaled(c)
        return _Linear(bits, 0, [(e, 1)])

    def scaled(self, k: int) -> _Linear:
        mask = (1 << self.bits) - 1
        return _Linear(self.bits, self.const * k, [(t, c * k & mask) for t, c in self.terms if c * k & mask])

    def plus(self, other: _Linear) -> _Linear:
        mask = (1 << self.bits) - 1
        terms = list(self.terms)
        for t, c in other.terms:
            for i, (t0, c0) in enumerate(terms):
                if _same(t0, t):
                    terms[i] = (t0, (c0 + c) & mask)
                    break
            else:
                terms.append((t, c))
        return _Linear(self.bits, self.const + other.const, [(t, c) for t, c in terms if c])

    def minus(self, other: _Linear) -> _Linear:
        return self.plus(other.scaled(-1))

    def complement(self) -> _Linear:
        return self.scaled(-1).plus(_Linear(self.bits, -1))

    def is_zero(self) -> bool:
        return self.const == 0 and not self.terms

    def equals(self, other: _Linear) -> bool:
        return self.bits == other.bits and self.minus(other).is_zero()


def _sign_test(e: Expression) -> tuple[Expression, bool] | None:
    """Return `(w, False)` when `e` is `w <s 0` or `w <=s -1`, and `(w, True)` when `e` is `w >=s 0` or `w >s -1`."""
    if (
        isinstance(e, Convert)
        and e.from_bits == 1
        and not e.is_signed
        and e.from_type == Convert.TYPE_INT
        and e.to_type == Convert.TYPE_INT
    ):
        # zext(p) == zext(q) iff p == q
        e = e.operand
    if not (isinstance(e, BinaryOp) and e.signed and e.op not in FLOAT_FLAGGED_OPS):
        return None
    w, c = e.operands
    if e.op in (BinaryOpKind.CmpLT, BinaryOpKind.CmpGE) and _const(c) == 0:
        return w, e.op == BinaryOpKind.CmpGE
    if e.op in (BinaryOpKind.CmpLE, BinaryOpKind.CmpGT) and _const(c) == (1 << c.bits) - 1:
        return w, e.op == BinaryOpKind.CmpGT
    return None


def _sign_xor(e: BinaryOp) -> tuple[Expression, Expression, bool] | None:
    """Return `(v, w, negated)` when `e` is `(v <s 0) != (w <s 0)` or its negation."""
    if e.op in FLOAT_FLAGGED_OPS:
        return None
    if e.op in (BinaryOpKind.CmpNE, BinaryOpKind.CmpEQ, BinaryOpKind.Xor) and e.bits == 1:
        p, q = _sign_test(e.operands[0]), _sign_test(e.operands[1])
        if p is None or q is None:
            return None
        return p[0], q[0], p[1] ^ q[1] ^ (e.op == BinaryOpKind.CmpEQ)
    # `(p || q) && (!p || !q)` is `p != q`, and `(p && q) || (!p && !q)` is `p == q`
    inner = {BinaryOpKind.LogicalAnd: BinaryOpKind.LogicalOr, BinaryOpKind.LogicalOr: BinaryOpKind.LogicalAnd}.get(e.op)
    if inner is None:
        return None
    tests = []
    for half in e.operands:
        if not (isinstance(half, BinaryOp) and half.op == inner):
            return None
        p, q = _sign_test(half.operands[0]), _sign_test(half.operands[1])
        if p is None or q is None:
            return None
        tests.append((p, q))
    (p0, q0), (p1, q1) = tests
    if not (_same(p0[0], p1[0]) and _same(q0[0], q1[0])):
        p1, q1 = q1, p1
    if not (_same(p0[0], p1[0]) and _same(q0[0], q1[0])) or p0[1] == p1[1] or q0[1] == q1[1]:
        return None
    return p0[0], q0[0], p0[1] ^ q0[1] ^ (e.op == BinaryOpKind.LogicalOr)


class SignOverflowCompare(PeepholeOptimizationExprBase):
    """
    Rewrite the x86 "less" condition, SF != OF, over a subtraction or an addition to one signed comparison::

        ((a - b) <s 0) != (((a ^ b) & (a ^ (a - b))) <s 0)  ==>  a <s b
        ((a + ~b) <s 0) != (((a ^ b) & (a ^ (a + ~b))) <s 0)  ==>  a <=s b

    `==` or the complemented result gives the negation. A NOR-based VM subtracts with `~(~a + b)`.
    The sign difference of the operands may be written `~(x ^ y)`, the result may be in any linear form, a sign test
    may be `>= 0` or zero-extended as `Conv(1->32, w <s 0)`, and the inequality may be `(p || q) && (!p || !q)`.
    """

    __slots__ = ()

    NAME = "SF != OF => signed comparison"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        signs = _sign_xor(expr)
        if signs is None or signs[0].bits != signs[1].bits:
            return None
        for r, ov in (signs[:2], signs[1::-1]):
            hit = self._less(_Linear.of(r), ov)
            if hit is not None:
                op, a, b = hit
                return self._cmp(_NEGATED[op] if signs[2] else op, a, b, expr)
        return None

    def _less(self, res: _Linear, ov: Expression) -> tuple[BinaryOpKind, Expression, Expression] | None:
        """Return `(op, a, b)` where `sign(res) != sign(ov)` is `a op b`, when `ov` is the overflow of `res`."""
        ov = _strip(ov)
        if not (isinstance(ov, BinaryOp) and ov.op == BinaryOpKind.And and ov.operands[0].bits == ov.operands[1].bits):
            return None
        for p, q in (ov.operands, ov.operands[::-1]):
            # `q` is an operand xored with the result, and `p` says that the operands differ in sign
            qq = _xor(q)
            if qq is None:
                continue
            differ = _xor(p)
            if differ is None:
                inner = _complemented(p)
                same_sign = None if inner is None else _xor(inner)
                if same_sign is None:
                    continue
                x, y = same_sign
                if _const(x) is not None or (_complemented(x) is not None and _const(y) is None):
                    x, y = y, x
                differ = x, self._complement(y)
            for a, b in (differ, differ[::-1]):
                la, lb = _Linear.of(a), _Linear.of(b)
                for operand, result in (qq, qq[::-1]):
                    lo, lr = _Linear.of(operand), _Linear.of(result)
                    # `a - b` overflows when the sign of `a` differs from the signs of `b` and of the result
                    if lr.equals(la.minus(lb)) and lo.equals(la):
                        op = BinaryOpKind.CmpLT
                    # for `a + ~b`, the true sum is negative iff `a <= b`
                    elif lr.equals(la.plus(lb.complement())) and (lo.equals(la) or lo.equals(lb.complement())):
                        op = BinaryOpKind.CmpLE
                    else:
                        continue
                    if res.equals(lr):
                        return op, a, b
                    if res.equals(lr.complement()):
                        return _NEGATED[op], a, b
        return None

    def _complement(self, x: Expression) -> Expression:
        c = _const(x)
        if c is not None:
            return Const(self.manager.next_atom(), ~c & ((1 << x.bits) - 1), x.bits, **x.tags)
        inner = _complemented(x)
        if inner is not None:
            return inner
        return UnaryOp(self.manager.next_atom(), UnaryOpKind.BitwiseNeg, x, bits=x.bits, **x.tags)

    def _cmp(self, op: BinaryOpKind, a: Expression, b: Expression, expr: BinaryOp) -> BinaryOp:
        # `~a op ~b` is `b op a`
        if (_complemented(a) is not None or _complemented(b) is not None) and all(
            _const(e) is not None or _complemented(e) is not None for e in (a, b)
        ):
            a, b = self._complement(b), self._complement(a)
        if _const(a) is not None:
            op, a, b = _MIRROR[op], b, a
        return BinaryOp(expr.idx, op, [a, b], True, bits=1, **expr.tags)


class SignOverflowCompareOfCopies(SignOverflowCompare):
    """
    SignOverflowCompare for the case where the sign test and the overflow test use two copies of one value.
    For example, with `w = v`, the sign of `v + c` is compared with the overflow of `w + c`.
    A devirtualized VM computes the flags word from a copy of the operand.
    We read each copy as the variable that it is a copy of.
    """

    __slots__ = ()

    NAME = "SF != OF over copies of one variable => signed comparison"

    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if block_defs is None or block is None or stmt_idx is None or _sign_xor(expr) is None:
            return None
        if super().optimize(expr) is not None:
            # only one variable is involved, so we keep its name
            return None
        vvars: list[VirtualVariable] = []
        if not _pure_vvars(expr, vvars):
            return None
        reader = VVarDefReader(block_defs, frame_regs(self))
        use = block, stmt_idx
        roots: dict[int, VirtualVariable] = {}
        for v in vvars:
            if v.varid in roots:
                continue
            root, at = v, use
            while True:
                r = reader.read(root, at)
                if r is None or not isinstance(r[0], VirtualVariable):
                    break
                root, at = r
            if root is not v and reader.stable(root, use):
                roots[v.varid] = root
        return super().optimize(self._renamed(expr, roots)) if roots else None

    def _renamed(self, e: Expression, roots: dict[int, VirtualVariable]) -> Expression:
        if isinstance(e, VirtualVariable):
            return roots.get(e.varid, e)
        if isinstance(e, BinaryOp):
            ops = [self._renamed(o, roots) for o in e.operands]
            return BinaryOp(e.idx, e.op, ops, e.signed, bits=e.bits, **e.tags)
        if isinstance(e, UnaryOp):
            return UnaryOp(e.idx, e.op, self._renamed(e.operand, roots), bits=e.bits, **e.tags)
        if isinstance(e, Convert):
            return Convert(
                e.idx,
                e.from_bits,
                e.to_bits,
                e.is_signed,
                self._renamed(e.operand, roots),
                from_type=e.from_type,
                to_type=e.to_type,
                rounding_mode=e.rounding_mode,
                **e.tags,
            )
        return e


class OrderedOrEqual(PeepholeOptimizationExprBase):
    """
    Rewrite `(a < b) || (a == b)` to `a <= b` and `(a >= b) && (a != b)` to `a > b`, signed or unsigned.
    The equality can be in any linear spelling, such as `a - b == 0` or `~(~a + b) == 0`, or be `a ^ b == 0`.
    """

    __slots__ = ()

    NAME = "(a < b) || (a == b) => a <= b"
    expr_classes = (BinaryOp,)

    _RULES = {
        BinaryOpKind.LogicalOr: (
            BinaryOpKind.CmpEQ,
            {BinaryOpKind.CmpLT: BinaryOpKind.CmpLE, BinaryOpKind.CmpGT: BinaryOpKind.CmpGE},
        ),
        BinaryOpKind.LogicalAnd: (
            BinaryOpKind.CmpNE,
            {BinaryOpKind.CmpGE: BinaryOpKind.CmpGT, BinaryOpKind.CmpLE: BinaryOpKind.CmpLT},
        ),
    }

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        rule = self._RULES.get(expr.op)
        if rule is None:
            return None
        eq_op, merged = rule
        for i in (0, 1):
            order, eq = expr.operands[i], expr.operands[1 - i]
            if not (isinstance(order, BinaryOp) and order.op in merged):
                continue
            if not (isinstance(eq, BinaryOp) and eq.op == eq_op):
                continue
            a, b = order.operands
            p, q = eq.operands
            if not a.bits == b.bits == p.bits == q.bits:
                continue
            xored = _xor(p) if _const(q) == 0 else _xor(q) if _const(p) == 0 else None
            if xored is not None:
                p, q = xored
            # `p == q` iff `a == b` when `p - q` is `a - b` or `b - a`
            want = _Linear.of(a).minus(_Linear.of(b))
            diff = _Linear.of(p).minus(_Linear.of(q))
            if diff.equals(want) or diff.equals(want.scaled(-1)):
                return BinaryOp(expr.idx, merged[order.op], [a, b], order.signed, bits=order.bits, **order.tags)
        return None


class ComplementCompare(PeepholeOptimizationExprBase):
    """
    Rewrite `~a < ~b` to `b < a` and `~a < C` to `a > ~C`, for every ordered comparison, signed or unsigned.
    """

    __slots__ = ()

    NAME = "~a < ~b => b < a"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op not in _MIRROR:
            return None
        a, b = expr.operands
        if a.bits != b.bits:
            return None
        flipped = []
        for e in (a, b):
            c = _const(e)
            inner = _complemented(e)
            if c is not None:
                flipped.append(Const(self.manager.next_atom(), ~c & ((1 << e.bits) - 1), e.bits, **e.tags))
            elif inner is not None:
                flipped.append(inner)
            else:
                return None
        if _const(a) is not None and _const(b) is not None:
            return None
        return BinaryOp(expr.idx, _MIRROR[expr.op], flipped, expr.signed, bits=expr.bits, **expr.tags)
