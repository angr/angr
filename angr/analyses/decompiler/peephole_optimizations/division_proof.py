# pylint:disable=too-many-return-statements,too-many-branches
"""
Recognize a division by a constant that a compiler lowered to a multiplication and shifts, and prove it.

We evaluate the sequence symbolically over its one unknown x, which is the dividend. The range [lo, hi] of x is known
from its width and its shape. We bring every subexpression to the form

    v(x) = floor((a * x + b[sign of x]) / 2**k)        (exact integers; b differs for x < 0, x == 0, x > 0)

together with the number of low bits m of the expression that are known to equal v(x).
Each rule below is an identity of integer arithmetic. Some machine operations are only the identity when a value
fits its width. We establish the fit from the exact range of v over [lo, hi].
A sequence is a division if and only if its final form equals trunc(x / d) or the unsigned quotient on every sign
piece, and `_floor_eq` decides this exactly. We leave a sequence alone when we cannot bring it to the form.
"""

from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert, Expression, UnaryOp, UnaryOpKind
from angr.utils.ail_float import FLOAT_FLAGGED_OPS

NEG, ZERO, POS = 0, 1, 2

# the multiplication of a lowered division is at most this many operators below the root of the sequence
_PATTERN_DEPTH = 12


class _Form:
    __slots__ = ("a", "b", "k", "m")

    def __init__(self, a: int, b: tuple[int, int, int], k: int, m: int):
        self.a = a
        self.b = b
        self.k = k
        self.m = m

    def at(self, piece: int, x: int) -> int:
        return (self.a * x + self.b[piece]) >> self.k


def _floor_eq(a: int, b: int, k: int, d: int, lo: int, hi: int) -> bool:
    """
    Check whether floor((a * y + b) / 2**k) == floor(y / d) for every y in [lo, hi], for a > 0, d > 0, 0 <= lo <= hi.

    We only check the equality at lo, at hi, and at the first and the last y whose remainder modulo d is 0 or d - 1.
    """
    e = d * a - (1 << k)
    top = d << k
    points = {lo, hi}
    first0 = lo + (-lo) % d
    last0 = hi - hi % d
    if first0 <= last0:
        points.update((first0, last0))
    first1 = lo + (d - 1 - lo) % d
    last1 = hi - (hi - (d - 1)) % d
    if first1 <= last1:
        points.update((first1, last1))
    return all(0 <= (y % d << k) + y * e + d * b < top for y in points)


class _Prover:
    def __init__(self, leaf: Expression, lo: int, hi: int, signed_consts: bool):
        self.leaf = leaf
        self.lo = lo
        self.hi = hi
        self.signed_consts = signed_consts
        # every constant factor seen so far is a power of two
        self.pow2_factors = True
        self.pieces: list[tuple[int, int, int]] = []
        if lo < 0:
            self.pieces.append((NEG, lo, min(hi, -1)))
        if lo <= 0 <= hi:
            self.pieces.append((ZERO, 0, 0))
        if hi > 0:
            self.pieces.append((POS, max(lo, 1), hi))

    # forms

    def _range(self, f: _Form, piece: tuple[int, int, int]) -> tuple[int, int]:
        i, lo, hi = piece
        v0, v1 = f.at(i, lo), f.at(i, hi)
        return (v0, v1) if v0 <= v1 else (v1, v0)

    def _wraps(self, f: _Form | None, bits: int, signed: bool) -> list[int] | None:
        """
        For each piece, return the multiple of 2**bits that brings the whole range of v into the signed or unsigned
        integers of that width. Return None if a piece does not fit.
        """
        if f is None or f.m < bits:
            return None
        low = -(1 << (bits - 1)) if signed else 0
        wraps = [0, 0, 0]
        for piece in self.pieces:
            mn, mx = self._range(f, piece)
            t = -((mn - low) >> bits)
            if mx + (t << bits) >= low + (1 << bits):
                return None
            wraps[piece[0]] = t
        return wraps

    def _read(self, f: _Form | None, bits: int, signed: bool) -> _Form | None:
        """Return the value of the low `bits` bits of f, read as a signed or an unsigned integer."""
        wraps = self._wraps(f, bits, signed)
        if wraps is None:
            return None
        b = [f.b[i] + (wraps[i] << (bits + f.k)) for i in range(3)]
        return self._norm(_Form(f.a, (b[0], b[1], b[2]), f.k, f.m))

    def _norm(self, f: _Form) -> _Form:
        # a value that is constant on every piece, such as a sign term, is represented by its constants
        if f.k == 0 and f.a == 0:
            return f
        b = [0, 0, 0]
        for piece in self.pieces:
            mn, mx = self._range(f, piece)
            if mn != mx:
                return f
            b[piece[0]] = mn
        return _Form(0, (b[0], b[1], b[2]), 0, f.m)

    @staticmethod
    def _neg(f: _Form) -> _Form:
        # -floor(u / 2**k) == floor((-u + 2**k - 1) / 2**k)
        r = (1 << f.k) - 1
        return _Form(-f.a, (r - f.b[0], r - f.b[1], r - f.b[2]), f.k, f.m)

    def _add(self, f: _Form | None, g: _Form | None, negate: bool = False) -> _Form | None:
        if f is None or g is None:
            return None
        if negate:
            g = self._neg(g)
        if g.k != 0:
            f, g = g, f
        if g.k != 0:
            return None
        # floor(u / 2**k) + i == floor((u + i * 2**k) / 2**k)
        k = f.k
        b = (f.b[0] + (g.b[0] << k), f.b[1] + (g.b[1] << k), f.b[2] + (g.b[2] << k))
        return self._norm(_Form(f.a + (g.a << k), b, k, min(f.m, g.m)))

    @staticmethod
    def _shift(f: _Form, j: int, bits: int) -> _Form:
        # floor(floor(u / 2**k) / 2**j) == floor(u / 2**(k + j))
        return _Form(f.a, f.b, f.k + j, bits)

    # expressions

    def eval(self, e: Expression) -> _Form | None:
        w = e.bits
        if w == self.leaf.bits and e.likes(self.leaf):
            return _Form(1, (0, 0, 0), 0, w)
        if isinstance(e, Const):
            if not isinstance(e.value, int):
                return None
            c = e.value & ((1 << w) - 1)
            return _Form(0, (c, c, c), 0, w)
        if isinstance(e, Convert):
            if e.from_type != Convert.TYPE_INT or e.to_type != Convert.TYPE_INT:
                return None
            f = self.eval(e.operand)
            if f is None:
                return None
            if e.to_bits <= e.from_bits:
                return _Form(f.a, f.b, f.k, min(f.m, e.to_bits))
            f = self._read(f, e.from_bits, bool(e.is_signed))
            return None if f is None else _Form(f.a, f.b, f.k, e.to_bits)
        if isinstance(e, UnaryOp):
            if e.op != UnaryOpKind.Neg:
                return None
            f = self.eval(e.operand)
            return None if f is None else self._neg(f)
        if not isinstance(e, BinaryOp) or e.op in FLOAT_FLAGGED_OPS:
            return None
        op = e.op
        o0, o1 = e.operands
        if op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
            r = self._add(self.eval(o0), self.eval(o1), op == BinaryOpKind.Sub)
            if r is None and op == BinaryOpKind.Add:
                r = self._add_back(o0, o1) or self._add_back(o1, o0)
            return r
        if op in {BinaryOpKind.Mul, BinaryOpKind.Mull}:
            if isinstance(o0, Const):
                o0, o1 = o1, o0
            if not isinstance(o1, Const) or not isinstance(o1.value, int):
                return None
            f = self.eval(o0)
            if op == BinaryOpKind.Mull:
                # We read the operands in the same way as the multiplication. The product is exact.
                signed = bool(e.signed)
                f = self._read(f, o0.bits, signed)
            else:
                signed = self.signed_consts
            if f is None or f.k != 0:
                return None
            c = o1.value & ((1 << o1.bits) - 1)
            if signed and c >> (o1.bits - 1):
                c -= 1 << o1.bits
            if c <= 0 or c & (c - 1):
                self.pow2_factors = False
            return _Form(f.a * c, (f.b[0] * c, f.b[1] * c, f.b[2] * c), 0, w if op == BinaryOpKind.Mull else f.m)
        if op in {BinaryOpKind.Shr, BinaryOpKind.Sar}:
            if not isinstance(o1, Const) or not isinstance(o1.value, int) or not 0 <= o1.value < w:
                return None
            # the shift divides all bits of its operand, which it reads as an unsigned or a signed integer
            f = self._read(self.eval(o0), w, op == BinaryOpKind.Sar)
            return None if f is None else self._norm(self._shift(f, o1.value, w))
        if op == BinaryOpKind.And:
            if isinstance(o0, Const):
                o0, o1 = o1, o0
            if not isinstance(o1, Const) or not isinstance(o1.value, int):
                return None
            mask = o1.value & ((1 << w) - 1)
            j = mask.bit_length()
            if mask != (1 << j) - 1 or j == 0:
                return None
            leaf = self.leaf
            truncation = isinstance(leaf, Convert) and leaf.to_bits < leaf.from_bits
            if j == leaf.bits and truncation and leaf.operand.likes(o0):
                # `y & mask` for `x = Conv(y)` is x zero-extended
                f = self._read(_Form(1, (0, 0, 0), 0, j), j, False)
                return None if f is None else _Form(f.a, f.b, f.k, w)
            f = self.eval(o0)
            if j == w:
                return f
            # the low j bits, zero-extended
            f = self._read(f, j, False)
            return None if f is None else _Form(f.a, f.b, f.k, w)
        return None

    def _add_back(self, half: Expression, q: Expression) -> _Form | None:
        """
        Handle `((x - q) >> 1) + q`, where floor(u / 2) + q == floor((u + 2 * q) / 2) for the u that the shift reads.
        """
        m = half.bits
        while True:
            if isinstance(half, Convert) and half.to_bits < half.from_bits:
                # the sum is taken modulo 2**m, so its terms may be truncated to m bits
                half = half.operand
            elif isinstance(half, BinaryOp) and half.op == BinaryOpKind.And and isinstance(half.operands[1], Const):
                # a mask that keeps every bit of what it masks
                mask = half.operands[1].value
                j = mask.bit_length() if isinstance(mask, int) else 0
                wraps = self._wraps(self.eval(half.operands[0]), j, False) if j and mask == (1 << j) - 1 else None
                if wraps is None or any(wraps):
                    return None
                half = half.operands[0]
            else:
                break
        while isinstance(q, Convert) and q.to_bits < q.from_bits:
            q = q.operand
        if not (isinstance(half, BinaryOp) and half.op == BinaryOpKind.Shr and isinstance(half.operands[1], Const)):
            return None
        if half.operands[1].value != 1:
            return None
        sub = half.operands[0]
        bits = sub.bits
        if isinstance(sub, Convert) and sub.to_bits < sub.from_bits:
            # the difference truncated to its low bits before the shift
            sub = sub.operand
        elif isinstance(sub, BinaryOp) and sub.op == BinaryOpKind.And and isinstance(sub.operands[1], Const):
            # the difference masked to its low bits before the shift
            mask = sub.operands[1].value
            bits = mask.bit_length() if isinstance(mask, int) else 0
            if bits == 0 or mask != (1 << bits) - 1:
                return None
            sub = sub.operands[0]
        if not (isinstance(sub, BinaryOp) and sub.op == BinaryOpKind.Sub):
            return None
        subtrahend = sub.operands[1]
        while isinstance(subtrahend, Convert) and subtrahend.to_bits < subtrahend.from_bits:
            subtrahend = subtrahend.operand
        if not subtrahend.likes(q):
            return None
        fx, fq = self.eval(sub.operands[0]), self.eval(q)
        # the shift reads u = x - q + t * 2**bits, which is the difference as an unsigned integer
        wraps = self._wraps(self._add(fx, fq, True), bits, False)
        total = self._add(fx, fq)
        if wraps is None or total is None:
            return None
        b = [total.b[i] + (wraps[i] << (bits + total.k)) for i in range(3)]
        return self._norm(_Form(total.a, (b[0], b[1], b[2]), total.k + 1, min(total.m, m)))

    # the division

    def division(self, root: Expression) -> tuple[int, bool, bool] | None:
        """
        Return the divisor, whether the division is signed, and whether the result is negated, if root is x / divisor
        on the whole range of x.
        """
        n = self.leaf.bits
        w = root.bits
        f = self.eval(root)
        if f is None or f.m < w or w < n:
            return None
        targets = (True, False) if self.lo < 0 else (False,)
        for signed in targets:
            g = self._read(f, w, signed)
            if g is None:
                continue
            if g.a == 0:
                # This is the top bit of x, which is 1 for x >= 2**(n - 1) as an unsigned integer. The top bit is
                # the quotient of x by 2**(n - 1) when it was computed by multiplying by a power of two.
                full = self.lo == -(1 << (n - 1)) and self.hi == -self.lo - 1
                if n > 1 and not signed and full and self.pow2_factors and g.b == (1, 0, 0):
                    return 1 << (n - 1), False, False
                continue
            negated = g.a < 0
            if negated:
                if not signed:
                    continue
                g = self._neg(g)
            q, rem = divmod(1 << g.k, g.a)
            for d in (q, q + 1) if rem else (q,):
                if 2 <= d < (1 << (n - 1 if signed else n)) and self._is_division(g, d, signed):
                    return d, signed, negated
        return None

    def _is_division(self, g: _Form, d: int, signed: bool) -> bool:
        n = self.leaf.bits
        for i, lo, hi in self.pieces:
            if i == ZERO:
                if g.at(ZERO, 0) != 0:
                    return False
            elif i == POS:
                if not _floor_eq(g.a, g.b[POS], g.k, d, lo, hi):
                    return False
            elif signed:
                # x = -y: v == -floor(y / d)  <=>  floor((a * y - b + 2**k - 1) / 2**k) == floor(y / d)
                if not _floor_eq(g.a, (1 << g.k) - 1 - g.b[NEG], g.k, d, -hi, -lo):
                    return False
            else:
                # x = y - 2**n, the dividend is y
                if not _floor_eq(g.a, g.b[NEG] - (g.a << n), g.k, d, lo + (1 << n), hi + (1 << n)):
                    return False
        return True


def _find_multiplicand(e: Expression, depth: int = 0) -> Expression | None:
    if depth > _PATTERN_DEPTH:
        return None
    if isinstance(e, Convert):
        return _find_multiplicand(e.operand, depth + 1)
    if not isinstance(e, BinaryOp):
        return None
    if e.op in {BinaryOpKind.Mul, BinaryOpKind.Mull}:
        o0, o1 = e.operands
        if isinstance(o0, Const):
            o0, o1 = o1, o0
        if not isinstance(o1, Const) or isinstance(o0, Const):
            return None
        while isinstance(o0, Convert) and o0.to_bits > o0.from_bits:
            o0 = o0.operand
        return o0
    if e.op in {BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Shr, BinaryOpKind.Sar, BinaryOpKind.And}:
        for o in e.operands:
            r = _find_multiplicand(o, depth + 1)
            if r is not None:
                return r
    return None


def _dividend_range(x: Expression, known_zeros=None) -> tuple[int, int]:
    """
    Return the values that x can take as a signed integer of its width.
    x is non-negative after a logical shift or a mask, or when its high bits are known to be zero from the definition
    of x.
    """
    n = x.bits
    if known_zeros is not None:
        zeros = known_zeros(x) & ((1 << n) - 1)
        if zeros >> (n - 1):
            # the largest value without the bits known to be zero
            return 0, ((1 << n) - 1) & ~zeros
    if isinstance(x, BinaryOp) and isinstance(x.operands[1], Const) and isinstance(x.operands[1].value, int):
        c = x.operands[1].value
        if x.op == BinaryOpKind.Shr and 0 < c < n:
            return 0, (1 << (n - c)) - 1
        if x.op == BinaryOpKind.And and 0 < c < (1 << (n - 1)):
            return 0, c
    return -(1 << (n - 1)), (1 << (n - 1)) - 1


def prove_division(expr: Expression, manager, known_zeros=None) -> Expression | None:
    """
    If expr is a lowered division of a subexpression x by a constant, return the division extended to the width of
    expr. Return None otherwise.
    `known_zeros(x)` returns the bits of an expression that are always zero according to the definitions of its
    variables.
    """
    if isinstance(expr, BinaryOp):
        if expr.op not in {BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Shr, BinaryOpKind.Sar}:
            return None
    elif not isinstance(expr, Convert):
        return None
    x = _find_multiplicand(expr)
    if x is None or x.bits > expr.bits:
        return None
    lo, hi = _dividend_range(x, known_zeros)
    for signed_consts in (False, True):
        r = _Prover(x, lo, hi, signed_consts).division(expr)
        if r is None:
            continue
        d, signed, negated = r
        n = x.bits
        if negated:
            d = (1 << n) - d
        div: Expression = BinaryOp(
            expr.idx, BinaryOpKind.Div, [x, Const(manager.next_atom(), d, n)], signed, bits=n, **expr.tags
        )
        if expr.bits != n:
            div = Convert(manager.next_atom(), n, expr.bits, signed, div, **expr.tags)
        return div
    return None
