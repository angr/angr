# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import itertools
import random
import unittest

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert, Register, UnaryOp
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations.division_proof import _floor_eq, prove_division


def _sx(v: int, n: int) -> int:
    v &= (1 << n) - 1
    return v - (1 << n) if v >> (n - 1) else v


def _tdiv(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def _src(e) -> str:
    """Return Python source for the unsigned value of `e` in terms of `v`, the value of the only register."""
    m = (1 << e.bits) - 1
    if isinstance(e, Const):
        return str(e.value & m)
    if isinstance(e, Register):
        return f"(v&{m})"
    if isinstance(e, Convert):
        a = _src(e.operand)
        return f"(S({a},{e.from_bits})&{m})" if e.to_bits > e.from_bits and e.is_signed else f"({a}&{m})"
    if isinstance(e, UnaryOp):
        return f"((-{_src(e.operand)})&{m})"
    a, b = (_src(o) for o in e.operands)
    ab, bb = (o.bits for o in e.operands)
    if e.op == BinaryOpKind.Div:
        return f"(T(S({a},{ab}),S({b},{bb}))&{m})" if e.signed else f"(({a}//{b})&{m})"
    if e.op == BinaryOpKind.Mull:
        return f"((S({a},{ab})*S({b},{bb}))&{m})" if e.signed else f"(({a}*{b})&{m})"
    if e.op == BinaryOpKind.Sar:
        return f"((S({a},{ab})>>{b})&{m})"
    sym = {
        BinaryOpKind.Add: "+",
        BinaryOpKind.Sub: "-",
        BinaryOpKind.Mul: "*",
        BinaryOpKind.And: "&",
        BinaryOpKind.Shr: ">>",
    }[e.op]
    return f"(({a}{sym}{b})&{m})"


def _fn(e):
    return eval("lambda v: " + _src(e), {"S": _sx, "T": _tdiv})  # pylint:disable=eval-used


def _smagic(d: int, n: int) -> tuple[int, int]:
    """Return the signed magic of d > 1, which is the n-bit multiplier and the shift after the high half."""
    for s in range(1, n):
        m = (1 << (n - 1 + s)) // d + 1
        if m * d - (1 << (n - 1 + s)) <= (1 << s) and m < (1 << n):
            return m, s - 1
    raise ValueError(d)


def _umagic(d: int, n: int) -> tuple[int, int, bool]:
    """
    Return the unsigned magic as the low n bits of the multiplier, the shift after the high half and the add-back flag.
    """
    for s in range(n + 1):
        m = -(-(1 << (n + s)) // d)
        if m * d - (1 << (n + s)) <= (1 << s):
            return (m, s, False) if m < (1 << n) else (m - (1 << n), s, True)
    raise ValueError(d)


class _B:
    def __init__(self, n: int):
        self.m = Manager()
        self.n = n
        self.x = Register(self.m.next_atom(), 16, n)

    def c(self, v, bits):
        return Const(self.m.next_atom(), v & ((1 << bits) - 1), bits)

    def op(self, name, a, b, bits=None, signed=False):
        return BinaryOp(self.m.next_atom(), name, [a, b], signed, bits=a.bits if bits is None else bits)

    def conv(self, e, to, signed=False):
        return Convert(self.m.next_atom(), e.bits, to, signed, e)

    def hi(self, product, extra=0, arithmetic=False):
        return self.conv(
            self.op(BinaryOpKind.Sar if arithmetic else BinaryOpKind.Shr, product, self.c(self.n + extra, 8)), self.n
        )

    def mul(self, x, mult, form, signed):
        n = self.n
        if form == "mull":
            return self.op(BinaryOpKind.Mull, x, self.c(mult, n), bits=2 * n, signed=signed)
        return self.op(
            BinaryOpKind.Mul, self.conv(x, 2 * n, form == "sext"), self.c(_sx(mult, n) if signed else mult, 2 * n)
        )


def _signed_shapes(n: int, d: int):
    """Yield `(name, builder, sequence)` for lowerings of `x /s d` and for near misses of the lowerings."""
    mult, s = _smagic(abs(d), n)
    addback = mult >> (n - 1) == 1
    for form, corr, fold, logical, wide in itertools.product(
        ("mull", "sext", "zext"),
        ("sub_sar", "sar_sub", "add_shr", "add_psign", "none", "add_sar"),
        (0, 1),
        (0, 1),
        (0, 1),
    ):
        b = _B(n)
        x = b.x
        fold = int(fold and not addback)
        t = b.op(
            BinaryOpKind.Shr if logical else BinaryOpKind.Sar,
            b.mul(x, mult, form, True),
            b.c(n + (s if fold else 0), 8),
        )
        if not wide:
            t = b.conv(t, n)
        xw = b.conv(x, 2 * n, True) if wide else x
        if addback:
            t = b.op(BinaryOpKind.Add, t, xw)
        if s and not fold:
            t = b.op(BinaryOpKind.Sar, t, b.c(s, 8))
        sign = b.op(BinaryOpKind.Sar, x, b.c(n - 1, 8))
        if corr == "sub_sar":
            q = b.op(BinaryOpKind.Sub, t, b.conv(sign, 2 * n, bool(logical)) if wide else sign)
        elif corr == "sar_sub":
            q = b.op(BinaryOpKind.Sub, b.conv(sign, 2 * n, True) if wide else sign, t)
        elif corr == "add_shr":
            lsb = b.op(BinaryOpKind.Shr, x, b.c(n - 1, 8))
            q = b.op(BinaryOpKind.Add, t, b.conv(lsb, 2 * n) if wide else lsb)
        elif corr == "add_psign":
            ps = b.op(BinaryOpKind.Shr, b.mul(x, mult, form, True), b.c(2 * n - 1, 8))
            q = b.op(BinaryOpKind.Add, t, ps if wide else b.conv(ps, n))
        elif corr == "add_sar":
            q = b.op(BinaryOpKind.Add, t, b.conv(sign, 2 * n, True) if wide else sign)
        else:
            q = t
        if wide:
            q = b.conv(q, n)
        name = f"s{n} d={d} {form} {corr} fold={fold} logical={logical} wide={wide}"
        yield name, b, q
        yield name + " sext result", b, b.conv(q, 2 * n, True)
        yield name + " zext result", b, b.conv(q, 2 * n, False)


def _unsigned_shapes(n: int, d: int):
    mult, s, add = _umagic(d, n)
    for form in ("mull", "zext", "sext"):
        b = _B(n)
        x = b.x
        if add:
            q = b.hi(b.mul(x, mult, form, False))
            t = b.op(
                BinaryOpKind.Add,
                b.op(BinaryOpKind.Shr, b.op(BinaryOpKind.Sub, x, q), b.c(1, 8)),
                b.hi(b.mul(x, mult, form, False)),
            )
            yield f"u{n} d={d} {form} addback", b, b.op(BinaryOpKind.Shr, t, b.c(s - 1, 8)) if s > 1 else t
            if form != "mull":
                # this shape subtracts at 2n bits and truncates before the shift
                b = _B(n)
                x = b.x
                q = b.op(BinaryOpKind.Shr, b.mul(x, mult, form, False), b.c(n, 8))
                half = b.op(BinaryOpKind.Shr, b.conv(b.op(BinaryOpKind.Sub, b.conv(x, 2 * n), q), n), b.c(1, 8))
                t = b.op(BinaryOpKind.Add, half, b.hi(b.mul(x, mult, form, False)))
                yield f"u{n} d={d} {form} addback wide", b, b.op(BinaryOpKind.Shr, t, b.c(s - 1, 8)) if s > 1 else t
            continue
        yield f"u{n} d={d} {form} folded", b, b.hi(b.mul(x, mult, form, False), s)
        e = b.hi(b.mul(x, mult, form, False))
        yield f"u{n} d={d} {form}", b, b.op(BinaryOpKind.Shr, e, b.c(s, 8)) if s else e
        yield f"u{n} d={d} {form} wide", b, b.op(BinaryOpKind.Shr, b.mul(x, mult, form, False), b.c(n + s, 8))
    # an even divisor shifts first, and the magic then only has to be exact below `2**(n - tz)`
    tz = (d & -d).bit_length() - 1
    odd = d >> tz
    if tz and odd > 1:
        for k in range(n, 2 * n):
            mult = -(-(1 << k) // odd)
            if mult < (1 << n):
                for form in ("mull", "zext"):
                    b = _B(n)
                    pre = b.op(BinaryOpKind.Shr, b.x, b.c(tz, 8))
                    yield f"u{n} d={d} {form} preshift k={k}", b, b.hi(b.mul(pre, mult, form, False), k - n)


def _inexact_shapes(n: int, d: int):
    """
    Yield fixed-point scalings by the floor or ceil of `2**k / d` for every k, which are divisions only for the right k.
    """
    for k, rnd in itertools.product(range(n, 2 * n), (0, 1)):
        mult = (1 << k) // d + rnd
        if not 1 < mult < (1 << (n - 1)):
            continue
        for kind in ("u", "s", "s wide", "psign"):
            b = _B(n)
            x = b.x
            if kind == "u":
                e = b.hi(b.mul(x, mult, "mull", False), k - n)
            else:
                t = b.op(BinaryOpKind.Sar, b.mul(x, mult, "sext", True), b.c(k, 8))
                sign = b.op(BinaryOpKind.Sar, x, b.c(n - 1, 8))
                if kind == "s":
                    e = b.op(BinaryOpKind.Sub, b.conv(t, n), sign)
                elif kind == "s wide":
                    e = b.conv(b.op(BinaryOpKind.Sub, t, b.conv(sign, 2 * n, True)), n)
                else:
                    ps = b.op(BinaryOpKind.Shr, b.mul(x, mult, "sext", True), b.c(2 * n - 1, 8))
                    e = b.op(BinaryOpKind.Add, b.conv(t, n), b.conv(ps, n))
            yield f"i{n} d={d} k={k} rnd={rnd} {kind}", b, e


class TestDivisionProof(unittest.TestCase):
    """
    A division only replaces a multiply-and-shift sequence by proof.
    We check the arithmetic core of the proof against brute force on small parameters.
    We check the recogniser on every 8-bit input of every shape that it accepts.
    """

    def test_floor_eq_agrees_with_brute_force(self):
        rng = random.Random(1)
        seen = {True: 0, False: 0}
        for _ in range(6000):
            k = rng.randrange(4, 14)
            d = rng.randrange(1, 40)
            a = max(1, -(-(1 << k) // d) + rng.choice((0, 0, 0, -1, 1, 2)))
            b = rng.choice((0, 0, rng.randrange(-(1 << k), 1 << k), a - 1, (1 << k) - 1))
            lo = rng.choice((0, 1, rng.randrange(0, 60)))
            hi = lo + rng.randrange(0, 300)
            want = all((a * y + b) >> k == y // d for y in range(lo, hi + 1))
            assert _floor_eq(a, b, k, d, lo, hi) == want, (a, b, k, d, lo, hi)
            seen[want] += 1
        assert min(seen.values()) > 300, seen

    def _check(self, shapes, bits: int, inputs=None):
        """Check that each accepted sequence equals its division on all inputs, and return the accepted names."""
        inputs = range(1 << bits) if inputs is None else inputs
        accepted = {}
        for name, b, e in shapes:
            out = prove_division(e, b.m)
            if out is None:
                continue
            assert out.bits == e.bits, name
            f0, f1 = _fn(e), _fn(out)
            bad = next((v for v in inputs if f0(v) != f1(v)), None)
            assert bad is None, f"{name}: {e} => {out} differs at {bad}"
            accepted[name] = out
        return accepted

    def test_accepted_8_bit_sequences_are_divisions_on_every_input(self):
        shapes = []
        for d in range(2, 128):
            shapes.extend(_unsigned_shapes(8, d))
            if d in {3, 5, 7, 10, 13, 25, 100, 127}:
                shapes.extend(_signed_shapes(8, d))
            if d in {3, 7, 10, 60}:
                shapes.extend(_inexact_shapes(8, d))
        accepted = self._check(shapes, 8)
        assert len(accepted) > 500, len(accepted)
        # a signed division needs the sign-extended dividend and its sign correction
        for name, out in accepted.items():
            div = out.operand if isinstance(out, Convert) else out
            if div.signed:
                assert " zext " not in name and " none " not in name and " add_sar " not in name, name
            elif name[0] == "u":
                assert " sext" not in name, name
        assert "s8 d=7 mull sub_sar fold=0 logical=0 wide=0" in accepted
        assert "s8 d=5 sext sub_sar fold=1 logical=0 wide=1" in accepted
        assert "s8 d=10 sext add_shr fold=0 logical=0 wide=0 sext result" in accepted
        assert "s8 d=3 sext add_psign fold=0 logical=0 wide=0" in accepted
        # unsigned divisions are accepted plain, with the add-back step, and after a pre-shift
        assert "u8 d=7 mull addback" in accepted and "u8 d=7 zext addback" in accepted
        assert "u8 d=7 zext addback wide" in accepted
        assert "u8 d=10 zext wide" in accepted
        assert any(n.startswith("u8 d=28 zext preshift") for n in accepted)

    def test_accepted_16_bit_sequences_are_divisions_on_every_input(self):
        shapes = []
        shapes.extend(_unsigned_shapes(16, 7))
        shapes.extend(s for s in _unsigned_shapes(16, 3600) if "preshift" in s[0] or "wide" in s[0])
        shapes.extend(s for s in _signed_shapes(16, 10) if " sext sub_sar " in s[0] and " wide=0" in s[0])
        shapes.extend(s for s in _signed_shapes(16, 7) if " mull sub_sar fold=0 logical=0" in s[0])
        accepted = self._check(shapes, 16)
        assert len(accepted) >= 12, len(accepted)

    def test_32_bit_sequences(self):
        edge = [0, 1, 2, 6, 7, 55, 56, 99, 100, 3599, 3600, 0x7FFFFFFF, 0x80000000, 0x80000001, 0xFFFFFFFB, 0xFFFFFFFF]
        rng = random.Random(2)
        edge += [rng.getrandbits(32) for _ in range(300)]
        # mov eax, 0x24924925; mul ecx; sub; shr 1; add; shr 2  ==  x /u 7
        got = self._check([s for s in _unsigned_shapes(32, 7) if "mull addback" in s[0]], 32, edge)
        (out,) = got.values()
        assert out.op == BinaryOpKind.Div and not out.signed and out.operands[1].value == 7
        # the same on a 64-bit register, with the masks and truncations that the lifter leaves between the steps
        m = Manager()
        v = Register(m.next_atom(), 16, 64)
        low = Convert(m.next_atom(), 64, 32, False, v)

        def op(name, a, b, bits=None):
            return BinaryOp(m.next_atom(), name, [a, b], False, bits=a.bits if bits is None else bits)

        def q():
            mull = op(
                BinaryOpKind.Mull, Const(m.next_atom(), 613566757, 32), Convert(m.next_atom(), 64, 32, False, v), 64
            )
            return op(BinaryOpKind.Shr, mull, Const(m.next_atom(), 32, 8))

        def mask(e):
            return op(BinaryOpKind.And, e, Const(m.next_atom(), 0xFFFFFFFF, 64))

        half = op(BinaryOpKind.Shr, mask(op(BinaryOpKind.Sub, mask(v), q())), Const(m.next_atom(), 1, 8))
        half = Convert(m.next_atom(), 64, 32, False, half)
        e = op(
            BinaryOpKind.Shr,
            op(BinaryOpKind.Add, half, Convert(m.next_atom(), 64, 32, False, q())),
            Const(m.next_atom(), 2, 8),
        )
        out = prove_division(e, m)
        assert out is not None and out.op == BinaryOpKind.Div and not out.signed and out.operands[1].value == 7
        assert out.operands[0].likes(low)
        f0, f1 = _fn(e), _fn(out)
        assert all(f0(x | hi << 32) == f1(x | hi << 32) for x in edge for hi in (0, 1, 0xFFFFFFFF))
        # shr edi, 2; imul rax, rdi, 0x24924925; shr rax, 32  ==  (x >> 2) /u 7
        b = _B(32)
        pre = b.op(BinaryOpKind.Shr, b.x, b.c(2, 8))
        e = b.hi(b.mul(pre, 0x24924925, "zext", False))
        out = prove_division(e, b.m)
        assert (
            out is not None and out.op == BinaryOpKind.Div and out.operands[0].likes(pre) and out.operands[1].value == 7
        )
        # the same multiplier on a dividend that can have its high bits set is not a division
        b = _B(32)
        assert prove_division(b.hi(b.mul(b.x, 0x24924925, "zext", False)), b.m) is None
        # `floor(2**37 / 3600)` is not a magic number, because the sequence gives 0 for x == 3600
        b = _B(32)
        t = b.conv(b.op(BinaryOpKind.Sar, b.mul(b.x, (1 << 37) // 3600, "sext", True), b.c(37, 8)), 32)
        assert prove_division(b.op(BinaryOpKind.Sub, t, b.op(BinaryOpKind.Sar, b.x, b.c(31, 8))), b.m) is None
        # `hi(P) + (P >> 63)` with logical shifts is not `x / 5` for negative x
        b = _B(32)
        e = b.op(
            BinaryOpKind.Add,
            b.conv(b.op(BinaryOpKind.Shr, b.mul(b.x, 0x66666667, "sext", True), b.c(33, 8)), 32),
            b.conv(b.op(BinaryOpKind.Shr, b.mul(b.x, 0x66666667, "sext", True), b.c(63, 8)), 32),
        )
        out = prove_division(e, b.m)
        assert out is None or all(_fn(out)(v) == _fn(e)(v) for v in edge)
        # `x /s 1000` with the quotient kept at 64 bits is the sign-extended signed division
        b = _B(32)
        e = b.op(
            BinaryOpKind.Sub,
            b.op(BinaryOpKind.Sar, b.mul(b.x, 274877907, "sext", True), b.c(38, 8)),
            b.conv(b.op(BinaryOpKind.Sar, b.x, b.c(31, 8)), 64, True),
        )
        out = prove_division(e, b.m)
        assert isinstance(out, Convert) and out.is_signed and out.operand.signed
        assert out.operand.operands[1].value == 1000
        # a negative divisor: (x >>a 31) - hi(x * M)  ==  x /s -3
        (out,) = self._check(
            [s for s in _signed_shapes(32, 3) if s[0] == "s32 d=3 sext sar_sub fold=0 logical=0 wide=0"], 32, edge
        ).values()
        assert out.signed and _sx(out.operands[1].value, 32) == -3
        # a one-bit value scaled and shifted back is not a division by one
        m = Manager()
        bit = Register(m.next_atom(), 16, 1)
        wide = Convert(m.next_atom(), 1, 32, False, bit)
        mul = BinaryOp(m.next_atom(), BinaryOpKind.Mul, [wide, Const(m.next_atom(), 2, 32)], False)
        shr = BinaryOp(m.next_atom(), BinaryOpKind.Shr, [mul, Const(m.next_atom(), 1, 8)], False, bits=32)
        assert prove_division(shr, m) is None
        # a 64-bit register that is multiplied directly may hold more than 32 bits, so we cannot prove a division
        m = Manager()
        x = Register(m.next_atom(), 16, 64)
        mul = BinaryOp(m.next_atom(), BinaryOpKind.Mul, [Const(m.next_atom(), 0xCCCCCCCD, 64), x], False, bits=64)
        shr = BinaryOp(m.next_atom(), BinaryOpKind.Shr, [mul, Const(m.next_atom(), 34, 8)], False, bits=64)
        assert prove_division(shr, m) is None
        # the range is known when the definition shows that the register holds a zero-extended 32-bit value
        out = prove_division(shr, m, lambda e: 0xFFFFFFFF00000000 if e.likes(x) else 0)
        assert out is not None and out.op == BinaryOpKind.Div and not out.signed and out.bits == 64
        assert out.operands[0].likes(x) and out.operands[1].value == 5
        assert all(_fn(shr)(v) == _fn(out)(v) for v in edge)
        # 31 known-zero bits are not enough for this multiplier
        assert prove_division(shr, m, lambda e: 0xFFFFFFFE00000000 if e.likes(x) else 0) is None

    def test_div_simplifier_pass_divides_only_by_proof(self):
        import angr  # pylint:disable=import-outside-toplevel
        from angr.analyses.decompiler.optimization_passes.div_simplifier import (  # pylint:disable=import-outside-toplevel
            DivSimplifierAILEngine,
        )

        proj = angr.load_shellcode(b"\x90", "AMD64")
        rng = random.Random(3)
        edge = [0, 1, 2, 3, 5, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 1 << 32, (1 << 33) + 2, (1 << 63) - 1, 1 << 63]
        edge += [(1 << 64) - 1, (1 << 64) - 3] + [rng.getrandbits(64) for _ in range(200)]
        # on a 64-bit x, `(x * 0x55555556) >> 32` is `x / 3` only below 2**31, and `(x * 0xAAAAAAAB) >> 33` is `x / 3`
        # only below 2**32
        for mult, shift in ((0x55555556, 32), (0xAAAAAAAB, 33)):
            m = Manager()
            x = Register(m.next_atom(), 16, 64)
            mul = BinaryOp(m.next_atom(), BinaryOpKind.Mul, [x, Const(m.next_atom(), mult, 64)], False, bits=64)
            shr = BinaryOp(m.next_atom(), BinaryOpKind.Shr, [mul, Const(m.next_atom(), shift, 8)], False, bits=64)
            out = DivSimplifierAILEngine(proj, m)._expr(shr)
            f0, f1 = _fn(shr), _fn(out)
            assert all(f0(v) == f1(v) for v in edge), out
        # the output of the pass for each 32-bit shape has the value of the shape
        edge32 = [v & 0xFFFFFFFF for v in edge]
        for d in (3, 7, 10):
            for name, b, e in itertools.chain(_unsigned_shapes(32, d), _signed_shapes(32, d)):
                out = DivSimplifierAILEngine(proj, b.m)._expr(e)
                f0, f1 = _fn(e), _fn(out)
                assert all(f0(v) == f1(v) for v in edge32), f"{name}: {out}"


if __name__ == "__main__":
    unittest.main()
