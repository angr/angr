"""
Evaluate a C expression tree of the code generator in the way that C evaluates the printed text.
The evaluation applies integer promotions and usual arithmetic conversions, and gives each literal the type of its
spelling.
Variables take their values from `env` by `c_repr`. Each variable is read with its declared type.
"""

from __future__ import annotations

from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CConstant, CTypeCast, CUnaryOp
from angr.sim_type import SimTypePointer
from angr.utils.types import unpack_typeref


def _wrap(v: int, bits: int, signed: bool) -> int:
    v &= (1 << bits) - 1
    return v - (1 << bits) if signed and v >> (bits - 1) else v


def _ty(ty) -> tuple[int, bool]:
    ty = unpack_typeref(ty)
    if isinstance(ty, SimTypePointer):
        return 64, False
    return ty.size, bool(ty.signed)


def _promote(v: int, bits: int, signed: bool) -> tuple[int, int, bool]:
    return (v, 32, True) if bits < 32 else (v, bits, signed)


def c_eval(e, env: dict[str, int], declared: dict | None = None) -> tuple[int, int, bool]:
    """
    Return the value, the number of bits and the signedness of the expression in C.
    `declared` maps the `c_repr` of a variable to the declared type of the variable.
    """
    if not isinstance(e, CConstant) and e.c_repr() in env:
        # an opaque operand that has a value in `env`, like a variable
        bits, signed = _ty((declared or {}).get(e.c_repr(), e.type))
        return _wrap(env[e.c_repr()], bits, signed), bits, signed
    if isinstance(e, CConstant) and e.c_repr() == "(-0x7fffffffffffffff - 1)":
        return -(1 << 63), 64, True
    if isinstance(e, CConstant):
        text = e.c_repr().lstrip("-").lower()
        value = int(text, 16 if text.startswith("0x") else 10)
        # The magnitude of the literal decides its type. A minus sign negates the literal in that type.
        if value < 1 << 31:
            bits, signed = 32, True
        elif text.startswith("0x") and value < 1 << 32:
            bits, signed = 32, False
        else:
            bits, signed = (64, True) if value < 1 << 63 else (64, False)
        if e.c_repr().startswith("-"):
            value = _wrap(-value, bits, signed)
        return value, bits, signed
    if isinstance(e, CTypeCast):
        v, _, _ = c_eval(e.expr, env, declared)
        bits, signed = _ty(e.dst_type)
        return _wrap(v, bits, signed), bits, signed
    if isinstance(e, CUnaryOp):
        v, bits, signed = _promote(*c_eval(e.operand, env, declared))
        if e.op == "Not":
            return int(v == 0), 32, True
        r = {"Neg": -v, "BitwiseNeg": ~v}[e.op]
        return _wrap(r, bits, signed), bits, signed
    if isinstance(e, CBinaryOp):
        a, ab, asg = _promote(*c_eval(e.lhs, env, declared))
        b, bb, bsg = _promote(*c_eval(e.rhs, env, declared))
        if e.op in {"Rol", "Ror"}:
            # the rotation macros rotate at the width of the unpromoted type of their first operand
            v, w, sg = c_eval(e.lhs, env, declared)
            v &= (1 << w) - 1
            k = b % w if e.op == "Rol" else (w - b % w) % w
            r = ((v << k) | (v >> (w - k))) & ((1 << w) - 1) if k else v
            return _wrap(r, w, sg), w, sg
        if e.op in {"Shl", "Shr", "Sar"}:
            r = a << b if e.op == "Shl" else _wrap(a, ab, asg) >> b
            return _wrap(r, ab, asg), ab, asg
        bits = max(ab, bb)
        signed = (asg and bsg) if ab == bb else (asg if ab > bb else bsg)
        a, b = _wrap(a, bits, signed), _wrap(b, bits, signed)
        if e.op.startswith("Cmp"):
            cmp = {"EQ": a == b, "NE": a != b, "LT": a < b, "LE": a <= b, "GT": a > b, "GE": a >= b}[e.op[3:5]]
            return int(cmp), 32, True
        if e.op in {"Div", "Mod"}:
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            r = q if e.op == "Div" else a - q * b
        else:
            r = {"Add": a + b, "Sub": a - b, "Mul": a * b, "Mull": a * b, "And": a & b, "Or": a | b, "Xor": a ^ b}[e.op]
        return _wrap(r, bits, signed), bits, signed
    bits, signed = _ty((declared or {}).get(e.c_repr(), e.type))
    return _wrap(env[e.c_repr()], bits, signed), bits, signed


def c_value(e, env: dict[str, int], bits: int = 64, declared: dict | None = None) -> int:
    """The value of the expression converted to an unsigned integer of `bits` bits."""
    return c_eval(e, env, declared)[0] & ((1 << bits) - 1)
