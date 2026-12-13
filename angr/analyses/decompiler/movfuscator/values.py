"""Small, width-aware expression domain for table-driven i386 code.

Keep slices until adjacent writes are read back. In particular, recognize a
wide sum only when the high half consumes *that same* low half's carry.
"""

from __future__ import annotations

import operator
from dataclasses import dataclass, field
from typing import TypeGuard

from .tables import Unsupported

MASK = 0xFFFFFFFF
_OPERATORS = {
    "+": operator.add,
    "-": operator.sub,
    "^": operator.xor,
    "&": operator.and_,
    "|": operator.or_,
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
}


@dataclass(frozen=True, slots=True)
class Expr:
    """An immutable value with a size bound on its expanded expression tree."""

    op: str
    left: Expr | int | str | bytes | tuple
    right: Expr | int | tuple | bytes | None = None
    cost: int = field(init=False, repr=False)

    def __post_init__(self):
        cost = 1
        for arg in (self.left, self.right):
            for value in arg if isinstance(arg, tuple) else (arg,):
                if isinstance(value, Expr):
                    cost += value.cost
        if cost > 2048:
            raise Unsupported("expression too large")
        object.__setattr__(self, "cost", cost)

    @property
    def pair(self) -> tuple:
        """Metadata for a slice, partial register or the arms of a selector."""
        if not isinstance(self.right, tuple) or len(self.right) != 2:
            raise Unsupported("expected paired operands")
        return self.right


def is_op(value, *ops: str) -> TypeGuard[Expr]:
    return isinstance(value, Expr) and value.op in ops


def bound(value):
    """Unsigned upper bound used to prove every symbolic table index in range."""
    if isinstance(value, int):
        return value
    if value.op == "part":
        return (1 << (8 * value.pair[1])) - 1
    if value.op == "choice":
        return max(bound(v) for v in value.pair)
    if value.op == "packed" and isinstance(value.left, tuple):
        return (1 << (8 * len(value.left))) - 1
    if value.op in {"==", "!=", "<", "sign", "nonzero", "not", "bool&", "bool|"}:
        return 1
    if value.op in {"byte", "lane^", "lane&", "lane|"}:
        return 255
    if value.op == "invert":
        return 65535
    if value.op == "sum":
        return bound(value.left) + bound(value.right)
    if value.op == "carry":
        return bound(value.left) >> 16
    return MASK


def integer(value):
    if not isinstance(value, int):
        raise Unsupported("expected a concrete address or argument")
    return value


def binary(op, left, right):
    if isinstance(left, int) and isinstance(right, int):
        return _OPERATORS[op](left, right) & MASK
    if op in {"+", "|", "^", "&", "==", "!="} and isinstance(left, int):
        left, right = right, left
    if op in {"==", "!="} and bound(left) <= 1 and right in (0, 1):
        return left if (op == "==") == bool(right) else invert(left)
    if right == 0 and op in {"+", "-", "|", "^"}:
        return left
    if op in {"+", "-"} and isinstance(right, int):
        if op == "-":
            right = -right & MASK
        if is_op(left, "+") and isinstance(left.right, int):
            return binary("+", left.left, (left.right + right) & MASK)
        return Expr("+", left, right)
    return Expr(op, left, right)


def invert(value):
    if isinstance(value, int):
        return int(not value)
    if value.op == "not":
        return value.left
    if value.op in {"==", "!="}:
        return Expr("!=" if value.op == "==" else "==", value.left, value.right)
    return Expr("not", value)


def part(value, offset, size):
    """Read a little-endian byte or half word, including partial register reads."""
    mask = (1 << (8 * size)) - 1
    if isinstance(value, int):
        return (value >> (8 * offset)) & mask
    if offset == 0 and bound(value) <= mask:
        return value
    if is_op(value, "sum") and offset == 2:
        return Expr("carry", value)
    if is_op(value, "packed") and isinstance(value.left, tuple) and offset + size <= len(value.left):
        return value.left[offset] if size == 1 else Expr("packed", value.left[offset : offset + size])
    if is_op(value, "partial") and offset + size <= value.pair[0]:
        return part(value.left, offset, size)
    if is_op(value, "part") and offset + size <= value.pair[1]:
        return part(value.left, value.pair[0] + offset, size)
    if offset and bound(value) < 1 << (offset * 8):
        return 0
    return Expr("part", value, (offset, size))


def replace_low(previous, value, size):
    if size == 4 or bound(previous) < 1 << (size * 8):
        return value
    if isinstance(previous, int) and isinstance(value, int):
        return (previous & -(1 << (size * 8))) | value
    return Expr("partial", value, (size, previous))


def _source(pieces, size):
    """Reconstruct a word if these are exactly its ordered, contiguous slices."""
    if all(isinstance(p, int) for p in pieces):
        return sum(p << (8 * i * size) for i, p in enumerate(pieces))
    first = pieces[0]
    value = first.left if is_op(first, "part") else first
    if all(part(value, i * size, size) == piece for i, piece in enumerate(pieces)):
        return value
    raise Unsupported("mismatched word slices")


def _wide_sum(low, high):
    if not (is_op(low, "sum") and is_op(high, "sum") and high.right == part(low, 2, 2)):
        raise Unsupported("missing or inconsistent carry")
    lo, hi = low.left, high.left
    if not isinstance(low.right, int) or low.right not in (0, 1) or not is_op(lo, "sum") or not is_op(hi, "sum"):
        raise Unsupported("unrecognized half-word sum")
    x = _source((lo.left, hi.left), 2)
    if is_op(lo.right, "invert") and is_op(hi.right, "invert"):
        y = _source((lo.right.left, hi.right.left), 2)
        return binary("+", binary("-", x, y), (low.right - 1) & MASK)
    y = _source((lo.right, hi.right), 2)
    return binary("+", binary("+", x, y), low.right)


def combine(pieces):
    """Reassemble a 32-bit result from two halves or four independent lanes."""
    if len(pieces) == 2 and all(is_op(p, "part") and p.right == (0, 2) and is_op(p.left, "sum") for p in pieces):
        return _wide_sum(*(p.left for p in pieces))
    if len(pieces) == 4 and is_op(pieces[0], "lane|", "lane&", "lane^") and all(is_op(p, pieces[0].op) for p in pieces):
        x = _source([p.left for p in pieces], 1)
        y = _source([p.right for p in pieces], 1)
        return binary(pieces[0].op[-1], x, y)
    return _source(pieces, 4 // len(pieces))


def _nonzero(x, y):
    if is_op(x, "nonzero") or (x == 0 and not is_op(y, "nonzero")):
        x, y = y, x
    fragments = y.left if is_op(y, "nonzero") else () if y == 0 else None
    if not isinstance(fragments, tuple):
        raise Unsupported("unknown zero-test accumulator")
    fragments = (*fragments, x)
    if len(fragments) == 4:
        match fragments:
            case (
                Expr("part", Expr("sum") as low, (0, 1)),
                Expr("part", lo, (1, 1)),
                Expr("part", Expr("sum") as high, (0, 1)),
                Expr("part", hi, (1, 1)),
            ) if low == lo and high == hi:
                return binary("!=", _wide_sum(low, high), 0)
        return binary("!=", _source(fragments, 1), 0)
    return Expr("nonzero", fragments)


def lookup(name, x, y=None):
    """Evaluate a proven table operation, retaining narrow arithmetic until joined."""
    if name == "sum" and bound(x) + bound(y) < 1 << 17:
        return x + y if isinstance(x, int) and isinstance(y, int) else Expr("sum", x, y)
    if name == "invert" and bound(x) <= 65535:
        return x ^ 65535 if isinstance(x, int) else Expr("invert", x)
    if name == "not" and bound(x) <= 1:
        return invert(x)
    if bound(x) <= 255:
        if name == "sign":
            return x >> 7 if isinstance(x, int) else Expr(name, x)
        if name == "signed":
            return (x - 256 if x >= 128 else x) & MASK if isinstance(x, int) else Expr(name, x)
        if name == "nonzero" and bound(x) + bound(y) <= 256:
            return int(bool(x + y)) if isinstance(x, int) and isinstance(y, int) else _nonzero(x, y)
        if name in {"|", "^", "&", "==", "!="} and bound(y) <= 255:
            if (isinstance(x, int) and isinstance(y, int)) or name in {"==", "!="}:
                return binary(name, x, y)
            return Expr("lane" + name, x, y)
    raise Unsupported("table index outside verified domain")
