from __future__ import annotations

from angr.ailment.expression import ITE, BinaryOp, Const, Convert, Expression

from .base import PeepholeOptimizationExprBase
from .bool_scaled_mask import _int_const, _log2
from .vm_bool_select import same_value


def _shifted(expr: Expression) -> tuple[Expression, int]:
    """Split `x >> k` into `(x, k)`, and anything else into `(expr, 0)`. Bit 0 of `expr` is bit `k` of `x`."""
    if isinstance(expr, BinaryOp) and expr.op == "Shr" and expr.operands[0].bits == expr.bits:
        k = _int_const(expr.operands[1])
        if k is not None and 0 <= k < expr.bits:
            return expr.operands[0], k
    return expr, 0


def _masked(expr: Expression) -> tuple[Expression, int] | None:
    """Split `x & c` into `(x, c)`."""
    if isinstance(expr, BinaryOp) and expr.op == "And" and not expr.floating_point:
        for c, x in (expr.operands, expr.operands[::-1]):
            v = _int_const(c)
            if v is not None and x.bits == expr.bits:
                return x, v & ((1 << expr.bits) - 1)
    return None


def _tested_bit(cond: Expression) -> tuple[Expression, int] | None:
    """
    Return `(x, k)` when the 1-bit `cond` is bit `k` of `x`.
    The supported forms are `Conv(n->1, x >> k)`, `(x & 2^k) != 0` and `(x >> k & 1) != 0`.
    """
    if isinstance(cond, Convert):
        if cond.to_bits != 1 or cond.from_type != Convert.TYPE_INT or cond.to_type != Convert.TYPE_INT:
            return None
        return _shifted(cond.operand)
    if isinstance(cond, BinaryOp) and cond.op == "CmpNE":
        for z, e in (cond.operands, cond.operands[::-1]):
            if _int_const(z) == 0:
                m = _masked(e)
                k = None if m is None else _log2(m[1])
                if k is None:
                    return None
                x, shift = _shifted(m[0])
                return (x, k + shift) if k + shift < x.bits else None
    return None


def _bit_value(expr: Expression) -> tuple[Expression, int] | None:
    """Return `(x, k)` when `expr` is `(x >> k) & 1`, which is bit `k` of `x` as 0 or 1."""
    m = _masked(expr)
    if m is None or m[1] != 1:
        return None
    return _shifted(m[0])


class BitToMask(PeepholeOptimizationExprBase):
    """
    Rewrite a bit of x that is taken out and put back in place to a mask of x.

        (bit k of x) ? 2^k : 0   ==>  x & 2^k
        ((x >> k) & 1) * 2^k     ==>  x & 2^k     (also spelled << k)

    A devirtualized VM rebuilds its flags word from the previous flags word bit by bit this way.
    """

    __slots__ = ()

    NAME = "(x >> k & 1) << k => x & 2^k"
    expr_classes = (ITE, BinaryOp)

    def optimize(self, expr, **kwargs):
        src = None
        if isinstance(expr, ITE):
            k = _log2(_int_const(expr.iftrue))
            if k is not None and _int_const(expr.iffalse) == 0:
                src = _tested_bit(expr.cond)
        elif expr.op in {"Mul", "Shl"} and not expr.floating_point:
            op0, op1 = expr.operands
            if expr.op == "Mul":
                if isinstance(op0, Const):
                    op0, op1 = op1, op0
                k = _log2(_int_const(op1))
            else:
                k = _int_const(op1)
            if k is not None and op0.bits == expr.bits:
                src = _bit_value(op0)
        if src is None:
            return None
        x, bit = src
        if bit != k or x.bits != expr.bits or k >= expr.bits:
            return None
        mask = Const(self.manager.next_atom(), 1 << k, expr.bits)
        return BinaryOp(expr.idx, "And", [x, mask], False, bits=expr.bits, **expr.tags)


def _or_leaves(expr: BinaryOp) -> list[Expression] | None:
    """Get the operands of a chain of Or from left to right, or None when widths differ."""
    leaves: list[Expression] = []
    stack: list[Expression] = [expr]
    while stack:
        e = stack.pop()
        if isinstance(e, BinaryOp) and e.op == "Or" and not e.floating_point and e.bits == expr.bits:
            stack.extend(e.operands[::-1])
        elif e.bits != expr.bits:
            return None
        else:
            leaves.append(e)
    return leaves


class OrOfMasks(PeepholeOptimizationExprBase):
    """
    Use one mask per value in a chain of Or.

        (x & c1) | (x & c2)        ==>  x & (c1 | c2)
        ((x & c1) | y) & c2 | ...  is read as  (x & (c1 & c2)) | (y & c2) | ...
        x | (x & c)                ==>  x

    We only apply this optimization when values merge.
    """

    __slots__ = ()

    NAME = "(x & c1) | (x & c2) => x & (c1 | c2)"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != "Or" or expr.floating_point:
            return None
        leaves = _or_leaves(expr)
        if leaves is None:
            return None
        full = (1 << expr.bits) - 1
        # `(value, mask, tags)` in order of first appearance. The value of a constant is None.
        groups: list[list] = []

        def add(x: Expression | None, mask: int, tags) -> None:
            if not mask:
                return
            for g in groups:
                if (x is None and g[0] is None) or (x is not None and g[0] is not None and same_value(g[0], x)):
                    g[1] |= mask
                    return
            groups.append([x, mask, tags])

        parts = 0
        for leaf in leaves:
            c = _int_const(leaf)
            if c is not None:
                parts += 1
                add(None, c & full, leaf.tags)
                continue
            m = _masked(leaf)
            if m is None:
                parts += 1
                add(leaf, full, leaf.tags)
                continue
            inner = _or_leaves(m[0]) if isinstance(m[0], BinaryOp) and m[0].op == "Or" else None
            for part in inner or [m[0]]:
                parts += 1
                c = _int_const(part)
                pm = _masked(part)
                if c is not None:
                    add(None, c & m[1], leaf.tags)
                elif pm is not None:
                    add(pm[0], pm[1] & m[1], leaf.tags)
                else:
                    add(part, m[1], leaf.tags)
        if len(groups) >= parts:
            return None
        built: list[Expression] = []
        for x, mask, tags in groups:
            if x is None:
                built.append(Const(self.manager.next_atom(), mask, expr.bits, **tags))
            elif mask == full:
                built.append(x)
            else:
                c = Const(self.manager.next_atom(), mask, expr.bits)
                built.append(BinaryOp(self.manager.next_atom(), "And", [x, c], False, bits=expr.bits, **tags))
        if not built:
            return Const(expr.idx, 0, expr.bits, **expr.tags)
        out = built[0]
        for t in built[1:]:
            out = BinaryOp(self.manager.next_atom(), "Or", [out, t], False, bits=expr.bits, **expr.tags)
        return out


class InnerMaskUnderMask(PeepholeOptimizationExprBase):
    """
    Rewrite `((x & d) | y) & c` to `(x | y) & c` when `d` keeps every bit of `c`.
    """

    __slots__ = ()

    NAME = "((x & d) | y) & c => (x | y) & c"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        m = _masked(expr)
        if m is None or not (isinstance(m[0], BinaryOp) and m[0].op == "Or"):
            return None
        leaves = _or_leaves(m[0])
        if leaves is None:
            return None
        changed = False
        for i, leaf in enumerate(leaves):
            lm = _masked(leaf)
            if lm is not None and not m[1] & ~lm[1]:
                leaves[i] = lm[0]
                changed = True
        if not changed:
            return None
        out = leaves[0]
        for leaf in leaves[1:]:
            out = BinaryOp(self.manager.next_atom(), "Or", [out, leaf], False, bits=expr.bits, **m[0].tags)
        mask = Const(self.manager.next_atom(), m[1], expr.bits)
        return BinaryOp(expr.idx, "And", [out, mask], False, bits=expr.bits, **expr.tags)
