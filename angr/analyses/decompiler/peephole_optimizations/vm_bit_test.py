from __future__ import annotations

from angr.ailment.expression import (
    ITE,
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
from .bool_scaled_mask import _int_const, _log2
from .flags_word_bit import VVarDefReader, frame_regs
from .known_bits import block_defs_resolver, known_bits
from .vm_bool_select import same_value

_MAX_DEPTH = 16

# Bit j of an expression. It is a constant bit, or `(v, negated)` which means `(v != 0) ^ negated`.
Bit = int | tuple[Expression, bool]


def _base_and_offset(expr: Expression) -> tuple[Expression, int]:
    """Split `a + c`, `a - c` or `c + a` into `(a, c)`, and anything else into `(expr, 0)`."""
    if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
        a, c = expr.operands
        if isinstance(c, Const) and isinstance(c.value, int) and a.bits == expr.bits:
            return a, c.value_int if expr.op == BinaryOpKind.Add else -c.value_int
        if expr.op == BinaryOpKind.Add and isinstance(a, Const) and isinstance(a.value, int) and c.bits == expr.bits:
            return c, a.value_int
    return expr, 0


def _nonzero_msb_operand(expr: Expression) -> Expression | None:
    """
    For `v | (v + (2^(n-1) - 1))` return `v`. The most significant bit of this expression is `v != 0`.
    `v` may be `a + c1` and the sum `a + c2` with `c2 - c1 == 2^(n-1) - 1` modulo `2^n`, which is the shape after
    constants are folded.
    """
    if not (isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Or):
        return None
    mask = (1 << expr.bits) - 1
    k = (1 << (expr.bits - 1)) - 1
    for v, s in (expr.operands, expr.operands[::-1]):
        if v.bits != expr.bits or s.bits != expr.bits:
            continue
        for v_base, v_off in ((v, 0), _base_and_offset(v)):
            for s_base, s_off in ((s, 0), _base_and_offset(s)):
                if (s_off - v_off) & mask == k and same_value(v_base, s_base):
                    return v
    return None


def bit_of(expr: Expression, j: int, depth: int = 0) -> Bit | None:
    """Get bit `j` of `expr` as a constant or a zero test, through bitwise operations, shifts and concatenations."""
    if depth > _MAX_DEPTH or not 0 <= j < expr.bits:
        return None
    if isinstance(expr, Const):
        return (expr.value_int >> j) & 1 if isinstance(expr.value, int) else None
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.BitwiseNeg and expr.operand.bits == expr.bits:
        b = bit_of(expr.operand, j, depth + 1)
        if b is None:
            return None
        return 1 - b if isinstance(b, int) else (b[0], not b[1])
    if isinstance(expr, Convert):
        if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
            return None
        if j < min(expr.from_bits, expr.to_bits):
            return bit_of(expr.operand, j, depth + 1)
        if expr.to_bits > expr.from_bits and not expr.is_signed:
            return 0
        return None
    if not isinstance(expr, BinaryOp) or expr.op in FLOAT_FLAGGED_OPS:
        return None
    op0, op1 = expr.operands
    if expr.op == BinaryOpKind.Concat:
        if j < op1.bits:
            return bit_of(op1, j, depth + 1)
        return bit_of(op0, j - op1.bits, depth + 1)
    if (
        expr.op in {BinaryOpKind.Shr, BinaryOpKind.Shl}
        and isinstance(op1, Const)
        and isinstance(op1.value, int)
        and op0.bits == expr.bits
    ):
        src = j + op1.value_int if expr.op == BinaryOpKind.Shr else j - op1.value_int
        if not 0 <= src < expr.bits:
            return 0
        return bit_of(op0, src, depth + 1)
    if expr.op in {BinaryOpKind.And, BinaryOpKind.Or} and op0.bits == expr.bits and op1.bits == expr.bits:
        for c, other in ((op0, op1), (op1, op0)):
            if isinstance(c, Const) and isinstance(c.value, int):
                cb = (c.value_int >> j) & 1
                if expr.op == BinaryOpKind.And:
                    return bit_of(other, j, depth + 1) if cb else 0
                return 1 if cb else bit_of(other, j, depth + 1)
        if expr.op == BinaryOpKind.Or and j == expr.bits - 1:
            v = _nonzero_msb_operand(expr)
            if v is not None:
                return v, False
    return None


class SingleBitZeroTest(PeepholeOptimizationExprBase):
    """
    Rewrite `(2^j & E) == 0` or `!= 0` to a zero test when bit `j` of `E` reduces to the most significant bit of
    `v | (v + 0x7f..f)`, which is `v != 0`. We look through bitwise operations, shifts and concatenations.
    A devirtualized VM computes ZF that way and branches on the bit.
    """

    __slots__ = ()

    NAME = "(2^j & E) == 0 => v == 0"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op not in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}:
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const):
            op0, op1 = op1, op0
        if not (isinstance(op1, Const) and op1.value == 0 and isinstance(op0, BinaryOp) and op0.op == BinaryOpKind.And):
            return None
        for c, e in (op0.operands, op0.operands[::-1]):
            if isinstance(c, Const) and isinstance(c.value, int) and e.bits == op0.bits:
                mask = c.value_int & ((1 << op0.bits) - 1)
                if mask and not mask & (mask - 1):
                    break
        else:
            return None
        bit = bit_of(e, mask.bit_length() - 1)
        if not isinstance(bit, tuple):
            return None
        v, negated = bit
        # the test is `bit == 0` for CmpEQ, and the bit is `(v != 0) ^ negated`
        nonzero = (expr.op == BinaryOpKind.CmpNE) != negated
        return BinaryOp(
            expr.idx,
            BinaryOpKind.CmpNE if nonzero else BinaryOpKind.CmpEQ,
            [v, Const(self.manager.next_atom(), 0, v.bits)],
            False,
            bits=1,
            **expr.tags,
        )


def _peel_bit(expr: Expression, k: int, reader: VVarDefReader, use) -> tuple[Expression, int, bool] | None:
    """
    Get bit `k` of `expr` as `(base, m, negated)`, which is bit `m` of `base`, complemented if `negated`.
    We look through complements, shifts and scales by a constant, integer conversions, masks with a constant, and the
    definition of a variable when that definition is itself one of these.
    We only leave a definition for another variable, and a computed base stays behind the variable that holds it.
    Return None when the base cannot be evaluated where `expr` is.
    """
    negated = False
    hopped = False
    # the last variable whose definition we entered
    anchor = None
    while True:
        if isinstance(expr, VirtualVariable):
            r = reader.read(expr, use)
            if r is None or _peel_step(r[0], k) is None:
                break
            anchor = expr, k, negated, hopped
            expr = r[0]
            hopped = True
            continue
        step = _peel_step(expr, k)
        if step is None:
            break
        expr, k, flip = step
        negated ^= flip
    if anchor is not None and not isinstance(expr, VirtualVariable):
        expr, k, negated, hopped = anchor
    if hopped and not reader.movable(expr, use):
        return None
    return expr, k, negated


def _peel_step(expr: Expression, k: int) -> tuple[Expression, int, bool] | None:
    if isinstance(expr, UnaryOp):
        if expr.op == UnaryOpKind.BitwiseNeg and expr.operand.bits == expr.bits:
            return expr.operand, k, True
        return None
    if isinstance(expr, Convert):
        if expr.from_type == Convert.TYPE_INT and expr.to_type == Convert.TYPE_INT and k < expr.from_bits:
            return expr.operand, k, False
        return None
    if not isinstance(expr, BinaryOp) or expr.op in FLOAT_FLAGGED_OPS or expr.vector_count:
        return None
    op0, op1 = expr.operands
    if expr.op in {BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Mul}:
        if expr.op == BinaryOpKind.Mul:
            j = _log2(_int_const(op1))
            if j is None:
                op0, j = op1, _log2(_int_const(op0))
        else:
            j = _int_const(op1)
        if j is None or j <= 0 or op0.bits != expr.bits:
            return None
        src = k + j if expr.op == BinaryOpKind.Shr else k - j
        if not 0 <= src < expr.bits:
            return None
        return op0, src, False
    if (
        expr.op in {BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor}
        and op0.bits == expr.bits
        and op1.bits == expr.bits
    ):
        for c, other in ((op0, op1), (op1, op0)):
            v = _int_const(c)
            if v is None:
                continue
            cb = (v >> k) & 1
            if expr.op == BinaryOpKind.Xor:
                return other, k, bool(cb)
            # the constant must let the bit through
            if cb == (expr.op == BinaryOpKind.And):
                return other, k, False
    return None


class ScaledBitTest(PeepholeOptimizationExprBase):
    """
    Rewrite `(2^k & E) == 0` or `!= 0` to `(B & 2^m) != 0` or `== 0` when bit `k` of `E` is bit `m` of `B`.
    We look through complements, constant shifts and scales, and the definition of a variable in `E`.
    A devirtualized VM tests one flag directly and through a scaled, complemented copy. Both tests get the same
    spelling.
    """

    __slots__ = ()

    NAME = "(2^k & ~(s * 2^k)) == 0 => (s & 1) != 0"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if expr.op not in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}:
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const):
            op0, op1 = op1, op0
        if _int_const(op1) != 0 or not isinstance(op0, BinaryOp) or op0.op != BinaryOpKind.And:
            return None
        e, mask_expr = op0.operands
        if isinstance(e, Const):
            e, mask_expr = mask_expr, e
        mask = _int_const(mask_expr)
        if mask is None or e.bits != op0.bits:
            return None
        k = _log2(mask & ((1 << op0.bits) - 1))
        if k is None:
            return None
        use = None if block is None or stmt_idx is None else (block, stmt_idx)
        peeled = _peel_bit(e, k, VVarDefReader(block_defs, frame_regs(self)), use)
        if peeled is None or peeled[0] is e:
            return None
        base, m, negated = peeled
        nonzero = (expr.op == BinaryOpKind.CmpNE) != negated
        return BinaryOp(
            expr.idx,
            BinaryOpKind.CmpNE if nonzero else BinaryOpKind.CmpEQ,
            [
                BinaryOp(
                    self.manager.next_atom(),
                    BinaryOpKind.And,
                    [base, Const(self.manager.next_atom(), 1 << m, base.bits)],
                    False,
                    bits=base.bits,
                    **op0.tags,
                ),
                Const(self.manager.next_atom(), 0, base.bits),
            ],
            False,
            bits=expr.bits,
            **expr.tags,
        )


class BitMinusOneToITE(PeepholeOptimizationExprBase):
    """
    Rewrite `b + ~0` to `(b & 1) != 0 ? 0 : ~0` for a `b` whose bits are all known zero except the lowest bit,
    such as `((flags & 0x800) >> 11) - 1`.
    This is the all-ones-or-zero mask of the devirtualized select idiom `(m & K1) | (~m & K2)`.
    """

    __slots__ = ()

    NAME = "bit - 1 => bit ? 0 : ~0"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if expr.op != BinaryOpKind.Add or expr.vector_count:
            return None
        full = (1 << expr.bits) - 1
        for b, const in (expr.operands, expr.operands[::-1]):
            if _int_const(const) != full or isinstance(b, Const) or b.bits != expr.bits or expr.bits == 1:
                continue
            zeros, _ = known_bits(b, block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self)))
            if zeros | 1 != full:
                continue
            cond = BinaryOp(
                self.manager.next_atom(),
                BinaryOpKind.CmpNE,
                [
                    BinaryOp(
                        self.manager.next_atom(),
                        BinaryOpKind.And,
                        [b, Const(self.manager.next_atom(), 1, b.bits)],
                        False,
                        bits=b.bits,
                        **expr.tags,
                    ),
                    Const(self.manager.next_atom(), 0, b.bits),
                ],
                False,
                bits=1,
                **expr.tags,
            )
            return ITE(
                expr.idx,
                cond,
                Const(self.manager.next_atom(), 0, expr.bits),
                Const(self.manager.next_atom(), full, expr.bits),
                **expr.tags,
            )
        return None


class OneLiveBitZeroTest(PeepholeOptimizationExprBase):
    """
    Rewrite `~v == 0` to `(~v & 2^k) == 0` for a variable `v` whose definition sets every bit but `k`.
    A devirtualized VM keeps one flag in a word of otherwise set bits and branches on the complement of the whole
    word.
    """

    __slots__ = ()

    NAME = "~v == 0 => (~v & 2^k) == 0 when only bit k of v is not known"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if (
            expr.op not in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}
            or block_defs is None
            or block is None
            or stmt_idx is None
        ):
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const):
            op0, op1 = op1, op0
        if _int_const(op1) != 0 or not (isinstance(op0, UnaryOp) and op0.op == UnaryOpKind.BitwiseNeg):
            return None
        if not isinstance(op0.operand, VirtualVariable) or op0.operand.bits != op0.bits:
            return None
        zeros, _ = known_bits(op0, block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self)))
        full = (1 << op0.bits) - 1
        k = _log2(full & ~zeros)
        if k is None:
            return None
        bit = BinaryOp(
            self.manager.next_atom(),
            BinaryOpKind.And,
            [op0, Const(self.manager.next_atom(), 1 << k, op0.bits)],
            False,
            bits=op0.bits,
            **expr.tags,
        )
        return BinaryOp(
            expr.idx, expr.op, [bit, Const(self.manager.next_atom(), 0, op0.bits)], False, bits=expr.bits, **expr.tags
        )
