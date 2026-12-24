from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Expression, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase, skip_side_effects
from .bool_scaled_mask import _int_const, scaled_bool
from .known_bits import block_defs_resolver, frame_regs, known_bits


def _or_terms(expr: Expression) -> list[Expression]:
    """Get the operands of a bitwise OR, which can be nested."""
    if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Or and all(op.bits == expr.bits for op in expr.operands):
        return [t for op in expr.operands for t in _or_terms(op)]
    return [expr]


class MaskedBoolOrCmpZero(PeepholeOptimizationExprBase):
    """
    Simplify a flags word that is tested against a mask, where the flags word is an OR of booleans scaled to distinct
    bits.

        ((zext(b0) << k0 | zext(b1) << k1 | ...) & M) != 0  ==>  b_i || b_j || ...
        ((zext(b0) << k0 | zext(b1) << k1 | ...) & M) == 0  ==>  !b_i && !b_j && ...

    The result uses the terms whose bit is in `M`. A term that is not a scaled boolean must have every bit of `M` known
    zero.
    """

    __slots__ = ()

    NAME = "(OR of scaled booleans & M) cmp 0 => OR of the selected booleans"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if expr.op not in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}:
            return None
        op0, op1 = expr.operands
        if _int_const(op0) == 0:
            op0, op1 = op1, op0
        if _int_const(op1) != 0:
            return None
        bits = op0.bits
        full = (1 << bits) - 1
        mask = full
        word = op0
        if isinstance(op0, BinaryOp) and op0.op == BinaryOpKind.And:
            for value, m in (op0.operands, op0.operands[::-1]):
                if (mv := _int_const(m)) is not None and value.bits == bits:
                    word, mask = value, mv & full
                    break
            else:
                return None
        terms = _or_terms(word)
        if len(terms) < 2:
            return None

        resolver = None
        selected: list[Expression] = []
        for term in terms:
            sb = scaled_bool(term)
            if sb is not None:
                b, k, negated = sb
                if not (mask >> k) & 1:
                    continue
                if b.bits != 1:
                    return None
                selected.append((b, negated))
                continue
            if resolver is None:
                resolver = block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self))
            zeros, _ = known_bits(term, resolver, tmps=block_defs.tmps if block_defs is not None else None)
            if zeros & mask != mask:
                return None

        if not selected:
            return Const(expr.idx, 1 if expr.op == BinaryOpKind.CmpEQ else 0, 1, **expr.tags)
        test_true = expr.op == BinaryOpKind.CmpNE
        conds = []
        for b, negated in selected:
            # the bit of the term is set iff `b ^ negated`
            if negated == test_true:
                conds.append(UnaryOp(self.manager.next_atom(), UnaryOpKind.Not, b, bits=1, **b.tags))
            else:
                conds.append(b)
        out = conds[0]
        for c in conds[1:]:
            out = BinaryOp(
                self.manager.next_atom(),
                BinaryOpKind.LogicalOr if test_true else BinaryOpKind.LogicalAnd,
                [out, c],
                False,
                bits=1,
            )
        if len(conds) == 1:
            return out if out.bits == expr.bits else None
        return BinaryOp(expr.idx, out.op, list(out.operands), False, bits=expr.bits, **expr.tags)
