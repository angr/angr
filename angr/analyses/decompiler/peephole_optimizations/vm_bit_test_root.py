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

from .base import PeepholeOptimizationExprBase, skip_side_effects
from .bool_scaled_mask import _int_const, _log2
from .flags_word_bit import _BitReader, frame_regs


class _RootBitReader(_BitReader):
    """
    A bit reader that stops at the variables that are not defined by an operator expression, such as a call, a load,
    a phi or a parameter. Bit `k` of such a variable `w` is `(w & 2^k) != 0`.
    """

    __slots__ = ("leaves", "root_use")

    def __init__(self, manager, block_defs, tags, regs, use):
        super().__init__(manager, block_defs, tags, regs, use)
        self.root_use = use
        self.leaves: list[Expression] = []

    def _bit(self, expr: Expression, k: int) -> Expression | None:
        r = super()._bit(expr, k)
        if r is not None or not isinstance(expr, VirtualVariable):
            return r
        if self.defs.redefined(expr.varid):
            return None
        src = self.defs.get(expr.varid)
        if isinstance(src, (BinaryOp, UnaryOp, Convert, ITE, VirtualVariable, Const)):
            # we do not name an intermediate value in the test
            return None
        if expr.was_stack:
            # we read the leaf at the test and not at the location where the walk reached the leaf
            if self.frame_regs is None or self.root_use is None:
                return None
            if self.defs.stack_read_clobbered(expr, self.root_use[0], self.root_use[1], self.frame_regs):
                return None
        bit = BinaryOp(
            self.manager.next_atom(),
            BinaryOpKind.And,
            [expr, Const(self.manager.next_atom(), 1 << k, expr.bits)],
            False,
            bits=expr.bits,
            **self.tags,
        )
        zero = Const(self.manager.next_atom(), 0, expr.bits)
        leaf = BinaryOp(self.manager.next_atom(), BinaryOpKind.CmpNE, [bit, zero], False, bits=1, **self.tags)
        self.leaves.append(leaf)
        return leaf


class BitTestOfRootVariable(PeepholeOptimizationExprBase):
    """
    Rewrite `(e & 2^k) ==/!= 0` to `(w & 2^j) ==/!= 0` when bit `k` of `e` is bit `j` of one variable `w` or of its
    complement, and `w` is not computed by operators.
    We follow the definitions of the variables in `e`, which can be copies, masks, complements, constant shifts and
    merges.
    """

    __slots__ = ()

    NAME = "(e & 2^k) ==/!= 0 => the test of the bit of the variable e copies it from"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if expr.op not in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE} or block_defs is None or block_defs.all_defs is None:
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const):
            op0, op1 = op1, op0
        if _int_const(op1) != 0 or not isinstance(op0, BinaryOp) or op0.op != BinaryOpKind.And:
            return None
        word, mask = op0.operands
        if isinstance(word, Const):
            word, mask = mask, word
        k = _log2(_int_const(mask))
        if k is None or word.bits != op0.bits or k >= op0.bits:
            return None

        use = None if block is None or stmt_idx is None else (block, stmt_idx)
        reader = _RootBitReader(self.manager, block_defs, expr.tags, frame_regs(self), use)
        b = reader.bit(word, k)
        if b is None or reader.hops == 0:
            return None
        negated = isinstance(b, UnaryOp) and b.op == UnaryOpKind.Not
        if negated:
            b = b.operand
        # there must be one leaf, and the leaf must not be the tested word
        if not any(b.likes(leaf) for leaf in reader.leaves) or b.operands[0].likes(op0):
            return None
        is_set = (expr.op == BinaryOpKind.CmpNE) != negated
        return BinaryOp(
            expr.idx,
            BinaryOpKind.CmpNE if is_set else BinaryOpKind.CmpEQ,
            b.operands,
            False,
            bits=expr.bits,
            **expr.tags,
        )
