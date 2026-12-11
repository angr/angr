from __future__ import annotations

from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Expression,
    Extract,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.utils.ail import BlockDefs
from angr.utils.ail_float import FLOAT_FLAGGED_OPS

from .base import PeepholeOptimizationExprBase, skip_side_effects


def _complemented(expr: Expression, bits: int) -> tuple[int, Expression] | None:
    """
    Read `expr` as `k - x` modulo `2**bits`.
    `~x` and `x ^ allones` are `-1 - x`, and `-x` is `0 - x`.
    """
    if isinstance(expr, UnaryOp) and expr.op in {UnaryOpKind.BitwiseNeg, UnaryOpKind.Neg}:
        if expr.bits == bits and expr.operand.bits == bits:
            return (-1 if expr.op == UnaryOpKind.BitwiseNeg else 0), expr.operand
    elif isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Xor and expr.bits == bits:
        for x, c in (expr.operands, expr.operands[::-1]):
            if isinstance(c, Const) and c.value == (1 << bits) - 1 and x.bits == bits:
                return -1, x
    return None


class _LinearForms:
    """
    Expressions as sums `sum(coef * atom) + const` modulo `2**bits`.
    We expand a virtual variable through its graph-wide definition when the definition is a sum too.
    An atom is a pure expression that is not a sum, and the structure of the atom is its key. Any other expression
    gets its own key and never cancels.
    """

    def __init__(self, defs, bits: int, complements: bool = False):
        self.defs = defs
        self.bits = bits
        # read `~x` as `-1 - x`
        self.complements = complements
        self.mask = (1 << bits) - 1
        self._memo: dict[int, tuple[dict, int]] = {}
        self._visiting: set[int] = set()
        self.atoms: dict[tuple, Expression] = {}
        # whether the only definition of a variable still depends on where the definition is evaluated
        self.pending = False
        # the terms that the expression itself contains, as opposed to the terms behind a variable
        self.written: set[tuple] = set()
        self.order: list[tuple] = []
        self.leaves = 0

    def form(self, expr: Expression) -> tuple[dict, int]:
        terms: dict = {}
        const = 0

        def add(e: Expression, sign: int) -> None:
            nonlocal const
            if isinstance(e, BinaryOp) and e.op in {BinaryOpKind.Add, BinaryOpKind.Sub} and e.bits == self.bits:
                add(e.operands[0], sign)
                add(e.operands[1], sign if e.op == BinaryOpKind.Add else -sign)
            elif isinstance(e, Const) and isinstance(e.value, int):
                const += sign * e.value
            elif self.complements and (compl := _complemented(e, self.bits)) is not None:
                const += sign * compl[0]
                add(compl[1], -sign)
            elif isinstance(e, VirtualVariable) and e.bits == self.bits and e.varid not in self._visiting:
                if not self._visiting:
                    self._leaf(("v", e.varid))
                sub_terms, sub_const = self._vvar(e)
                for key, coef in sub_terms.items():
                    terms[key] = terms.get(key, 0) + sign * coef
                const += sign * sub_const
            else:
                key = self._key(e)
                if not self._visiting:
                    self._leaf(key)
                self.atoms.setdefault(key, e)
                terms[key] = terms.get(key, 0) + sign

        add(expr, 1)
        return {k: c & self.mask for k, c in terms.items() if c & self.mask}, const & self.mask

    def _leaf(self, key: tuple) -> None:
        self.leaves += 1
        self.written.add(key)
        self.order.append(key)

    def _vvar(self, vvar: VirtualVariable) -> tuple[dict, int]:
        memo = self._memo.get(vvar.varid)
        if memo is not None:
            return memo
        # We do not expand a stack variable.
        # A callee that writes through the address of the stack slot would make the expansion stale.
        src = None if vvar.was_stack else self.defs.get(vvar.varid)
        if (
            isinstance(src, (BinaryOp, VirtualVariable))
            and src.bits == self.bits
            and (isinstance(src, VirtualVariable) or src.op in {BinaryOpKind.Add, BinaryOpKind.Sub})
        ):
            # this guard only stops a malformed graph, because SSA definitions do not depend on themselves
            self._visiting.add(vvar.varid)
            try:
                result = self.form(src)
            finally:
                self._visiting.discard(vvar.varid)
        else:
            if src is None and getattr(self.defs, "definition", None) is not None and self.defs.definition(vvar.varid):
                self.pending = True
            key = ("v", vvar.varid)
            self.atoms.setdefault(key, vvar)
            result = ({key: 1}, 0)
        self._memo[vvar.varid] = result
        return result

    def _key(self, expr: Expression) -> tuple:
        key = _structure(expr)
        return key if key is not None else ("id", id(expr))


def _structure(expr: Expression) -> tuple | None:
    """
    Get a structural key of a pure expression, which consists of constants, virtual variables, stack offsets and
    operations on them.
    """
    if isinstance(expr, VirtualVariable):
        return ("v", expr.varid)
    if isinstance(expr, Const):
        return ("c", expr.value, expr.bits)
    if isinstance(expr, StackBaseOffset):
        return ("s", expr.offset, expr.bits)
    if isinstance(expr, BinaryOp):
        ops = tuple(_structure(op) for op in expr.operands)
        if None in ops:
            return None
        return ("b", expr.op, expr.bits, expr.signed, expr.op in FLOAT_FLAGGED_OPS, *ops)
    if isinstance(expr, UnaryOp):
        op = _structure(expr.operand)
        if op is None:
            return None
        if expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable):
            return ("r", expr.operand.varid, expr.bits)
        return ("u", expr.op, expr.bits, op)
    if isinstance(expr, Convert):
        op = _structure(expr.operand)
        return None if op is None else ("x", expr.from_bits, expr.to_bits, expr.is_signed, op)
    if isinstance(expr, Extract):
        ops = (_structure(expr.base), _structure(expr.offset))
        return None if None in ops else ("e", expr.bits, expr.endness, *ops)
    if isinstance(expr, ITE):
        ops = (_structure(expr.cond), _structure(expr.iftrue), _structure(expr.iffalse))
        return None if None in ops else ("i", expr.bits, *ops)
    return None


class AffineVVarCancel(PeepholeOptimizationExprBase):
    """
    Rewrite `x + v - w + c` to `x + c'` when the graph-wide definitions of `v` and `w` are sums whose terms cancel
    modulo `2**bits`. Examples are `v = w + k`, `v = u + E` with `w = E`, and copies.
    A devirtualized VM spreads its rolling key over several such variables, and an address `frame + key - key'` only
    becomes a frame slot after the terms cancel.
    We only rewrite when some terms cancel, and every remaining term is an original term or a virtual variable with
    coefficient 1 or -1.

    A complement is a sum too, because `~x` and `x ^ allones` are `-1 - x`. For example,
    `E + ((E + k) ^ 0xff) + 1` becomes `-k`.
    We only read complements this way when the plain reading cancels nothing.
    """

    __slots__ = ()

    NAME = "Cancel variables whose definitions differ by a constant"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs: BlockDefs | None = None, **kwargs):
        if expr.op not in {BinaryOpKind.Add, BinaryOpKind.Sub} or block_defs is None or block_defs.all_defs is None:
            return None
        bits = expr.bits
        for complements in (False, True):
            forms = _LinearForms(block_defs.all_defs, bits, complements)
            terms, const = forms.form(expr)
            if forms.pending:
                # the terms may cancel once the pending definition no longer reads memory
                self.fixpoint_reached = False
            if forms.leaves >= 2 and len(terms) < forms.leaves:
                break
        else:
            return None
        mask = forms.mask
        written = forms.written
        kept: list[tuple[int, Expression]] = []
        for key, coef in terms.items():
            if coef not in (1, mask):
                return None
            atom = forms.atoms[key]
            if key not in written and not isinstance(atom, VirtualVariable):
                return None
            kept.append((1 if coef == 1 else -1, atom))
        # we put a positive term first so that no negation is needed, and keep the written order otherwise
        order = {key: idx for idx, key in enumerate(forms.order)}
        kept.sort(key=lambda t: (t[0] < 0, order.get(forms._key(t[1]), len(order))))
        tags = expr.tags
        result = None
        if kept and kept[0][0] < 0:
            result = Const(self.manager.next_atom(), 0, bits, **tags)
        for sign, term in kept:
            if result is None:
                result = term
            else:
                result = BinaryOp(
                    self.manager.next_atom(),
                    BinaryOpKind.Add if sign > 0 else BinaryOpKind.Sub,
                    [result, term],
                    False,
                    bits=bits,
                    **tags,
                )
        if result is None:
            return Const(expr.idx, const, bits, **tags)
        if const:
            op, value = (BinaryOpKind.Sub, (-const) & mask) if const >> (bits - 1) else (BinaryOpKind.Add, const)
            result = BinaryOp(
                self.manager.next_atom(),
                op,
                [result, Const(self.manager.next_atom(), value, bits)],
                False,
                bits=bits,
                **tags,
            )
        return result
