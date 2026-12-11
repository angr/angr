from __future__ import annotations

from archinfo import Endness

from angr.ailment.block_walker import AILBlockRewriter
from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert, Expression, Extract, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase, skip_side_effects

_COMMUTATIVE = {BinaryOpKind.Add, BinaryOpKind.Mul, BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor}
# the low k bits of these operations depend only on the low k bits of their operands
_LOW_BITS_OPS = _COMMUTATIVE | {BinaryOpKind.Sub}


def _int_convert(expr: Convert) -> bool:
    return expr.from_type == Convert.TYPE_INT and expr.to_type == Convert.TYPE_INT


def _low_bits(expr: Expression, k: int):
    """
    Return a structural form of `expr` modulo 2**k. Two expressions with equal forms have equal low `k` bits.
    Widths above `k` are ignored, so a computation and its narrowed copy get the same form.
    """
    if isinstance(expr, Const):
        return ("c", expr.value & ((1 << k) - 1)) if isinstance(expr.value, int) else ("x", expr)
    if isinstance(expr, Convert) and _int_convert(expr) and min(expr.from_bits, expr.to_bits) >= k:
        return _low_bits(expr.operand, k)
    if isinstance(expr, Extract) and expr.bits >= k and isinstance(expr.offset, Const) and expr.offset.value == 0:
        if expr.endness == Endness.LE:
            return _low_bits(expr.base, k)
        return ("x", expr)
    if isinstance(expr, UnaryOp) and expr.op in {UnaryOpKind.Neg, UnaryOpKind.BitwiseNeg} and expr.bits >= k:
        return (expr.op, _low_bits(expr.operand, k))
    if isinstance(expr, BinaryOp) and expr.op in _LOW_BITS_OPS and expr.bits >= k:
        a, b = (_low_bits(o, k) for o in expr.operands)
        if expr.op == BinaryOpKind.And:
            # this mask keeps all low k bits
            full = ("c", (1 << k) - 1)
            if a == full:
                return b
            if b == full:
                return a
        return (expr.op, a, b)
    return ("x", expr)


def _same_form(a, b) -> bool:
    if a[0] != b[0] or len(a) != len(b):
        return False
    if a[0] == "c":
        return a[1] == b[1]
    if a[0] == "x":
        return a[1].likes(b[1])
    if len(a) == 2:
        return _same_form(a[1], b[1])
    if _same_form(a[1], b[1]) and _same_form(a[2], b[2]):
        return True
    return a[0] in _COMMUTATIVE and _same_form(a[1], b[2]) and _same_form(a[2], b[1])


def _is_negation(a, b) -> bool:
    """Check whether form `a` is `-b` modulo 2**k, which is written as `0 - b` or `Neg b`."""
    if a[0] == BinaryOpKind.Sub and a[1] == ("c", 0):
        return _same_form(a[2], b)
    return a[0] == UnaryOpKind.Neg and _same_form(a[1], b)


def _bounded_amount(expr: Expression, bits: int) -> Expression | None:
    """Return the shift amount without zero-extensions when the amount is masked to stay below `bits`."""
    while isinstance(expr, Convert) and _int_convert(expr) and expr.to_bits > expr.from_bits:
        if expr.is_signed:
            return None
        expr = expr.operand
    if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.And:
        for op in expr.operands:
            if isinstance(op, Const) and isinstance(op.value, int) and op.value == bits - 1:
                return expr
    return None


class VariableRotateFromShifts(PeepholeOptimizationExprBase):
    """
    `(x >> (a & (w-1))) | (x << (b & (w-1)))` => `x rol (b & (w-1))` when a = -b modulo w.
    `w` is the width of x.
    `(x << c) | (x >> (w-c))` => `x rol c` for a constant c.

    This optimization is not a default peephole optimization.
    The VM pipeline applies this optimization after the simplifications that reason about shifts.
    """

    __slots__ = ()

    NAME = "(x >> (-n & (w-1))) | (x << (n & (w-1))) => rol(x, n & (w-1))"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != BinaryOpKind.Or:
            return None
        op0, op1 = expr.operands
        if not (isinstance(op0, BinaryOp) and isinstance(op1, BinaryOp)):
            return None
        bits = expr.bits
        const = self._const_rotate(op0, op1, bits)
        if const is not None:
            return BinaryOp(expr.idx, const[0], [const[1], const[2]], False, bits=bits, **expr.tags)
        if (op0.op, op1.op) == (BinaryOpKind.Shr, BinaryOpKind.Shl):
            right, left = op0, op1
        elif (op0.op, op1.op) == (BinaryOpKind.Shl, BinaryOpKind.Shr):
            left, right = op0, op1
        else:
            return None
        k = bits.bit_length() - 1
        if bits != 1 << k or k == 0 or left.bits != bits or right.bits != bits:
            return None
        x = left.operands[0]
        if x.bits != bits or not x.likes(right.operands[0]):
            return None
        l_amount = _bounded_amount(left.operands[1], bits)
        r_amount = _bounded_amount(right.operands[1], bits)
        if l_amount is None or r_amount is None or l_amount.bits < k or r_amount.bits < k:
            return None
        l_form, r_form = _low_bits(l_amount, k), _low_bits(r_amount, k)
        if _is_negation(r_form, l_form):
            return BinaryOp(expr.idx, BinaryOpKind.Rol, [x, l_amount], False, bits=bits, **expr.tags)
        if _is_negation(l_form, r_form):
            return BinaryOp(expr.idx, BinaryOpKind.Ror, [x, r_amount], False, bits=bits, **expr.tags)
        return None

    def _const_rotate(self, op0: BinaryOp, op1: BinaryOp, bits: int):
        """
        Match `(x << c) | (x >> (w-c))` inside an expression.
        The result uses the same form as RolRorRewriter, so that two copies of one rotate compare equal.
        """
        left, right = (op0, op1) if op1.op == BinaryOpKind.Shr else (op1, op0)
        if right.op != BinaryOpKind.Shr or left.op not in {BinaryOpKind.Shl, BinaryOpKind.Mul}:
            return None
        x = left.operands[0]
        if x.bits != bits or left.bits != bits or right.bits != bits or not x.likes(right.operands[0]):
            return None
        l_amount, r_amount = left.operands[1], right.operands[1]
        if not (isinstance(l_amount, Const) and isinstance(r_amount, Const)):
            return None
        if not (isinstance(l_amount.value, int) and isinstance(r_amount.value, int)):
            return None
        if left.op == BinaryOpKind.Mul:
            if l_amount.value <= 0 or l_amount.value & (l_amount.value - 1):
                return None
            c = l_amount.value.bit_length() - 1
        else:
            c = l_amount.value
        if not 0 < c < bits or c + r_amount.value != bits:
            return None
        if left is op0:
            # we use a new atom because the variable map may attach a variable to an idx of None
            return BinaryOpKind.Rol, x, Const(self.manager.next_atom(), c, 8, **l_amount.tags)
        return BinaryOpKind.Ror, x, r_amount


class VariableRotateRewriter(AILBlockRewriter):
    """Apply VariableRotateFromShifts to every expression of a block, innermost first."""

    def __init__(self, opt: VariableRotateFromShifts):
        super().__init__(update_block=False)
        self.opt = opt
        self.rewritten = 0

    def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        expr = super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)
        rotate = self.opt.optimize(expr)
        if rotate is None:
            return expr
        self.rewritten += 1
        return rotate
