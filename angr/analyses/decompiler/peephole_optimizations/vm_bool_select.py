from __future__ import annotations

from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Const,
    Convert,
    Expression,
    Extract,
    Insert,
    Load,
    UnaryOp,
    VirtualVariable,
)

from .and_mask_pruning import _bool_times_const, _pow2_operand, bit_support
from .base import PeepholeOptimizationExprBase
from .constant_derefs import ReadOnlyConstantDereferences
from .flags_word_bit import VVarDefReader, frame_regs
from .masked_insert import _extract_shift, _insert_shift, _visibly_fp


def _mask(bits: int) -> int:
    return (1 << bits) - 1


def _signed(value: int, bits: int) -> int:
    value &= _mask(bits)
    return value - (1 << bits) if value >> (bits - 1) else value


def _is_bool_conv(expr: Expression) -> bool:
    return (
        isinstance(expr, Convert)
        and expr.from_bits == 1
        and not expr.is_signed
        and expr.from_type == Convert.TYPE_INT
        and expr.to_type == Convert.TYPE_INT
    )


def _const_ite(expr: Expression) -> tuple[Expression, int, int] | None:
    """Return `(cond, iftrue, iffalse)` for an ITE whose arms are both integer constants."""
    if (
        isinstance(expr, ITE)
        and isinstance(expr.iftrue, Const)
        and isinstance(expr.iffalse, Const)
        and isinstance(expr.iftrue.value, int)
        and isinstance(expr.iffalse.value, int)
    ):
        return expr.cond, expr.iftrue.value_int, expr.iffalse.value_int
    return None


_COMMUTATIVE = frozenset({"Add", "Mul", "And", "Or", "Xor", "CmpEQ", "CmpNE", "LogicalAnd", "LogicalOr"})
# the comparison operator to use after we swap the two operands
_SWAPPED_CMP = {"CmpLT": "CmpGT", "CmpGT": "CmpLT", "CmpLE": "CmpGE", "CmpGE": "CmpLE"}


def same_value(a: Expression, b: Expression, depth: int = 0) -> bool:
    """Check structural equality up to the operand order of commutative operators and mirrored comparisons."""
    if a.likes(b):
        return True
    if depth > 8 or not (isinstance(a, BinaryOp) and isinstance(b, BinaryOp)) or a.bits != b.bits:
        return False
    if a.signed != b.signed or a.floating_point or b.floating_point:
        return False
    a0, a1 = a.operands
    b0, b1 = b.operands
    if a.op == b.op:
        if same_value(a0, b0, depth + 1) and same_value(a1, b1, depth + 1):
            return True
        return a.op in _COMMUTATIVE and same_value(a0, b1, depth + 1) and same_value(a1, b0, depth + 1)
    if _SWAPPED_CMP.get(a.op) == b.op:
        return same_value(a0, b1, depth + 1) and same_value(a1, b0, depth + 1)
    return False


def same_value_through_defs(a: Expression, b: Expression, reader: VVarDefReader, use) -> bool:
    """
    Check `same_value`, where a variable also equals its definition.
    `use` is the block and the statement index where both expressions are evaluated.
    """
    return _same_through_defs(a, b, reader, use, use)


def _same_through_defs(a: Expression, b: Expression, reader: VVarDefReader, use_a, use_b) -> bool:
    if use_a == use_b and same_value(a, b):
        return True
    if isinstance(a, VirtualVariable) and isinstance(b, VirtualVariable) and a.varid == b.varid:
        # the same vvar is read at two places
        return reader.stable(a, use_a) and reader.stable(b, use_b)
    for x, y, use_x, use_y, flip in ((a, b, use_a, use_b, False), (b, a, use_b, use_a, True)):
        if isinstance(x, VirtualVariable):
            r = reader.read(x, use_x)
            if r is not None:
                if flip:
                    return _same_through_defs(y, r[0], reader, use_y, r[1])
                return _same_through_defs(r[0], y, reader, r[1], use_y)
    if a.bits != b.bits:
        return False
    if isinstance(a, Const) and isinstance(b, Const):
        return a.likes(b)
    if isinstance(a, UnaryOp) and isinstance(b, UnaryOp):
        return a.op == b.op and _same_through_defs(a.operand, b.operand, reader, use_a, use_b)
    if isinstance(a, Convert) and isinstance(b, Convert):
        return (
            (a.from_bits, a.is_signed, a.from_type, a.to_type) == (b.from_bits, b.is_signed, b.from_type, b.to_type)
            and a.rounding_mode == b.rounding_mode
            and _same_through_defs(a.operand, b.operand, reader, use_a, use_b)
        )
    if not (isinstance(a, BinaryOp) and isinstance(b, BinaryOp)):
        return False
    if a.signed != b.signed or a.floating_point or b.floating_point or a.vector_count or b.vector_count:
        return False
    a0, a1 = a.operands
    b0, b1 = b.operands

    def both(x0, y0, x1, y1) -> bool:
        return _same_through_defs(x0, y0, reader, use_a, use_b) and _same_through_defs(x1, y1, reader, use_a, use_b)

    if a.op == b.op:
        return both(a0, b0, a1, b1) or (a.op in _COMMUTATIVE and both(a0, b1, a1, b0))
    return _SWAPPED_CMP.get(a.op) == b.op and both(a0, b1, a1, b0)


def _eval_binop(op: str, a: int, b: int, bits: int, signed: bool) -> tuple[int, int] | None:
    """Evaluate a non-float binary operator on two constants. Return `(value, result bits)`."""
    m = _mask(bits)
    a &= m
    b &= m
    if op == "Add":
        return (a + b) & m, bits
    if op == "Sub":
        return (a - b) & m, bits
    if op == "Mul":
        return (a * b) & m, bits
    if op == "And":
        return a & b, bits
    if op == "Or":
        return a | b, bits
    if op == "Xor":
        return a ^ b, bits
    if op == "Shl":
        return (a << b) & m if b < bits else 0, bits
    if op == "Shr":
        return (a >> b) if b < bits else 0, bits
    if op == "Sar":
        sa = _signed(a, bits)
        return (sa >> min(b, bits - 1)) & m, bits
    if op in {"Rol", "Ror"}:
        b %= bits
        if op == "Ror":
            b = (bits - b) % bits
        return ((a << b) | (a >> (bits - b))) & m, bits
    if op in {"CmpEQ", "CmpNE"}:
        return int((a == b) == (op == "CmpEQ")), 1
    if op in {"CmpLT", "CmpLE", "CmpGT", "CmpGE"}:
        x, y = (_signed(a, bits), _signed(b, bits)) if signed else (a, b)
        result = {"CmpLT": x < y, "CmpLE": x <= y, "CmpGT": x > y, "CmpGE": x >= y}[op]
        return int(result), 1
    return None


class DisjointAddToOr(PeepholeOptimizationExprBase):
    """
    `a + b` => `a | b` when no bit can be set in both `a` and `b`.
    A flag-merging VM adds the two masked halves of a flags word together.
    """

    __slots__ = ()

    NAME = "a + b => a | b for disjoint bit supports"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != "Add" or expr.floating_point:
            return None
        op0, op1 = expr.operands
        if op0.bits != expr.bits or op1.bits != expr.bits:
            return None
        if isinstance(op0, Const) or isinstance(op1, Const):
            # we keep `x + C` because a constant displacement reads better than a bitwise or
            return None
        if bit_support(op0) & bit_support(op1) != 0:
            return None
        return BinaryOp(expr.idx, "Or", [op0, op1], expr.signed, bits=expr.bits, **expr.tags)


class BoolMulXor(PeepholeOptimizationExprBase):
    """
    `(Conv(1->n, c1) * K) ^ (Conv(1->n, c2) * K)` => `Conv(1->n, c1 ^ c2) * K`
    """

    __slots__ = ()

    NAME = "(b1 * K) ^ (b2 * K) => (b1 ^ b2) * K"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != "Xor":
            return None
        s0, s1 = _bool_times_const(expr.operands[0]), _bool_times_const(expr.operands[1])
        if s0 is None or s1 is None or s0[1] != s1[1] or expr.operands[0].bits != expr.bits:
            return None
        cond = BinaryOp(self.manager.next_atom(), "Xor", [s0[0], s1[0]], False, bits=1)
        return BinaryOp(
            expr.idx,
            "Mul",
            [
                Convert(self.manager.next_atom(), 1, expr.bits, False, cond),
                Const(self.manager.next_atom(), s0[1], expr.bits),
            ],
            False,
            bits=expr.bits,
            **expr.tags,
        )


class MulPow2ShrCancel(PeepholeOptimizationExprBase):
    """
    `(x * 2**k) >> k` => `x` when the multiplication cannot shift a set bit of `x` out of the word.
    """

    __slots__ = ()

    NAME = "(x * 2**k) >> k => x"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != "Shr" or expr.floating_point:
            return None
        inner, amount = expr.operands
        if not (isinstance(amount, Const) and isinstance(amount.value, int)):
            return None
        if not (isinstance(inner, BinaryOp) and inner.op == "Mul" and inner.bits == expr.bits):
            return None
        split = _pow2_operand(inner)
        if split is None or split[1] != amount.value_int:
            return None
        base, k = split
        if bit_support(base) >> (expr.bits - k) != 0:
            return None
        return base


class BoolPlusConstToITE(PeepholeOptimizationExprBase):
    """
    `Conv(1->n, c) + K` => `c ? K + 1 : K`.
    A devirtualized select builds its all-ones-or-zero mask as `(flag >> 6) - 1`.
    """

    __slots__ = ()

    NAME = "bool + K => c ? K + 1 : K"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != "Add" or expr.floating_point:
            return None
        for conv, const in (expr.operands, expr.operands[::-1]):
            if (
                _is_bool_conv(conv)
                and conv.to_bits == expr.bits
                and isinstance(const, Const)
                and isinstance(const.value, int)
            ):
                k = const.value_int & _mask(expr.bits)
                return ITE(
                    expr.idx,
                    conv.operand,
                    Const(self.manager.next_atom(), (k + 1) & _mask(expr.bits), expr.bits),
                    Const(self.manager.next_atom(), k, expr.bits),
                    **expr.tags,
                )
        return None


class ITEConstArms(PeepholeOptimizationExprBase):
    """
    Fold pure operations over an ITE whose arms are constants into the arms:

    - `op(c ? a : b, K)` and `op(K, c ? a : b)` for a constant `K`
    - `op(c ? a : b, c ? a' : b')` over the same condition
    - `~`, `-`, conversions and extractions of `c ? a : b`
    - `*(c ? A : B)` when both addresses read from read-only memory
    - `c ? 1 : 0` becomes `c` and `c ? 0 : 1` becomes `!c` when the ITE has 1 bit

    The result is again an ITE of two constants.
    """

    __slots__ = ()

    NAME = "fold constant computation through c ? a : b"
    expr_classes = (BinaryOp, UnaryOp, Convert, Extract, Insert, Load, ITE)

    def optimize(self, expr: Expression, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if isinstance(expr, ITE):
            return self._optimize_ite(expr)
        use = None if block is None or stmt_idx is None else (block, stmt_idx)
        reader = VVarDefReader(block_defs, frame_regs(self))
        if isinstance(expr, BinaryOp):
            return self._optimize_binop(expr, reader, use)
        if isinstance(expr, UnaryOp):
            return self._optimize_unop(expr, reader, use)
        if isinstance(expr, Convert):
            return self._optimize_convert(expr, reader, use)
        if isinstance(expr, Extract):
            return self._optimize_extract(expr, reader, use)
        if isinstance(expr, Load):
            return self._optimize_load(expr)
        if isinstance(expr, Insert):
            return self._optimize_insert(expr)
        return None

    def _ite(self, expr: Expression, cond: Expression, iftrue: int, iffalse: int, bits: int) -> Expression:
        return ITE(
            expr.idx,
            cond,
            Const(self.manager.next_atom(), iftrue & _mask(bits), bits),
            Const(self.manager.next_atom(), iffalse & _mask(bits), bits),
            **expr.tags,
        )

    @staticmethod
    def _optimize_ite(expr: ITE):
        split = _const_ite(expr)
        if split is None or expr.bits != 1 or expr.cond.bits != 1:
            return None
        cond, iftrue, iffalse = split
        if (iftrue, iffalse) == (1, 0):
            return cond
        if (iftrue, iffalse) == (0, 1):
            return UnaryOp(expr.idx, "Not", cond, bits=1, **expr.tags)
        return None

    def _select(self, expr: Expression, reader: VVarDefReader, use) -> tuple[Expression, int, int] | None:
        # we accept a constant-arm ITE, or a variable that this block defines as a constant-arm ITE whose
        # condition has the same value at the use
        split = _const_ite(expr)
        if split is not None or not isinstance(expr, VirtualVariable):
            return split
        src = reader.read_local(expr, use)
        if src is None:
            return None
        split = _const_ite(src)
        if split is None:
            # the definition may fold to a select in this round
            self.fixpoint_reached = False
            return None
        return split if reader.movable(split[0], use) else None

    def _optimize_binop(self, expr: BinaryOp, reader: VVarDefReader, use):
        if expr.floating_point:
            return None
        op0, op1 = expr.operands
        s0, s1 = self._select(op0, reader, use), self._select(op1, reader, use)
        if s0 is not None and s1 is not None:
            if op0.bits != op1.bits:
                return None
            if not same_value(s0[0], s1[0]) and not same_value_through_defs(s0[0], s1[0], reader, use):
                return None
            cond, a, b = s0
            r_true = _eval_binop(expr.op, a, s1[1], op0.bits, expr.signed)
            r_false = _eval_binop(expr.op, b, s1[2], op0.bits, expr.signed)
        elif s0 is not None and isinstance(op1, Const) and isinstance(op1.value, int):
            cond, a, b = s0
            r_true = _eval_binop(expr.op, a, op1.value_int, op0.bits, expr.signed)
            r_false = _eval_binop(expr.op, b, op1.value_int, op0.bits, expr.signed)
        elif s1 is not None and isinstance(op0, Const) and isinstance(op0.value, int):
            cond, a, b = s1
            r_true = _eval_binop(expr.op, op0.value_int, a, op1.bits, expr.signed)
            r_false = _eval_binop(expr.op, op0.value_int, b, op1.bits, expr.signed)
        else:
            return None
        if r_true is None or r_false is None or r_true[1] != expr.bits:
            return None
        return self._ite(expr, cond, r_true[0], r_false[0], expr.bits)

    def _optimize_unop(self, expr: UnaryOp, reader: VVarDefReader, use):
        split = self._select(expr.operand, reader, use)
        if split is None or expr.operand.bits != expr.bits:
            return None
        cond, a, b = split
        if expr.op == "BitwiseNeg":
            return self._ite(expr, cond, ~a, ~b, expr.bits)
        if expr.op == "Neg":
            return self._ite(expr, cond, -a, -b, expr.bits)
        if expr.op == "Not" and expr.bits == 1:
            return self._ite(expr, cond, int(not a), int(not b), 1)
        return None

    def _optimize_convert(self, expr: Convert, reader: VVarDefReader, use):
        split = self._select(expr.operand, reader, use)
        if split is None or expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
            return None
        cond, a, b = split
        if expr.is_signed and expr.to_bits > expr.from_bits:
            a, b = _signed(a, expr.from_bits), _signed(b, expr.from_bits)
        return self._ite(expr, cond, a, b, expr.to_bits)

    def _optimize_extract(self, expr: Extract, reader: VVarDefReader, use):
        split = self._select(expr.base, reader, use)
        if split is None:
            return None
        # the offset is in bytes and its origin depends on the endianness
        shift = _extract_shift(expr)
        if shift is None:
            return None
        cond, a, b = split
        return self._ite(expr, cond, a >> shift, b >> shift, expr.bits)

    def _optimize_insert(self, expr: Insert):
        shift = _insert_shift(expr)
        if shift is None or _visibly_fp(expr.value):
            return None
        parts = []
        for e in (expr.base, expr.value):
            split = _const_ite(e)
            if split is not None:
                parts.append(split)
            elif isinstance(e, Const) and isinstance(e.value, int):
                parts.append((None, e.value_int, e.value_int))
            else:
                return None
        conds = [p[0] for p in parts if p[0] is not None]
        if not conds or (len(conds) == 2 and not same_value(conds[0], conds[1])):
            return None
        hole = ((1 << expr.value.bits) - 1) << shift

        def ins(base: int, value: int) -> int:
            return (base & ~hole) | ((value << shift) & hole)

        (_, bt, bf), (_, vt, vf) = parts
        return self._ite(expr, conds[0], ins(bt, vt), ins(bf, vf), expr.bits)

    def _optimize_load(self, expr: Load):
        split = _const_ite(expr.addr)
        if split is None or expr.guard is not None:
            return None
        cond, a, b = split
        deref = ReadOnlyConstantDereferences(self.project, self.kb, self.manager, self.func_addr)
        arms = []
        for addr in (a, b):
            load = Load(
                self.manager.next_atom(), Const(self.manager.next_atom(), addr, expr.addr.bits), expr.size, expr.endness
            )
            value = deref.optimize(load)
            if not (isinstance(value, Const) and isinstance(value.value, int)):
                return None
            arms.append(value.value_int)
        return self._ite(expr, cond, arms[0], arms[1], expr.bits)
