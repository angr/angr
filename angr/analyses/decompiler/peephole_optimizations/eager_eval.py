from __future__ import annotations

from math import gcd

from angr.ailment import ExpressionKind
from angr.ailment.expression import (
    FLOAT_OPS,
    ITE,
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
)
from angr.utils.bits import sign_extend

from .base import PeepholeOptimizationExprBase
from .known_bits import block_defs_resolver, known_bits


class EagerEvaluation(PeepholeOptimizationExprBase):
    """
    Eagerly evaluates certain types of expressions.
    """

    __slots__ = ("_block_defs",)

    NAME = "Eager expression evaluation"
    expr_classes = (BinaryOp, UnaryOp, Convert, ITE)
    expr_ops = (
        BinaryOpKind.Add,
        BinaryOpKind.Sub,
        BinaryOpKind.And,
        BinaryOpKind.Mul,
        BinaryOpKind.Div,
        BinaryOpKind.Mod,
        BinaryOpKind.Shr,
        BinaryOpKind.Sar,
        BinaryOpKind.Shl,
        BinaryOpKind.Or,
        BinaryOpKind.Xor,
        BinaryOpKind.CmpEQ,
        BinaryOpKind.CmpNE,
        BinaryOpKind.CmpLT,
        BinaryOpKind.CmpLE,
        BinaryOpKind.CmpGT,
        BinaryOpKind.CmpGE,
        BinaryOpKind.LogicalAnd,
        BinaryOpKind.LogicalOr,
        UnaryOpKind.Neg,
    )

    def _product_fits(self, x, c: int, bits: int, signed: bool) -> bool:
        """
        Check whether x * c at `bits` bits equals x * c in the integers for every value that x can take.
        The range of x comes from its shape or from the known-zero bits of its definition.
        """
        c &= (1 << bits) - 1
        if signed:
            if c >> (bits - 1):
                c = (1 << bits) - c
            if isinstance(x, Convert) and x.to_bits == bits and x.from_bits < bits and x.is_signed:
                return (1 << (x.from_bits - 1)) * c < 1 << (bits - 1)
            upper = self._upper_bound(x)
            return upper is not None and upper * c < 1 << (bits - 1)
        upper = self._upper_bound(x)
        return upper is not None and upper * c < 1 << bits

    def _upper_bound(self, x) -> int | None:
        """Return the largest value of x as an unsigned integer when its top bits are known to be zero."""
        bits = x.bits
        zeros = 0
        if isinstance(x, Convert) and x.to_bits > x.from_bits and not x.is_signed:
            zeros = ((1 << bits) - 1) & ~((1 << x.from_bits) - 1)
        elif isinstance(x, BinaryOp) and isinstance(x.operands[1], Const) and isinstance(x.operands[1].value, int):
            if x.op == BinaryOpKind.And:
                zeros = ((1 << bits) - 1) & ~x.operands[1].value
            elif x.op == BinaryOpKind.Shr and 0 < x.operands[1].value < bits:
                zeros = ((1 << bits) - 1) & ~((1 << (bits - x.operands[1].value)) - 1)
        block_defs = getattr(self, "_block_defs", None)
        if block_defs is not None:
            zeros |= known_bits(x, block_defs_resolver(block_defs), tmps=block_defs.tmps)[0]
        if not zeros >> (bits - 1):
            return None
        return ((1 << bits) - 1) & ~zeros

    def optimize(self, expr, block_defs=None, **kwargs):  # type: ignore
        self._block_defs = block_defs
        if isinstance(expr, BinaryOp):
            return self._optimize_binaryop(expr)
        if isinstance(expr, Convert):
            return self._optimize_convert(expr)
        if isinstance(expr, UnaryOp):
            return self._optimize_unaryop(expr)
        if isinstance(expr, ITE):
            return self._optimize_ite(expr)
        return None

    @staticmethod
    def _optimize_ite(expr: ITE):
        cond = expr.cond
        if isinstance(cond, Const) and isinstance(cond.value, int):
            return expr.iftrue if cond.value != 0 else expr.iffalse
        if expr.iftrue.likes(expr.iffalse):
            return expr.iftrue
        return None

    def _optimize_binaryop(self, expr: BinaryOp):
        # The identities below assume integer arithmetic and are not generally valid under IEEE 754.
        if expr.op in FLOAT_OPS:
            return None

        op0, op1 = expr.operands
        if expr.op == BinaryOpKind.Add:
            if (
                isinstance(op0, Const)
                and isinstance(op0.value, int)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
            ):
                # const + const ==> const
                mask = (1 << expr.bits) - 1
                return Const(expr.idx, (op0.value + op1.value) & mask, expr.bits, **expr.tags)
            if isinstance(op1, Const) and isinstance(op1.value, int) and op1.value < 0:
                # x + (-A)  ==>  x - A
                new_op1 = Const(
                    op1.idx,
                    -op1.value,
                    op1.bits,
                    **op1.tags,
                )
                return BinaryOp(
                    expr.idx,
                    BinaryOpKind.Sub,
                    [op0, new_op1],
                    expr.signed,
                    bits=expr.bits,
                    **expr.tags,
                )
            if isinstance(op1, Const) and op1.value == 0:
                return op0
            for neg, other in ((op0, op1), (op1, op0)):
                if (
                    isinstance(neg, UnaryOp)
                    and neg.op == UnaryOpKind.Neg
                    and neg.operand.bits == other.bits == expr.bits
                    and neg.operand.likes(other)
                ):
                    # -x + x  ==>  0
                    return Const(expr.idx, 0, expr.bits, **expr.tags)
            if (
                isinstance(op1, Const)
                and isinstance(op1.value, int)
                and isinstance(op0, BinaryOp)
                and isinstance(op0.operands[1], Const)
                and isinstance(op0.operands[1].value, int)
            ):
                left = op0
                inner_expr, const_0 = left.operands
                const_1 = op1
                if left.op == BinaryOpKind.Add:
                    return BinaryOp(
                        left.idx,
                        BinaryOpKind.Add,
                        [inner_expr, Const(const_0.idx, const_0.value + const_1.value, const_0.bits)],
                        expr.signed,
                        **expr.tags,
                    )
                if left.op == BinaryOpKind.Sub:
                    return BinaryOp(
                        left.idx,
                        BinaryOpKind.Add,
                        [inner_expr, Const(const_0.idx, const_1.value - const_0.value, const_0.bits)],
                        expr.signed,
                        **expr.tags,
                    )
            if op0.likes(op1):
                # x + x => 2 * x
                # the Mul takes over expr.idx; VariableMap keys variables by idx, so the new constant needs its own
                count = Const(self.manager.next_atom(), 2, op0.bits, **expr.tags)
                return BinaryOp(expr.idx, BinaryOpKind.Mul, [op0, count], expr.signed, **expr.tags)

            op0_is_mulconst = (
                isinstance(op0, BinaryOp)
                and op0.op == BinaryOpKind.Mul
                and (isinstance(op0.operands[0], Const) or isinstance(op0.operands[1], Const))
            )
            op1_is_mulconst = (
                isinstance(op1, BinaryOp)
                and op1.op == BinaryOpKind.Mul
                and (isinstance(op1.operands[0], Const) or isinstance(op1.operands[1], Const))
            )
            const0, x0 = None, None
            const1, x1 = None, None
            if op0_is_mulconst:
                if isinstance(op0.operands[0], Const):
                    const0, x0 = op0.operands
                elif isinstance(op0.operands[1], Const):
                    x0, const0 = op0.operands
            if op1_is_mulconst:
                if isinstance(op1.operands[0], Const):
                    const1, x1 = op1.operands
                elif isinstance(op1.operands[1], Const):
                    x1, const1 = op1.operands

            if op0_is_mulconst ^ op1_is_mulconst:
                if x0 is not None and const0 is not None and isinstance(const0.value, int) and x0.likes(op1):
                    # x * A + x => (A + 1) * x
                    new_const = Const(const0.idx, const0.value + 1, const0.bits, **const0.tags)
                    return BinaryOp(expr.idx, BinaryOpKind.Mul, [x0, new_const], expr.signed, **expr.tags)
                if x1 is not None and const1 is not None and isinstance(const1.value, int) and x1.likes(op0):
                    # x + x * A => (A + 1) * x
                    new_const = Const(const1.idx, const1.value + 1, const1.bits, **const1.tags)
                    return BinaryOp(expr.idx, BinaryOpKind.Mul, [x1, new_const], expr.signed, **expr.tags)
            elif op0_is_mulconst and op1_is_mulconst:
                assert x0 is not None and x1 is not None and const0 is not None and const1 is not None
                if isinstance(const0.value, int) and isinstance(const1.value, int) and x0.likes(x1):
                    # x * A + x * B => (A + B) * x
                    new_const = Const(const0.idx, const0.value + const1.value, const0.bits, **const0.tags)
                    return BinaryOp(expr.idx, BinaryOpKind.Mul, [x0, new_const], expr.signed, **expr.tags)

            if isinstance(op0, StackBaseOffset) and isinstance(op1, Const) and op1.is_int:
                return StackBaseOffset(expr.idx, op0.bits, op0.offset + op1.value_int, **expr.tags)
            if isinstance(op1, StackBaseOffset) and isinstance(op0, Const) and op0.is_int:
                return StackBaseOffset(expr.idx, op1.bits, op1.offset + op0.value_int, **expr.tags)

        elif expr.op == BinaryOpKind.Sub:
            if (
                isinstance(op0, Const)
                and isinstance(op0.value, int)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
            ):
                mask = (1 << expr.bits) - 1
                return Const(expr.idx, (op0.value - op1.value) & mask, expr.bits, **expr.tags)
            if isinstance(op1, Const) and op1.is_int and op1.sign_bit == 1:
                # x - (-A)  ==>  x + A
                assert isinstance(op1.value, int)
                mask = (1 << op1.bits) - 1
                complement = Const(
                    op1.idx,
                    ((~op1.value) + 1) & mask,
                    op1.bits,
                    **op1.tags,
                )
                return BinaryOp(
                    expr.idx,
                    BinaryOpKind.Add,
                    [op0, complement],
                    expr.signed,
                    bits=expr.bits,
                    **expr.tags,
                )

            if (
                isinstance(op1, Const)
                and isinstance(op1.value, int)
                and isinstance(op0, BinaryOp)
                and isinstance(op0.operands[1], Const)
                and isinstance(op0.operands[1].value, int)
            ):
                left = op0
                inner_expr, const_0 = left.operands
                const_1 = op1
                if left.op == BinaryOpKind.Add:
                    return BinaryOp(
                        left.idx,
                        BinaryOpKind.Sub,
                        [inner_expr, Const(const_0.idx, const_1.value - const_0.value, const_0.bits)],
                        expr.signed,
                        **expr.tags,
                    )
                if left.op == BinaryOpKind.Sub:
                    return BinaryOp(
                        left.idx,
                        BinaryOpKind.Sub,
                        [inner_expr, Const(const_0.idx, const_0.value + const_1.value, const_0.bits)],
                        expr.signed,
                        **expr.tags,
                    )
            if isinstance(op0, Const) and op0.value == 0:
                return UnaryOp(expr.idx, UnaryOpKind.Neg, op1, **expr.tags)

            r = EagerEvaluation._combine_like_terms(expr)
            if r is not None:
                return r

            if isinstance(op0, StackBaseOffset) and isinstance(op1, StackBaseOffset):
                assert isinstance(op0.offset, int) and isinstance(op1.offset, int)
                return Const(expr.idx, op0.offset - op1.offset, expr.bits, **expr.tags)

            # `C - (sp + off)` is `-sp + (C - off)`, which is not a stack address
            if isinstance(op0, StackBaseOffset) and isinstance(op1, Const) and op1.is_int:
                return StackBaseOffset(expr.idx, op0.bits, op0.offset - op1.value_int, **expr.tags)

        elif expr.op == BinaryOpKind.And:
            op0, op1 = expr.operands
            if (
                isinstance(op0, Const)
                and isinstance(op0.value, int)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
            ):
                return Const(expr.idx, (op0.value & op1.value), expr.bits, **expr.tags)
            if isinstance(op1, Const) and op1.value == 0:
                return Const(expr.idx, 0, expr.bits, **expr.tags)
            if op0.likes(op1):
                return op0

        elif expr.op in {BinaryOpKind.LogicalAnd, BinaryOpKind.LogicalOr}:
            op0, op1 = expr.operands
            if op0.likes(op1):
                return op0

        elif expr.op == BinaryOpKind.Mul:
            if isinstance(op1, Const) and op1.value == 1:
                # x * 1 => x
                return op0 if op0.bits == expr.bits else Convert(expr.idx, op0.bits, expr.bits, False, op0, **expr.tags)
            if isinstance(op0, Const) and op0.is_int and isinstance(op1, Const) and op1.is_int:
                assert isinstance(op0.value, int) and isinstance(op1.value, int)
                # constant multiplication
                mask = (1 << expr.bits) - 1
                return Const(expr.idx, (op0.value * op1.value) & mask, expr.bits, **expr.tags)
            if {op0.kind, op1.kind} == {ExpressionKind.BinaryOp, ExpressionKind.Const}:
                op0, op1 = expr.operands
                const_, x0 = (op0, op1) if isinstance(op0, Const) else (op1, op0)
                if x0.op == BinaryOpKind.Mul and (
                    isinstance(x0.operands[0], Const) or isinstance(x0.operands[1], Const)
                ):
                    # (A * x) * C => (A * C) * x
                    if isinstance(x0.operands[0], Const):
                        const_x0, x = x0.operands[0], x0.operands[1]
                    else:
                        const_x0, x = x0.operands[1], x0.operands[0]
                    if not (isinstance(const_.value, int) and isinstance(const_x0.value, int)):
                        return None
                    new_const = Const(const_.idx, const_.value * const_x0.value, const_.bits, **const_x0.tags)
                    return BinaryOp(
                        expr.idx, BinaryOpKind.Mul, [x, new_const], expr.signed, bits=expr.bits, **expr.tags
                    )

        elif (
            expr.op == BinaryOpKind.Div
            and isinstance(op1, Const)
            and op1.is_int
            and isinstance(op0, BinaryOp)
            and op0.op == BinaryOpKind.Mul
            and isinstance(op0.operands[1], Const)
            and op0.operands[1].is_int
        ):
            expr0, const_0 = expr.operands
            const_1 = expr0.operands[1]
            if const_0.value_int != 0 and const_1.value_int != 0:
                gcd_ = gcd(const_0.value_int, const_1.value_int)
                # (x * c1) / c0 == (x * (c1 / g)) / (c0 / g) only holds when x * c1 does not wrap at its width
                if gcd_ != 1 and self._product_fits(
                    expr0.operands[0], const_1.value_int, expr0.bits, bool(expr.signed)
                ):
                    new_const_1 = Const(const_1.idx, const_1.value_int // gcd_, const_1.bits, **const_1.tags)
                    new_const_0 = Const(const_0.idx, const_0.value_int // gcd_, const_0.bits, **const_0.tags)
                    mul = BinaryOp(
                        expr0.idx,
                        BinaryOpKind.Mul,
                        (expr0.operands[0], new_const_1),
                        expr0.signed,
                        bits=expr0.bits,
                        **expr0.tags,
                    )
                    return BinaryOp(
                        expr.idx, BinaryOpKind.Div, (mul, new_const_0), expr.signed, bits=expr.bits, **expr.tags
                    )

        elif expr.op == BinaryOpKind.Mod:
            op0, op1 = expr.operands
            if (
                isinstance(op0, Const)
                and isinstance(op0.value, int)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
                and op1.value != 0
            ):
                return Const(expr.idx, op0.value % op1.value, expr.bits, **expr.tags)

        elif expr.op in {BinaryOpKind.Shr, BinaryOpKind.Sar} and isinstance(op1, Const) and isinstance(op1.value, int):
            expr0, expr1 = expr.operands
            if (
                isinstance(expr0, BinaryOp)
                and expr0.op == BinaryOpKind.Shr
                and isinstance(expr0.operands[1], Const)
                and isinstance(expr0.operands[1].value, int)
            ):
                # (a >> M) >> N  ==>  a >> (M + N). The value is non-negative after a logical shift by M > 0, so
                # an arithmetic shift of the value is also a logical shift. The result is 0 when all bits are gone.
                const_a = expr0.operands[1]
                const_b = expr1
                total = const_a.value + const_b.value
                if total >= expr.bits:
                    return Const(expr.idx, 0, expr.bits, **expr.tags)
                op = expr.op if const_a.value == 0 else BinaryOpKind.Shr
                const = Const(const_b.idx, total, const_b.bits, **const_b.tags)
                return BinaryOp(expr.idx, op, (expr0.operands[0], const), False, bits=expr.bits, **expr.tags)

            if (
                isinstance(expr0, BinaryOp)
                and expr0.op == BinaryOpKind.Div
                and expr.op == BinaryOpKind.Shr
                and not expr0.signed
                and isinstance(expr0.operands[1], Const)
                and isinstance(expr0.operands[1].value, int)
            ):
                # (a /u M0) >> M1  ==>  a /u (M0 * 2 ** M1)
                const_m0 = expr0.operands[1]
                const_m1 = expr1
                divisor = const_m0.value * 2**const_m1.value
                if const_m0.value == 0:
                    return None
                if divisor >= 1 << const_m0.bits:
                    # the divisor is larger than every dividend of this width
                    return Const(expr.idx, 0, expr.bits, **expr.tags)
                const = Const(const_m0.idx, divisor, const_m0.bits, **const_m0.tags)
                return BinaryOp(
                    expr.idx, BinaryOpKind.Div, (expr0.operands[0], const), False, bits=expr.bits, **expr.tags
                )

            if isinstance(expr0, Const) and isinstance(expr0.value, int):
                mask = (2**expr0.bits) - 1
                const_a = expr0.value & mask
                if expr.op == BinaryOpKind.Sar and const_a >> (expr0.bits - 1):
                    # an arithmetic shift fills with the sign bit
                    const_a -= 1 << expr0.bits
                return Const(expr0.idx, (const_a >> expr1.value) & mask, expr0.bits, **expr0.tags)

            if expr.op == BinaryOpKind.Shr and op0.bits <= op1.value:
                return Const(expr.idx, 0, op0.bits, **expr.tags)

        elif expr.op == BinaryOpKind.Shl and isinstance(op1, Const) and isinstance(op1.value, int):
            expr0, expr1 = expr.operands
            if isinstance(expr0, Const) and isinstance(expr0.value, int):
                const_a = expr0.value
                mask = (2**expr0.bits) - 1
                return Const(expr0.idx, (const_a << expr1.value) & mask, expr0.bits, **expr0.tags)

        elif expr.op == BinaryOpKind.Or:
            op0, op1 = expr.operands
            if (
                isinstance(op0, Const)
                and isinstance(op0.value, int)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
            ):
                return Const(expr.idx, op0.value | op1.value, expr.bits, **expr.tags)
            if isinstance(op0, Const) and op0.value == 0:
                return op1
            if isinstance(op1, Const) and op1.value == 0:
                return op0
            if isinstance(op0, Const) and op0.value == (1 << op0.bits) - 1:
                return op0
            if isinstance(op1, Const) and op1.value == (1 << op1.bits) - 1:
                return op1
            if op0.likes(op1):
                return op0

        elif expr.op == BinaryOpKind.Xor:
            op0, op1 = expr.operands
            if (
                isinstance(op0, Const)
                and isinstance(op0.value, int)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
            ):
                return Const(expr.idx, op0.value ^ op1.value, expr.bits, **expr.tags)
            if (
                isinstance(op0, BinaryOp)
                and op0.op == BinaryOpKind.Xor
                and isinstance(op1, BinaryOp)
                and op1.op == BinaryOpKind.Xor
                and op0.bits == op1.bits == expr.bits
            ):
                for a0, b in (op0.operands, op0.operands[::-1]):
                    for a1, c in (op1.operands, op1.operands[::-1]):
                        if a0.likes(a1):
                            # (a ^ b) ^ (a ^ c)  ==>  b ^ c
                            if isinstance(b, Const) and not isinstance(c, Const):
                                b, c = c, b
                            return BinaryOp(
                                expr.idx, BinaryOpKind.Xor, [b, c], expr.signed, bits=expr.bits, **expr.tags
                            )

        elif expr.op in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpLE, BinaryOpKind.CmpGE}:
            if op0.likes(op1):
                # x == x => 1
                return Const(expr.idx, 1, 1, **expr.tags)
            if isinstance(op0, Const) and isinstance(op1, Const):
                if expr.op == BinaryOpKind.CmpEQ:
                    return Const(expr.idx, 1 if op0.value == op1.value else 0, 1, **expr.tags)
                if expr.op == BinaryOpKind.CmpLE:
                    return Const(expr.idx, 1 if op0.value <= op1.value else 0, 1, **expr.tags)
                if expr.op == BinaryOpKind.CmpGE:
                    return Const(expr.idx, 1 if op0.value >= op1.value else 0, 1, **expr.tags)

        elif expr.op in {BinaryOpKind.CmpNE, BinaryOpKind.CmpLT, BinaryOpKind.CmpGT}:
            if op0.likes(op1):
                # x != x => 0
                return Const(expr.idx, 0, 1, **expr.tags)
            if isinstance(op0, Const) and isinstance(op1, Const):
                if expr.op == BinaryOpKind.CmpNE:
                    return Const(expr.idx, 1 if op0.value != op1.value else 0, 1, **expr.tags)
                if expr.op == BinaryOpKind.CmpLT:
                    return Const(expr.idx, 1 if op0.value < op1.value else 0, 1, **expr.tags)
                if expr.op == BinaryOpKind.CmpGT:
                    return Const(expr.idx, 1 if op0.value > op1.value else 0, 1, **expr.tags)

        return None

    @staticmethod
    def _combine_like_terms(expr: BinaryOp) -> BinaryOp | None:
        """
        Combine like terms for binary operations.
        """

        op = expr.op
        assert op in {BinaryOpKind.Add, BinaryOpKind.Sub}

        expr0, expr1 = expr.operands

        conv = None
        if isinstance(expr0, Convert) and expr0.from_bits < expr0.to_bits:
            conv = expr0.from_bits, expr0.to_bits, expr0.is_signed
            expr0 = expr0.operand

        if (
            isinstance(expr0, BinaryOp)
            and expr0.op == BinaryOpKind.Mul
            and isinstance(expr0.operands[1], Const)
            and isinstance(expr0.operands[1].value, int)
        ):
            n = expr0.operands[0]

            if isinstance(n, Convert) and n.from_bits > n.to_bits:
                if conv is not None and (n.to_bits, n.from_bits, n.is_signed) != conv:
                    return None
                n = n.operand

            if n.likes(expr1):
                # (n * C) - n  ==>  (C - 1) * n
                coeff_0 = expr0.operands[1]
                coeff = Const(coeff_0.idx, coeff_0.value - 1, expr.bits, **coeff_0.tags)
                return BinaryOp(expr.idx, BinaryOpKind.Mul, [n, coeff], expr.signed, bits=expr.bits, **expr.tags)
            if (
                isinstance(expr1, BinaryOp)
                and expr1.op == BinaryOpKind.Mul
                and isinstance(expr1.operands[1], Const)
                and isinstance(expr1.operands[1].value, int)
            ):
                n1 = expr1.operands[0]
                if n.likes(n1):
                    # (n * C) - (n1 * C1)  ==>  n * (C - C1)
                    coeff_0 = expr0.operands[1]
                    coeff_1 = expr1.operands[1]
                    coeff = Const(coeff_0.idx, coeff_0.value - coeff_1.value, expr.bits, **coeff_0.tags)
                    return BinaryOp(
                        expr.idx,
                        BinaryOpKind.Mul,
                        [n, coeff],
                        expr.signed,
                        bits=expr.bits,
                        **expr.tags,
                    )
        return None

    @staticmethod
    def _optimize_unaryop(expr: UnaryOp):
        if expr.op == UnaryOpKind.Neg and isinstance(expr.operand, Const) and isinstance(expr.operand.value, int):
            # Neg is the two's complement negation -x, and BitwiseNeg is ~x
            const_a = expr.operand.value
            mask = (2**expr.bits) - 1
            return Const(expr.idx, (-const_a) & mask, expr.bits, **expr.tags)

        return None

    @staticmethod
    def _optimize_convert(expr: Convert):
        if (
            isinstance(expr.operand, Const)
            and expr.operand.is_int
            and expr.from_type == Convert.TYPE_INT
            and expr.to_type == Convert.TYPE_INT
            and expr.from_bits > expr.to_bits
        ):
            assert isinstance(expr.operand.value, int)
            # truncation
            mask = (1 << expr.to_bits) - 1
            v = expr.operand.value & mask
            return Const(expr.idx, v, expr.to_bits, **expr.operand.tags)
        if (
            isinstance(expr.operand, Const)
            and expr.operand.is_int
            and expr.from_type == Convert.TYPE_INT
            and expr.to_type == Convert.TYPE_INT
            and expr.from_bits <= expr.to_bits
        ):
            assert isinstance(expr.operand.value, int)
            if expr.is_signed is False:
                # unsigned extension
                return Const(expr.idx, expr.operand.value, expr.to_bits, **expr.operand.tags)
            # signed extension
            v = sign_extend(expr.operand.value, expr.from_bits) & ((1 << expr.to_bits) - 1)
            return Const(expr.idx, v, expr.to_bits, **expr.operand.tags)
        return None
