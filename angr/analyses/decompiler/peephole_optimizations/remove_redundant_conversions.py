# pylint: disable=missing-class-docstring,too-many-boolean-expressions
from __future__ import annotations

import math
import struct

from angr.ailment.expression import (
    FLOAT_OPS,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Insert,
    Reinterpret,
    UnaryOp,
)
from angr.ailment.utils import is_lsb_overwrite
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.sim_type import SimTypeFloat

from .base import PeepholeOptimizationExprBase
from .known_bits import block_defs_resolver, known_bits

_FP_CMP_OPS = frozenset(
    {
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
    }
)

_FP_WIDTHS = frozenset((32, 64, 80))


class RemoveRedundantConversions(PeepholeOptimizationExprBase):
    __slots__ = ("_resolver", "_tmps")

    NAME = "Remove or rewrite redundant conversions around binary operators"
    expr_classes = (BinaryOp, Convert)
    expr_ops = (
        BinaryOpKind.And,
        BinaryOpKind.Add,
        BinaryOpKind.Sub,
        BinaryOpKind.CmpEQ,
        BinaryOpKind.CmpNE,
        BinaryOpKind.CmpLT,
        BinaryOpKind.CmpLE,
        BinaryOpKind.CmpGT,
        BinaryOpKind.CmpGE,
        *_FP_CMP_OPS,
    )

    def optimize(self, expr: BinaryOp | Convert, block_defs=None, **kwargs):
        self._resolver = block_defs_resolver(block_defs)
        self._tmps = None if block_defs is None else block_defs.tmps
        if isinstance(expr, BinaryOp):
            return self._optimize_BinaryOp(expr)
        if isinstance(expr, Convert):
            return self._optimize_Convert(expr)
        return None

    def _narrowed_fp_const(self, const: Const, from_bits: int, to_bits: int) -> Const | None:
        """The double constant *const* as a float constant, when it is exactly representable."""
        if (from_bits, to_bits) != (32, 64):
            return None
        value = const.value
        if isinstance(value, int):
            value = struct.unpack("<d", struct.pack("<Q", value & 0xFFFF_FFFF_FFFF_FFFF))[0]
        if not isinstance(value, float):
            return None
        try:
            packed = struct.pack("<f", value)
        except OverflowError:
            return None
        if struct.unpack("<f", packed)[0] != value and not math.isnan(value):
            return None
        return Const(self.manager.next_atom(), struct.unpack("<I", packed)[0], from_bits, **const.tags)

    def _narrow_sum(self, expr, bits: int) -> BinaryOp | None:
        """
        Get the low `bits` bits of `Add/Sub(Conv(bits->N, x), A)`, which is the sum of `x` and `A` at that width.
        """
        if not (isinstance(expr, BinaryOp) and expr.op in {"Add", "Sub"} and not expr.floating_point):
            return None
        op0, op1 = expr.operands
        if not (
            isinstance(op0, Convert)
            and isinstance(op1, Const)
            and isinstance(op1.value, int)
            and op0.from_bits == bits
            and op0.to_bits > bits >= 8
            and Convert.TYPE_FP not in (op0.from_type, op0.to_type)
        ):
            return None
        con = Const(op1.idx, op1.value & ((1 << bits) - 1), bits)
        return BinaryOp(expr.idx, expr.op, [op0.operand, con], expr.signed, bits=bits, **expr.tags)

    def _optimize_BinaryOp(self, expr: BinaryOp):
        if expr.op == "And" and isinstance(expr.operands[1], Const) and isinstance(expr.operands[1].value, int):
            # (Conv(n->N, x) + A) & (2**n - 1)  ==>  Conv(n->N, x + A)
            mask = expr.operands[1].value
            bits = mask.bit_length()
            if mask == (1 << bits) - 1:
                narrow = self._narrow_sum(expr.operands[0], bits)
                if narrow is not None:
                    return Convert(self.manager.next_atom(), bits, expr.bits, False, narrow, **expr.tags)
        # TODO make this lhs/rhs agnostic
        if isinstance(expr.operands[0], Convert):  # noqa: SIM102
            # check: is the lhs convert an up-cast and is rhs a const?
            if expr.operands[0].to_bits > expr.operands[0].from_bits and isinstance(expr.operands[1], Const):
                to_bits = expr.operands[0].to_bits
                from_bits = expr.operands[0].from_bits
                if expr.op == BinaryOpKind.And:
                    if 0 <= expr.operands[1].value <= ((1 << from_bits) - 1) or expr.operands[1].value >= (
                        1 << to_bits
                    ) - (1 << (from_bits - 1)):
                        con = Const(
                            self.manager.next_atom(), expr.operands[1].value, from_bits, **expr.operands[1].tags
                        )
                        new_expr = BinaryOp(
                            expr.idx,
                            BinaryOpKind.And,
                            (expr.operands[0].operand, con),
                            expr.signed,
                            bits=from_bits,
                            **expr.tags,
                        )
                        return Convert(
                            expr.operands[0].idx,
                            from_bits,
                            to_bits,
                            expr.operands[0].is_signed,
                            new_expr,
                            **expr.operands[0].tags,
                        )

                elif expr.op in _FP_CMP_OPS and (
                    expr.operands[0].from_type == Convert.TYPE_FP or expr.operands[0].to_type == Convert.TYPE_FP
                ):
                    # Conv(32F->64F, x) == c compares as a float iff c is a float
                    con = self._narrowed_fp_const(expr.operands[1], from_bits, to_bits)
                    if con is None:
                        return None
                    return BinaryOp(
                        expr.idx,
                        expr.op,
                        (expr.operands[0].operand, con),
                        expr.signed,
                        bits=1,
                        **expr.tags,
                    )

                elif expr.op in {
                    BinaryOpKind.CmpEQ,
                    BinaryOpKind.CmpNE,
                    BinaryOpKind.CmpGT,
                    BinaryOpKind.CmpGE,
                    BinaryOpKind.CmpLT,
                    BinaryOpKind.CmpLE,
                } and Convert.TYPE_FP not in (expr.operands[0].from_type, expr.operands[0].to_type):
                    if 0 <= expr.operands[1].value <= ((1 << from_bits) - 1) or (
                        expr.operands[0].is_signed and expr.operands[1].value >= (1 << to_bits) - (1 << (from_bits - 1))
                    ):
                        con = Const(
                            self.manager.next_atom(), expr.operands[1].value, from_bits, **expr.operands[1].tags
                        )
                        return BinaryOp(
                            expr.idx,
                            expr.op,
                            (expr.operands[0].operand, con),
                            expr.signed,
                            bits=1,
                            **expr.tags,
                        )

                # `Add(Conv(n->N, x), A)` is not `Conv(n->N, Add(x, A))` because the narrow sum drops the carry out of
                # n bits. We keep the sum at the width where it is computed.

        # a more complex case
        # (Conv(expr) >> A) & B == C  ==>  (expr >> A) & B == C
        if expr.op in {
            BinaryOpKind.CmpEQ,
            BinaryOpKind.CmpNE,
            BinaryOpKind.CmpGT,
            BinaryOpKind.CmpGE,
            BinaryOpKind.CmpLT,
            BinaryOpKind.CmpLE,
        } and isinstance(expr.operands[1], Const):
            op0 = expr.operands[0]
            if isinstance(op0, BinaryOp):
                left, b = op0.operands
                if (
                    isinstance(b, Const)
                    and isinstance(left, BinaryOp)
                    and left.op
                    in {
                        BinaryOpKind.Shr,
                        BinaryOpKind.Sar,
                        BinaryOpKind.Shl,
                    }
                ):
                    shift_lhs, a = left.operands
                    if isinstance(a, Const) and isinstance(shift_lhs, Convert):
                        from_bits = shift_lhs.from_bits
                        if 0 < a.value < from_bits:
                            c = expr.operands[1]
                            r0 = BinaryOp(
                                left.idx,
                                left.op,
                                [shift_lhs.operand, Const(a.idx, a.value, from_bits)],
                                left.signed,
                                bits=from_bits,
                                **left.tags,
                            )
                            r1 = BinaryOp(
                                op0.idx,
                                op0.op,
                                [r0, Const(b.idx, b.value, from_bits)],
                                op0.signed,
                                bits=from_bits,
                                **op0.tags,
                            )
                            return BinaryOp(
                                expr.idx,
                                expr.op,
                                [r1, Const(c.idx, c.value, from_bits)],
                                expr.signed,
                                bits=1,
                                **expr.tags,
                            )

        # simpler cases
        # (A & mask) & mask  ==>  A & mask
        if (
            expr.op == BinaryOpKind.And
            and isinstance(expr.operands[1], Const)
            and isinstance(expr.operands[0], BinaryOp)
            and expr.operands[0].op == BinaryOpKind.And
        ):
            inner_op0, inner_op1 = expr.operands[0].operands
            if (isinstance(inner_op0, Const) and inner_op0.value == expr.operands[1].value) or (
                isinstance(inner_op1, Const) and inner_op1.value == expr.operands[1].value
            ):
                return expr.operands[0]

        return None

    def _wide_op_fits(self, op: str, op0: Convert, op1: Convert, expr: Convert) -> bool:
        """
        Check whether `ext(trunc_n(a) op trunc_n(b))` equals `a op b` at the wide width.
        This holds when `a` and `b` are n-bit values extended the way the result is, and the result fits n bits.
        The ranges come from the shape of `a` and `b` and from the known-zero bits of their definitions.
        """
        n = expr.from_bits
        if op0.to_type != Convert.TYPE_INT or op0.from_type != Convert.TYPE_INT:
            return False
        limit = 1 << (n - 1) if expr.is_signed else 1 << n
        bounds = []
        for conv in (op0, op1):
            x = conv.operand
            if expr.is_signed and isinstance(x, Convert) and x.is_signed and x.from_bits < n and x.to_bits == x.bits:
                # `x` is a sign-extended narrow value
                bounds.append(1 << (x.from_bits - 1))
                continue
            zeros = known_bits(x, getattr(self, "_resolver", None), tmps=getattr(self, "_tmps", None))[0]
            if isinstance(x, Convert) and x.to_bits > x.from_bits and not x.is_signed:
                zeros |= ((1 << x.bits) - 1) & ~((1 << x.from_bits) - 1)
            bound = ((1 << x.bits) - 1) & ~zeros
            if bound >= limit:
                return False
            bounds.append(bound)
        if op == "Add" or (op == "Sub" and expr.is_signed):
            return bounds[0] + bounds[1] < limit
        if op == "Mul":
            return bounds[0] * bounds[1] < limit
        return False

    def _optimize_Convert(self, expr: Convert):
        operand_expr = expr.operand
        # Conv(big->small, Conv(small->big, x)) => x  (round-trip widening then narrowing)
        if (
            isinstance(operand_expr, Convert)
            and expr.to_bits == operand_expr.from_bits
            and expr.from_bits == operand_expr.to_bits
            and operand_expr.from_bits < operand_expr.to_bits
        ):
            if operand_expr.from_type == Convert.TYPE_INT and operand_expr.to_type == Convert.TYPE_FP:
                if expr.from_type == expr.to_type == Convert.TYPE_FP and operand_expr.to_bits == 64:
                    # int32 -> double -> float (VEX I32StoF64 + F64toF32): int32 is exact in double, so this is the
                    # single rounding of int32 -> float
                    return Convert(
                        expr.idx,
                        operand_expr.from_bits,
                        expr.to_bits,
                        operand_expr.is_signed,
                        operand_expr.operand,
                        from_type=Convert.TYPE_INT,
                        to_type=Convert.TYPE_FP,
                        **expr.tags,
                    )
            elif (
                # Same-type round-trip (e.g. Conv(64I->32I, Conv(32I->64I, x)))
                (expr.from_type == expr.to_type and operand_expr.from_type == operand_expr.to_type)
                # FP-narrowing of integer-widened value (e.g. Conv(64F->32F, Conv(32I->64I, x)))
                or (expr.to_type == Convert.TYPE_FP and operand_expr.from_type == Convert.TYPE_INT)
            ):
                return operand_expr.operand
        if (
            expr.from_type == expr.to_type == Convert.TYPE_INT
            and isinstance(operand_expr, Insert)
            and self.project is not None
            and is_lsb_overwrite(operand_expr)
            and expr.bits <= operand_expr.value.bits
        ):
            if expr.bits == operand_expr.value.bits:
                return operand_expr.value
            return Convert(
                expr.idx, operand_expr.value.bits, expr.bits, expr.is_signed, operand_expr.value, **expr.tags
            )
        # Conv(big->small, UnaryOp(Conv(small->big, x))) => UnaryOp(x)
        if (
            isinstance(operand_expr, UnaryOp)
            and not isinstance(operand_expr, Reinterpret)
            and isinstance(operand_expr.operand, Convert)
        ):
            inner_conv = operand_expr.operand
            if (
                inner_conv.from_bits == expr.to_bits
                and inner_conv.to_bits == expr.from_bits
                and inner_conv.from_bits < inner_conv.to_bits
            ):
                return UnaryOp(
                    operand_expr.idx,
                    operand_expr.op,
                    inner_conv.operand,
                    bits=expr.to_bits,
                    ins_addr=operand_expr.tags.get("ins_addr"),
                )
        if expr.to_bits < expr.from_bits and expr.from_type == expr.to_type == Convert.TYPE_INT:
            # Conv(N->n, Conv(n->N, x) + A)  ==>  x + A at n bits
            narrow = self._narrow_sum(operand_expr, expr.to_bits)
            if narrow is not None:
                return narrow
        if isinstance(operand_expr, BinaryOp) and not (
            operand_expr.op in FLOAT_OPS and expr.from_type == Convert.TYPE_INT
        ):
            # (an integer truncation of an FP result extracts bits; none of the integer identities below apply)
            if operand_expr.op in {
                BinaryOpKind.Mul,
                BinaryOpKind.Shl,
                BinaryOpKind.Div,
                BinaryOpKind.DivMod,
                BinaryOpKind.Mod,
                BinaryOpKind.Add,
                BinaryOpKind.Sub,
                BinaryOpKind.MulF,
                BinaryOpKind.DivF,
                BinaryOpKind.AddF,
                BinaryOpKind.SubF,
            }:
                op0, op1 = operand_expr.operands
                if (
                    isinstance(op0, Convert)
                    and isinstance(op1, Convert)
                    and op0.from_bits == op1.from_bits
                    and op0.to_bits == op1.to_bits
                    and expr.from_bits == op0.to_bits
                    and expr.to_bits == op1.from_bits
                    # We fold a narrowing of widened operands. `Conv(16->64, Conv(64->16, a) + Conv(64->16, b))` is not
                    # the 64-bit `a + b`, which carries out of bit 15, unless the operands are known to be small.
                    # C code keeps the fold of a zero-extension anyway because idiom recognition downstream depends
                    # on the wide form. Devirtualized VM code does not keep it because handlers add 16-bit halves of
                    # unrelated values. We never fold a sign-extension unless the operands are known to be small.
                    and (
                        expr.to_bits < expr.from_bits
                        or self._wide_op_fits(operand_expr.op, op0, op1, expr)
                        or not (expr.is_signed or getattr(self.project, "vm_deobfuscation", False))
                    )
                    # an int->float operand beside a float->float one: the fold would be an integer operation
                    and op0.from_type == op1.from_type == expr.to_type
                    and op0.to_type == op1.to_type == expr.from_type
                ):
                    signed = operand_expr.signed
                    if operand_expr.op in {BinaryOpKind.Div, BinaryOpKind.DivMod, BinaryOpKind.Mod}:
                        # The narrow division equals the wide division only when both operands are extended the
                        # same way. The narrow division is signed iff the operands are sign-extended, and then the
                        # wide division must be signed.
                        if bool(op0.is_signed) != bool(op1.is_signed) or (op0.is_signed and not operand_expr.signed):
                            return None
                        signed = bool(op0.is_signed)
                    return BinaryOp(
                        operand_expr.idx,
                        operand_expr.op,
                        [op0.operand, op1.operand],
                        signed,
                        **operand_expr.tags,
                    )
                if (
                    operand_expr.op in {BinaryOpKind.Div, BinaryOpKind.Mod}
                    and expr.to_bits < expr.from_bits
                    and isinstance(op0, Const)
                    and isinstance(op0.value, int)
                    and isinstance(op1, Convert)
                    and op1.to_bits == expr.from_bits
                    and op1.from_bits == expr.to_bits
                    and op1.from_type == op1.to_type == Convert.TYPE_INT
                    and bool(op1.is_signed) == bool(operand_expr.signed)
                ):
                    # a constant dividend extended the way the divisor is, such as cqto of a constant before idiv
                    n = expr.to_bits
                    low = op0.value & ((1 << n) - 1)
                    ext = low - (1 << n) if op1.is_signed and low >> (n - 1) else low
                    if ext & ((1 << expr.from_bits) - 1) == op0.value & ((1 << expr.from_bits) - 1):
                        return BinaryOp(
                            operand_expr.idx,
                            operand_expr.op,
                            [Const(op0.idx, low, n, **op0.tags), op1.operand],
                            bool(op1.is_signed),
                            **operand_expr.tags,
                        )
            elif operand_expr.op == BinaryOpKind.Or and expr.from_bits > expr.to_bits:
                # Conv(64->32,((vvar_183{reg 128} & 0xffffffff00000000<64>)
                #   | Conv(32->64, Load(addr=0x200002dc<32>, size=4, endness=Iend_LE))))
                # =>
                # Conv(64->32, Load(addr=0x200002dc<32>, size=4, endness=Iend_LE))
                high_mask = ((1 << expr.from_bits) - 1) - ((1 << expr.to_bits) - 1)
                op0, op1 = operand_expr.operands
                if (
                    isinstance(op0, BinaryOp)
                    and op0.op == BinaryOpKind.And
                    and isinstance(op0.operands[1], Const)
                    and op0.operands[1].value == high_mask
                ):
                    return Convert(
                        expr.idx,
                        expr.from_bits,
                        expr.to_bits,
                        expr.is_signed,
                        op1,
                        **expr.tags,
                    )
                if (
                    isinstance(op1, BinaryOp)
                    and op1.op == BinaryOpKind.And
                    and isinstance(op1.operands[1], Const)
                    and op1.operands[1].value == high_mask
                ):
                    return Convert(
                        expr.idx,
                        expr.from_bits,
                        expr.to_bits,
                        expr.is_signed,
                        op0,
                        **expr.tags,
                    )

            if (
                expr.to_bits < expr.from_bits
                and expr.from_type == Convert.TYPE_INT
                and expr.to_type == Convert.TYPE_INT
            ):
                if operand_expr.op in {
                    BinaryOpKind.Add,
                    BinaryOpKind.And,
                    BinaryOpKind.Xor,
                    BinaryOpKind.Or,
                    BinaryOpKind.Mul,
                }:
                    # ignore the high bits of each operand
                    op0, op1 = operand_expr.operands
                    new_op0 = Convert(
                        self.manager.next_atom(),
                        expr.from_bits,
                        expr.to_bits,
                        False,
                        op0,
                        **expr.tags,
                    )
                    new_op1 = Convert(
                        self.manager.next_atom(),
                        expr.from_bits,
                        expr.to_bits,
                        False,
                        op1,
                        **expr.tags,
                    )

                    return BinaryOp(
                        self.manager.next_atom(),
                        operand_expr.op,
                        [new_op0, new_op1],
                        operand_expr.signed,
                        bits=expr.to_bits,
                        **operand_expr.tags,
                    )
                if operand_expr.op in {BinaryOpKind.Shr, BinaryOpKind.Sar} and isinstance(
                    operand_expr.operands[0], Convert
                ):
                    op0, op1 = operand_expr.operands
                    assert isinstance(op0, Convert)
                    if (
                        op0.to_bits > op0.from_bits
                        and op0.to_bits == expr.from_bits
                        and op0.from_type == Convert.TYPE_INT
                        and op0.to_type == Convert.TYPE_INT
                    ):
                        new_operand = BinaryOp(
                            self.manager.next_atom(),
                            operand_expr.op,
                            [op0.operand, op1],
                            operand_expr.signed,
                            bits=op0.from_bits,
                            **operand_expr.tags,
                        )
                        return Convert(
                            self.manager.next_atom(),
                            new_operand.bits,
                            expr.to_bits,
                            expr.is_signed,
                            new_operand,
                            **expr.tags,
                        )
        # Conv(NI->MI, Call<returns_float>) => Conv(NF->MF, Call)
        # SSA may insert integer Convs to reconcile Call result width with the
        # x87 fpreg register; retype to FP when the prototype says float.
        # Only when both widths are FP widths: a 16-bit read of the result (cmp ax, ...) is an integer narrowing.
        if (
            expr.from_type == Convert.TYPE_INT
            and expr.to_type == Convert.TYPE_INT
            and expr.from_bits in _FP_WIDTHS
            and expr.to_bits in _FP_WIDTHS
            and isinstance(operand_expr, Call)
        ):
            call_proto = variable_map_of(self.manager).prototype(operand_expr)
            if call_proto is not None and isinstance(call_proto.returnty, SimTypeFloat):
                return Convert(
                    expr.idx,
                    expr.from_bits,
                    expr.to_bits,
                    expr.is_signed,
                    operand_expr,
                    from_type=Convert.TYPE_FP,
                    to_type=Convert.TYPE_FP,
                    **expr.tags,
                )
        return None
