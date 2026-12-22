from __future__ import annotations

import struct

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Convert

from .base import PeepholeOptimizationExprBase

_BITWISE_OPS = frozenset(
    {BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor, BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar}
)


def _float_const_bits(const: Const) -> int | None:
    """The bit pattern of a floating-point constant, or None if the constant is not one."""
    if not isinstance(const.value, float):
        return None
    if const.bits == 32:
        return struct.unpack("<I", struct.pack("<f", const.value))[0]
    if const.bits == 64:
        return struct.unpack("<Q", struct.pack("<d", const.value))[0]
    return None


class FloatConstBits(PeepholeOptimizationExprBase):
    """
    A floating-point constant under a bitwise operation or an integer widening is its bit pattern: a sign mask
    loaded into an FP register (``movsd xmm1, [-0.0]; xorpd xmm0, xmm1``) is ``0x8000000000000000``, not ``-0.0``.
    """

    __slots__ = ()

    NAME = "Replace floating-point constants under bitwise operations with their bit patterns"
    expr_classes = (BinaryOp, Convert)
    expr_ops = tuple(_BITWISE_OPS)

    def optimize(self, expr: BinaryOp | Convert, **kwargs):
        if isinstance(expr, Convert):
            if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
                return None
            operand = expr.operand
            if not isinstance(operand, Const):
                return None
            bits = _float_const_bits(operand)
            if bits is None:
                return None
            return Convert(
                expr.idx,
                expr.from_bits,
                expr.to_bits,
                expr.is_signed,
                Const(operand.idx, bits, operand.bits, **operand.tags),
                from_type=expr.from_type,
                to_type=expr.to_type,
                rounding_mode=expr.rounding_mode,
                vector_count=expr.vector_count,
                **expr.tags,
            )

        if expr.op not in _BITWISE_OPS:
            return None
        operands = list(expr.operands)
        changed = False
        for i, operand in enumerate(operands):
            if isinstance(operand, Const):
                bits = _float_const_bits(operand)
                if bits is not None:
                    operands[i] = Const(operand.idx, bits, operand.bits, **operand.tags)
                    changed = True
        if not changed:
            return None
        return BinaryOp(
            expr.idx,
            expr.op,
            operands,
            expr.signed,
            bits=expr.bits,
            rounding_mode=expr.rounding_mode,
            vector_count=expr.vector_count,
            vector_size=expr.vector_size,
            **expr.tags,
        )


_FLOAT_COMPARISONS = frozenset(
    {
        BinaryOpKind.CmpF,
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
        BinaryOpKind.CmpUN,
    }
)


def _float_from_bits(const: Const) -> float | None:
    """The floating-point value of an integer constant read as a bit pattern of its width."""
    if not isinstance(const.value, int):
        return None
    if const.bits == 32:
        return struct.unpack("<f", struct.pack("<I", const.value & 0xFFFFFFFF))[0]
    if const.bits == 64:
        return struct.unpack("<d", struct.pack("<Q", const.value & 0xFFFFFFFFFFFFFFFF))[0]
    return None


class FloatCompareConstBits(PeepholeOptimizationExprBase):
    """
    An integer constant compared as a floating-point value is a bit pattern: ``ucomiss xmm0, [0x800000]`` compares
    against FLT_MIN, not against 8388608.
    """

    __slots__ = ()

    NAME = "Replace integer constants in floating-point comparisons with the values of their bit patterns"
    expr_classes = (BinaryOp,)
    expr_ops = tuple(_FLOAT_COMPARISONS)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op not in _FLOAT_COMPARISONS:
            return None
        operands = list(expr.operands)
        changed = False
        for i, operand in enumerate(operands):
            if isinstance(operand, Const) and operand.bits == operands[1 - i].bits:
                value = _float_from_bits(operand)
                if value is not None:
                    operands[i] = Const(operand.idx, value, operand.bits, **operand.tags)
                    changed = True
        if not changed:
            return None
        return BinaryOp(expr.idx, expr.op, operands, expr.signed, bits=expr.bits, **expr.tags)
