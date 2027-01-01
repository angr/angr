from __future__ import annotations

from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Convert, Expression, VirtualVariable
from angr.ailment.statement import Assignment, Store

from .base import PeepholeOptimizationStmtBase

_ARITHMETIC = frozenset({BinaryOpKind.AddF, BinaryOpKind.SubF, BinaryOpKind.MulF, BinaryOpKind.DivF})


class X87NarrowingStore(PeepholeOptimizationStmtBase):
    """
    Narrow an x87 long double at an eight-byte store, including a stack store converted to an SSA assignment.
    VEX models x87 registers as F64, but a register copy preserves extended precision. Only the store rounds.
    """

    __slots__ = ()

    NAME = "x87: narrow long double stored as double"
    stmt_classes = (Store, Assignment)

    def _convert(self, value: Expression, bits: int) -> Convert:
        return Convert(
            self.manager.next_atom(),
            value.bits,
            bits,
            False,
            value,
            from_type=Convert.TYPE_FP,
            to_type=Convert.TYPE_FP,
            **value.tags,
        )

    def optimize(self, stmt: Store | Assignment, stmt_idx: int, block: Block, **kwargs):
        if isinstance(stmt, Store):
            if stmt.size != 8:
                return None
            data = stmt.data
        elif isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_stack and stmt.dst.bits == 64:
            data = stmt.src
        else:
            return None

        # Folding a long double into an x87 operation leaves the VEX result width on the expression.
        # The processor rounds the result when storing it, after the operation on the extended operand.
        if (
            isinstance(data, BinaryOp)
            and data.bits == 64
            and data.op in _ARITHMETIC
            and any(operand.bits == 80 for operand in data.operands)
            and all(operand.bits in (64, 80) for operand in data.operands)
        ):
            operands = [self._convert(op, 80) if op.bits == 64 else op for op in data.operands]
            data = BinaryOp(
                data.idx, data.op, operands, data.signed, bits=80, rounding_mode=data.rounding_mode, **data.tags
            )
        elif data.bits != 80:
            return None

        narrowed = self._convert(data, 64)
        if isinstance(stmt, Store):
            return Store(stmt.idx, stmt.addr, narrowed, stmt.size, stmt.endness, guard=stmt.guard, **stmt.tags)
        return Assignment(stmt.idx, stmt.dst, narrowed, **stmt.tags)
