from __future__ import annotations

from typing import TYPE_CHECKING

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, StackBaseOffset, UnaryOp, UnaryOpKind
from angr.utils.constants import is_alignment_mask

from .base import PeepholeOptimizationExprBase

if TYPE_CHECKING:
    from angr.ailment.expression import Expression


class TidyStackAddr(PeepholeOptimizationExprBase):
    """
    Consolidate StackBaseOffset objects and constant offsets within each stack address expression.
    """

    __slots__ = ()

    NAME = "Tidy stack addresses"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.And)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op in (BinaryOpKind.Add, BinaryOpKind.Sub):
            return self._optimize_add_sub(expr)
        if expr.op == BinaryOpKind.And:
            return self._optimize_and(expr)
        return None

    def _optimize_add_sub(self, expr: BinaryOp) -> Expression | None:
        has_binop = any(isinstance(operand, BinaryOp) for operand in expr.operands)
        if not has_binop:
            return None
        # fast path: StackBaseOffset +/- N stays untouched
        if isinstance(expr.operands[0], StackBaseOffset) and isinstance(expr.operands[1], Const):
            return None

        # consolidate all expressions into a list of expressions with their signs (True for +, False for -)
        all_operands: list[tuple[bool, Expression]] = []
        stack: list[tuple[bool, Expression]] = [(True, expr)]
        stackbase_count = 0
        while stack:
            sign, item = stack.pop(0)
            if isinstance(item, BinaryOp):
                if item.op == BinaryOpKind.Add:
                    stack.insert(0, (sign, item.operands[0]))
                    stack.insert(0, (sign, item.operands[1]))
                    continue
                if item.op == BinaryOpKind.Sub:
                    stack.insert(0, (sign, item.operands[0]))
                    stack.insert(0, (not sign, item.operands[1]))
                    continue
            if isinstance(item, StackBaseOffset):
                stackbase_count += 1
            all_operands.insert(0, (sign, item))

        if stackbase_count == 0:
            # only handles stack addresses for now
            return None

        # collect all constants until the next StackBaseOffset object and merge them into the prior StackBaseOffset
        # object.
        stackbaseoffset_objs: list[tuple[bool, StackBaseOffset]] = []

        # find StackBaseOffset objects and record their indices
        stackbaseoffset_indices = []
        for idx, (_, obj) in enumerate(all_operands):
            if isinstance(obj, StackBaseOffset):
                stackbaseoffset_indices.append(idx)

        has_changes = False
        # collect constants
        for i, stackbaseoffset_index in enumerate(stackbaseoffset_indices):
            stackbaseoffset_const = 0
            stackbaseoffset_obj: StackBaseOffset = all_operands[stackbaseoffset_index][1].copy()
            stackbaseoffset_sign: bool = all_operands[stackbaseoffset_index][0]

            next_stackbaseoffset_index = (
                stackbaseoffset_indices[i + 1] if i < len(stackbaseoffset_indices) - 1 else len(all_operands)
            )
            for j in range(i + 1, next_stackbaseoffset_index):
                positive, obj = all_operands[j]
                if isinstance(obj, Const):
                    has_changes = True
                    if positive:
                        stackbaseoffset_const += obj.value
                    else:
                        stackbaseoffset_const -= obj.value
            if stackbaseoffset_const != 0:
                if stackbaseoffset_sign:
                    stackbaseoffset_obj.offset += stackbaseoffset_const
                else:
                    stackbaseoffset_obj.offset += -stackbaseoffset_const
            stackbaseoffset_objs.append((stackbaseoffset_sign, stackbaseoffset_obj))

        if not has_changes:
            return None

        # building the final expression
        new_expr: Expression | None = None
        while stackbaseoffset_objs:
            sign, obj = stackbaseoffset_objs.pop(0)
            if new_expr is None:
                new_expr = obj if sign else UnaryOp(self.manager.next_atom(), UnaryOpKind.Neg, obj, **obj.tags)
            else:
                op = BinaryOpKind.Add if sign else BinaryOpKind.Sub
                new_expr = BinaryOp(
                    self.manager.next_atom(),
                    op,
                    [
                        new_expr,
                        obj,
                    ],
                    False,
                    **obj.tags,
                )

        for positive, obj in all_operands:
            if isinstance(obj, (StackBaseOffset, Const)):
                continue
            if new_expr is None:
                new_expr = obj
            else:
                op = BinaryOpKind.Add if positive else BinaryOpKind.Sub
                new_expr = BinaryOp(
                    self.manager.next_atom(),
                    op,
                    [
                        new_expr,
                        obj,
                    ],
                    False,
                    **obj.tags,
                )

        return new_expr

    @staticmethod
    def _optimize_and(expr: BinaryOp) -> Expression | None:
        op0, op1 = expr.operands
        if isinstance(op0, StackBaseOffset) and isinstance(op1, Const) and is_alignment_mask(op1.value):
            # e.g., sp-0x10 & 0xfffffff8
            return op0
        return None



class TidyStackAddrExactAlignment(TidyStackAddr):
    """
    TidyStackAddr for devirtualized VM bodies.
    We align `stack address & alignment mask` exactly from the sp that the VM body was explored with.
    """

    __slots__ = ()

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op == "And":
            return self._align(expr)
        return super().optimize(expr, **kwargs)

    def _align(self, expr: BinaryOp) -> Expression | None:
        from angr.analyses.stack_pointer_tracker import vm_entry_sp_alignment

        op0, op1 = expr.operands
        if not (isinstance(op0, StackBaseOffset) and isinstance(op0.offset, int) and isinstance(op1, Const)):
            return None
        if self.project is None or not isinstance(op1.value, int):
            return None
        low = ~op1.value & ((1 << expr.bits) - 1)
        gran = low + 1
        modulus, residue = vm_entry_sp_alignment(self.project)
        if low == 0 or low & gran or modulus % gran:
            return None
        # the VM pipeline never inlines, so stack offsets are relative to the entry sp and no `sp_shift` applies
        aligned = op0.copy()
        aligned.offset = op0.offset - (residue + op0.offset) % gran
        return aligned
