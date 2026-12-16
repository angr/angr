# pylint:disable=too-many-boolean-expressions
from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Load
from angr.utils.loader import is_in_readonly_section, is_in_readonly_segment, is_pc

from .base import PeepholeOptimizationExprBase


class SimplifyPcRelativeLoads(PeepholeOptimizationExprBase):
    """
    Simplifying pc-relative loads.
    """

    __slots__ = ()

    NAME = "Simplify PC-relative loads"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Add,)

    def optimize(self, expr: BinaryOp, **kwargs):
        # Load(addr) + pc ==> Const()
        if expr.op == BinaryOpKind.Add and len(expr.operands) == 2 and isinstance(expr.operands[0], Load):
            op0, op1 = expr.operands

            assert self.project is not None
            if "ins_addr" not in expr.tags:
                return expr
            assert expr.tags["ins_addr"] is not None

            # check if op1 is PC
            if (
                isinstance(op1, Const)
                and op1.is_int
                and "ins_addr" in expr.tags
                and is_pc(self.project, expr.tags["ins_addr"], op1.value)  # type: ignore
                and isinstance(op0.addr, Const)
                and op0.addr.is_int
            ):
                # check if op0.addr points to a read-only section
                addr = op0.addr.value
                assert isinstance(addr, int)
                if is_in_readonly_section(self.project, addr) or is_in_readonly_segment(self.project, addr):
                    # found it!
                    # do the load first
                    try:
                        offset = self.project.loader.memory.unpack_word(addr, size=self.project.arch.bytes)
                    except KeyError:
                        return expr
                    value = offset + op1.value
                    return Const(self.manager.next_atom(), value, self.project.arch.bits, **expr.tags)

        return expr
