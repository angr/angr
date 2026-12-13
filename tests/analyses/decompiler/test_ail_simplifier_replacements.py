#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Expression, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Return
from angr.analyses.decompiler.ail_simplifier import AILSimplifier
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from angr.code_location import AILCodeLocation

HEAD_ADDR = 0x1000
EXIT_ADDR = 0x2000
COND_LOC = AILCodeLocation(HEAD_ADDR, 0, 1)
RET_LOC = AILCodeLocation(EXIT_ADDR, 0, 0)


class _Case:
    """
    `v3 = v1 + v2 + v1` is used by a condition in the head block and by a return in the exit block.
    The return expression is `nesting` operations deep. The condition compares v3 with v4 or with 0.
    """

    def __init__(self, nesting: int, compare_with_vvar: bool = False):
        self.manager = Manager()
        self.value = self._add(self._add(self._vvar(1), self._vvar(2)), self._vvar(1))
        self.cond_use = self._vvar(3)
        self.ret_use = self._vvar(3)
        self.other_use = self._vvar(4)
        self.other_value = self._add(self._add(self._vvar(5), self._vvar(6)), self._vvar(5))

        ret_expr: Expression = self.ret_use
        for i in range(nesting):
            ret_expr = self._add(ret_expr, Const(self.manager.next_atom(), i + 1, 64))
        cond = BinaryOp(
            self.manager.next_atom(),
            BinaryOpKind.CmpEQ,
            [self.cond_use, self.other_use if compare_with_vvar else Const(self.manager.next_atom(), 0, 64)],
            False,
            bits=1,
        )
        self.head = Block(
            HEAD_ADDR,
            8,
            statements=[
                Assignment(0, self._vvar(3), self.value, ins_addr=HEAD_ADDR),
                ConditionalJump(
                    1,
                    cond,
                    Const(self.manager.next_atom(), EXIT_ADDR, 64),
                    Const(self.manager.next_atom(), 0x3000, 64),
                    ins_addr=HEAD_ADDR + 4,
                ),
            ],
            idx=0,
        )
        self.exit = Block(EXIT_ADDR, 4, statements=[Return(0, [ret_expr], ins_addr=EXIT_ADDR)], idx=0)
        self.replacements = {
            (HEAD_ADDR, 0): {COND_LOC: {self.cond_use: self.value}},
            (EXIT_ADDR, 0): {RET_LOC: {self.ret_use: self.value}},
        }
        if compare_with_vvar:
            self.replacements[(HEAD_ADDR, 0)][COND_LOC][self.other_use] = self.other_value

    def _vvar(self, varid: int) -> VirtualVariable:
        return VirtualVariable(self.manager.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=16)

    def _add(self, lhs: Expression, rhs: Expression) -> BinaryOp:
        return BinaryOp(self.manager.next_atom(), BinaryOpKind.Add, [lhs, rhs], False, bits=64)

    def simplifier(self) -> AILSimplifier:
        graph = networkx.DiGraph()
        graph.add_edge(self.head, self.exit)
        simplifier = AILSimplifier.__new__(AILSimplifier)
        simplifier.func_graph = graph
        simplifier.blocks = {}
        simplifier._ail_manager = self.manager
        simplifier._gp = None
        simplifier._avoid_vvar_ids = set()
        simplifier._stackarg_offset_manager = None
        simplifier._propagator = None
        simplifier._reaching_definitions = None
        return simplifier


class TestReplacementRejections(unittest.TestCase):
    def test_replace_and_build_reports_a_depth_rejection(self):
        case = _Case(nesting=11)
        rejections = []
        replaced, _ = BlockSimplifier.replace_and_build(
            case.exit, case.replacements[(EXIT_ADDR, 0)], case.manager, limit_rejections=rejections
        )
        assert not replaced
        assert rejections == [(RET_LOC, case.ret_use)]

    def test_no_use_is_replaced_when_one_replacement_is_too_deep(self):
        case = _Case(nesting=11)
        simplifier = case.simplifier()
        assert not simplifier._replace_exprs_in_blocks(case.replacements)
        assert not simplifier.blocks

    def test_all_uses_are_replaced_when_no_replacement_is_too_deep(self):
        case = _Case(nesting=2)
        simplifier = case.simplifier()
        assert simplifier._replace_exprs_in_blocks(case.replacements)
        cond_stmt = simplifier.blocks[case.head].statements[1]
        ret_stmt = simplifier.blocks[case.exit].statements[0]
        assert isinstance(cond_stmt, ConditionalJump) and isinstance(cond_stmt.condition, BinaryOp)
        assert cond_stmt.condition.operands[0].likes(case.value)
        assert "vvar_3" not in str(ret_stmt)

    def test_other_vvars_are_still_replaced(self):
        # v4 is only used by the condition, so the rejection of v3 at the return does not affect it
        case = _Case(nesting=11, compare_with_vvar=True)
        simplifier = case.simplifier()
        assert simplifier._replace_exprs_in_blocks(case.replacements)
        assert set(simplifier.blocks) == {case.head}
        cond_stmt = simplifier.blocks[case.head].statements[1]
        assert isinstance(cond_stmt, ConditionalJump) and isinstance(cond_stmt.condition, BinaryOp)
        assert cond_stmt.condition.operands[0].likes(case.cond_use)
        assert cond_stmt.condition.operands[1].likes(case.other_value)

    def test_no_occurrence_is_replaced_when_one_occurrence_in_the_same_statement_is_too_deep(self):
        # return ((v3 + 1) + ... + 9) + v3: the replacement of the deep occurrence is rejected
        case = _Case(nesting=9)
        deep_stmt = case.exit.statements[0]
        assert isinstance(deep_stmt, Return)
        shallow_use = case._vvar(3)
        stmt = Return(0, [case._add(deep_stmt.ret_exprs[0], shallow_use)], ins_addr=EXIT_ADDR)
        block = Block(EXIT_ADDR, 4, statements=[stmt], idx=0)
        replacements = {(EXIT_ADDR, 0): {RET_LOC: {case.ret_use: case.value, shallow_use: case.value}}}

        rejections = []
        replaced, _ = BlockSimplifier.replace_and_build(
            block, replacements[(EXIT_ADDR, 0)], case.manager, limit_rejections=rejections
        )
        assert replaced
        assert len(rejections) == 1

        simplifier = case.simplifier()
        simplifier.func_graph = networkx.DiGraph()
        simplifier.func_graph.add_node(block)
        assert not simplifier._replace_exprs_in_blocks(replacements)
        assert not simplifier.blocks


if __name__ == "__main__":
    unittest.main()
