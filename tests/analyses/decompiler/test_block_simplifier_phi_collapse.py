#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

from angr.ailment.block import Block
from angr.ailment.expression import Const, Expression, Phi, Tmp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, Label, NoOp, Statement
from angr.analyses.decompiler.block_simplifier import AILCodeLocation, BlockSimplifier


def _dst_varid(stmt: Statement) -> int:
    assert isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)
    return stmt.dst.varid


class TestBlockSimplifierPhiCollapse(unittest.TestCase):
    """A Phi assignment collapses to a constant only when every source is replaced by that constant."""

    def _case(self, manager: Manager):
        def vvar(varid: int) -> VirtualVariable:
            return VirtualVariable(manager.next_atom(), varid, 32, VirtualVariableCategory.REGISTER, 8)

        srcs = [vvar(72), vvar(52), vvar(63)]
        phi = Phi(manager.next_atom(), 32, [((0x41EAC3 + i, 0), v) for i, v in enumerate(srcs)])
        phi_stmt = Assignment(manager.next_atom(), vvar(15), phi, ins_addr=0x41EAC3)
        tmp = Tmp(manager.next_atom(), 21, 32)
        tmp_stmt = Assignment(manager.next_atom(), vvar(99), tmp, ins_addr=0x41EAC3)
        block = Block(0x41EAC3, 8, statements=[phi_stmt, tmp_stmt])
        return block, srcs, tmp

    def test_a_partially_replaced_phi_is_left_alone(self):
        manager = Manager()
        block, srcs, tmp = self._case(manager)
        zero = Const(manager.next_atom(), 0, 32)
        replacements = {
            AILCodeLocation(0x41EAC3, 0, 0): {srcs[0]: zero},
            # a non-vvar replacement on a later statement must not confuse the Phi check
            AILCodeLocation(0x41EAC3, 0, 1): {tmp: zero},
        }
        _, new_block = BlockSimplifier.replace_and_build(block, replacements, manager)
        stmt0, stmt1 = new_block.statements[:2]
        assert isinstance(stmt0, Assignment) and isinstance(stmt0.src, Phi)
        assert isinstance(stmt1, Assignment) and isinstance(stmt1.src, Const)

    def test_a_fully_replaced_phi_collapses_to_the_constant(self):
        manager = Manager()
        block, srcs, tmp = self._case(manager)
        zero = Const(manager.next_atom(), 0, 32)
        replacements = {
            AILCodeLocation(0x41EAC3, 0, 0): {v: zero for v in srcs},
            AILCodeLocation(0x41EAC3, 0, 1): {tmp: zero},
        }
        changed, new_block = BlockSimplifier.replace_and_build(block, replacements, manager)
        assert changed
        stmt0 = new_block.statements[0]
        assert isinstance(stmt0, Assignment)
        src = stmt0.src
        assert isinstance(src, Const) and src.value == 0

    def test_a_collapsed_phi_goes_behind_the_remaining_phis(self):
        # every phi of a block comes before every statement that is neither a label nor a phi, so a phi that collapses
        # to a constant ahead of another phi moves behind it
        manager = Manager()
        block, srcs, _ = self._case(manager)
        label = Label(manager.next_atom(), "LABEL_41eac3", ins_addr=0x41EAC3, block_idx=0)
        other = VirtualVariable(manager.next_atom(), 16, 32, VirtualVariableCategory.REGISTER, 12)
        other_phi = Phi(manager.next_atom(), 32, [((0x41EAC3, 0), other), ((0x41EAC4, 0), other)])
        other_stmt = Assignment(
            manager.next_atom(),
            VirtualVariable(manager.next_atom(), 17, 32, VirtualVariableCategory.REGISTER, 12),
            other_phi,
            ins_addr=0x41EAC3,
        )
        phi_stmt, tmp_stmt = block.statements
        block = Block(0x41EAC3, 8, statements=[label, phi_stmt, other_stmt, tmp_stmt])
        zero = Const(manager.next_atom(), 0, 32)
        replacements: dict[AILCodeLocation, dict[Expression, Expression]] = {
            AILCodeLocation(0x41EAC3, 0, 1): {v: zero for v in srcs}
        }

        changed, new_block = BlockSimplifier.replace_and_build(block, replacements, manager)

        assert changed
        new_label, new_phi, collapsed, new_tmp = new_block.statements
        assert isinstance(new_label, Label)
        assert isinstance(new_phi, Assignment) and isinstance(new_phi.src, Phi) and _dst_varid(new_phi) == 17
        assert isinstance(collapsed, Assignment) and isinstance(collapsed.src, Const) and _dst_varid(collapsed) == 15
        assert isinstance(new_tmp, Assignment) and _dst_varid(new_tmp) == 99

        # the Python implementation does the same
        changed_py, py_block = BlockSimplifier._replace_and_build_py(block, replacements, manager)
        assert changed_py
        assert [str(stmt) for stmt in py_block.statements] == [str(stmt) for stmt in new_block.statements]

    def test_a_noop_placeholder_does_not_keep_a_collapsed_phi_among_the_phis(self):
        # dead-assignment removal leaves a NoOp at the head of the block until it rebuilds the graph; the collapsed phi
        # still goes behind the phis that are left
        manager = Manager()
        block, srcs, _ = self._case(manager)
        noop = NoOp(manager.next_atom(), ins_addr=0x41EAC3)
        other = VirtualVariable(manager.next_atom(), 16, 32, VirtualVariableCategory.REGISTER, 12)
        other_phi = Phi(manager.next_atom(), 32, [((0x41EAC3, 0), other), ((0x41EAC4, 0), other)])
        other_stmt = Assignment(
            manager.next_atom(),
            VirtualVariable(manager.next_atom(), 17, 32, VirtualVariableCategory.REGISTER, 12),
            other_phi,
            ins_addr=0x41EAC3,
        )
        phi_stmt, tmp_stmt = block.statements
        block = Block(0x41EAC3, 8, statements=[noop, phi_stmt, other_stmt, tmp_stmt])
        zero = Const(manager.next_atom(), 0, 32)
        replacements: dict[AILCodeLocation, dict[Expression, Expression]] = {
            AILCodeLocation(0x41EAC3, 0, 1): {v: zero for v in srcs}
        }

        changed, new_block = BlockSimplifier.replace_and_build(block, replacements, manager)

        assert changed
        new_noop, new_phi, collapsed, new_tmp = new_block.statements
        assert isinstance(new_noop, NoOp)
        assert isinstance(new_phi, Assignment) and isinstance(new_phi.src, Phi) and _dst_varid(new_phi) == 17
        assert isinstance(collapsed, Assignment) and isinstance(collapsed.src, Const) and _dst_varid(collapsed) == 15
        assert isinstance(new_tmp, Assignment) and _dst_varid(new_tmp) == 99

        changed_py, py_block = BlockSimplifier._replace_and_build_py(block, replacements, manager)
        assert changed_py
        assert [str(stmt) for stmt in py_block.statements] == [str(stmt) for stmt in new_block.statements]

    def test_a_collapsed_phi_goes_behind_the_label_that_follows_the_phis(self):
        # in SSA form a block's label follows its phis; a jump to the label must still run the assignment that
        # replaced the phi, so it goes behind the label
        manager = Manager()
        block, srcs, _ = self._case(manager)
        label = Label(manager.next_atom(), "LABEL_41eac3", ins_addr=0x41EAC3, block_idx=0)
        other = VirtualVariable(manager.next_atom(), 16, 32, VirtualVariableCategory.REGISTER, 12)
        other_phi = Phi(manager.next_atom(), 32, [((0x41EAC3, 0), other), ((0x41EAC4, 0), other)])
        other_stmt = Assignment(
            manager.next_atom(),
            VirtualVariable(manager.next_atom(), 17, 32, VirtualVariableCategory.REGISTER, 12),
            other_phi,
            ins_addr=0x41EAC3,
        )
        phi_stmt, tmp_stmt = block.statements
        block = Block(0x41EAC3, 8, statements=[phi_stmt, other_stmt, label, tmp_stmt])
        zero = Const(manager.next_atom(), 0, 32)
        replacements: dict[AILCodeLocation, dict[Expression, Expression]] = {
            AILCodeLocation(0x41EAC3, 0, 0): {v: zero for v in srcs}
        }

        changed, new_block = BlockSimplifier.replace_and_build(block, replacements, manager)

        assert changed
        new_phi, new_label, collapsed, new_tmp = new_block.statements
        assert isinstance(new_phi, Assignment) and isinstance(new_phi.src, Phi) and _dst_varid(new_phi) == 17
        assert isinstance(new_label, Label)
        assert isinstance(collapsed, Assignment) and isinstance(collapsed.src, Const) and _dst_varid(collapsed) == 15
        assert isinstance(new_tmp, Assignment) and _dst_varid(new_tmp) == 99

        changed_py, py_block = BlockSimplifier._replace_and_build_py(block, replacements, manager)
        assert changed_py
        assert [str(stmt) for stmt in py_block.statements] == [str(stmt) for stmt in new_block.statements]

    def test_different_constants_do_not_collapse(self):
        manager = Manager()
        block, srcs, _ = self._case(manager)
        consts = [Const(manager.next_atom(), i, 32) for i in range(3)]
        replacements: dict[AILCodeLocation, dict[Expression, Expression]] = {
            AILCodeLocation(0x41EAC3, 0, 0): dict(zip(srcs, consts))
        }
        _, new_block = BlockSimplifier.replace_and_build(block, replacements, manager)
        stmt0 = new_block.statements[0]
        assert isinstance(stmt0, Assignment) and isinstance(stmt0.src, Phi)


if __name__ == "__main__":
    unittest.main()
