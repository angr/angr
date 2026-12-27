# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

from angr.ailment import Block, Const
from angr.ailment.expression import Phi, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Label, NoOp, Statement
from angr.utils.ail import is_phi_assignment
from angr.utils.ssa import place_after_phis, remove_phi_sources_of_predecessor


def _vvar(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=16 + 4 * (varid % 8))


def _phi(dst: int, *sources: tuple[tuple[int, int], int]) -> Assignment:
    phi = Phi(100 + dst, 32, [(src, _vvar(v)) for src, v in sources])
    return Assignment(200 + dst, _vvar(dst), phi, ins_addr=0x1000)


def _copy(dst: int, src: int) -> Assignment:
    return Assignment(300 + dst, _vvar(dst), _vvar(src), ins_addr=0x1000)


def _label() -> Label:
    return Label(0, "LABEL_1000", ins_addr=0x1000, block_idx=0)


def _dst_varid(stmt: Statement) -> int:
    assert isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)
    return stmt.dst.varid


def _phis_first(statements: list[Statement]) -> bool:
    seen_other = False
    for stmt in statements:
        if is_phi_assignment(stmt):
            if seen_other:
                return False
        elif not isinstance(stmt, Label):
            seen_other = True
    return True


class TestPlaceAfterPhis(unittest.TestCase):
    def test_a_copy_between_phis_goes_behind_the_last_phi(self):
        stmts: list[Statement] = [
            _label(),
            _phi(1, ((0x10, 0), 11), ((0x20, 0), 21)),
            _copy(2, 12),
            _phi(3, ((0x10, 0), 13)),
            _copy(4, 3),
        ]
        ordered = place_after_phis(stmts, [2])
        assert ordered == [stmts[0], stmts[1], stmts[3], stmts[2], stmts[4]]
        assert _phis_first(ordered)

    def test_a_copy_behind_every_phi_stays(self):
        stmts: list[Statement] = [_label(), _phi(1, ((0x10, 0), 11)), _copy(2, 12), _copy(4, 1)]
        assert place_after_phis(stmts, [2]) is stmts

    def test_a_noop_placeholder_in_the_head_is_skipped_like_a_label(self):
        # dead-assignment removal leaves a NoOp where a statement was until it rebuilds the graph
        stmts = [NoOp(0, ins_addr=0x1000), _phi(1, ((0x10, 0), 11)), _copy(2, 12), _phi(3, ((0x10, 0), 13))]
        assert place_after_phis(stmts, [2]) == [stmts[0], stmts[1], stmts[3], stmts[2]]

    def test_a_copy_goes_behind_the_label_that_follows_the_phis(self):
        # in SSA form a block's label follows its phis; a jump to the label must still run the copy
        stmts: list[Statement] = [_copy(1, 11), _phi(3, ((0x10, 0), 13)), _label(), _copy(4, 3)]
        assert place_after_phis(stmts, [0]) == [stmts[1], stmts[2], stmts[0], stmts[3]]

    def test_a_statement_behind_the_head_of_the_block_never_moves(self):
        # the head ends at the first ordinary statement that was not a phi; nothing after it moves forward
        stmts: list[Statement] = [_phi(1, ((0x10, 0), 11)), _copy(4, 1), _copy(2, 12), _phi(3, ((0x10, 0), 13))]
        assert place_after_phis(stmts, [2]) is stmts


class TestRemovePhiSourcesOfPredecessor(unittest.TestCase):
    def test_a_phi_left_with_one_source_becomes_a_copy_behind_the_other_phis(self):
        # the first phi keeps one source once 0x20 goes, the second keeps two
        block = Block(
            0x1000,
            8,
            statements=[
                _label(),
                _phi(1, ((0x10, 0), 11), ((0x20, 0), 21)),
                _phi(2, ((0x10, 0), 12), ((0x20, 0), 22), ((0x30, 0), 32)),
                _copy(4, 1),
            ],
            idx=0,
        )
        pred = Block(0x20, 4, statements=[], idx=0)

        remove_phi_sources_of_predecessor(block, pred)

        assert _phis_first(block.statements), [str(s) for s in block.statements]
        label, phi, copy, last = block.statements
        assert isinstance(label, Label)
        assert isinstance(phi, Assignment) and isinstance(phi.src, Phi) and _dst_varid(phi) == 2
        assert [src for src, _ in phi.src.src_and_vvars] == [(0x10, 0), (0x30, 0)]
        assert isinstance(copy, Assignment) and _dst_varid(copy) == 1 and copy.src.likes(_vvar(11))
        assert _dst_varid(last) == 4

    def test_the_copy_goes_behind_the_label_that_follows_the_phis(self):
        block = Block(
            0x1000,
            8,
            statements=[
                _phi(1, ((0x10, 0), 11), ((0x20, 0), 21)),
                _phi(2, ((0x10, 0), 12), ((0x20, 0), 22), ((0x30, 0), 32)),
                _label(),
                _copy(4, 1),
            ],
            idx=0,
        )

        remove_phi_sources_of_predecessor(block, Block(0x20, 4, statements=[], idx=0))

        phi, label, copy, last = block.statements
        assert is_phi_assignment(phi) and _dst_varid(phi) == 2
        assert isinstance(label, Label)
        assert isinstance(copy, Assignment) and _dst_varid(copy) == 1 and copy.src.likes(_vvar(11))
        assert _dst_varid(last) == 4

    def test_a_block_without_a_copy_keeps_its_order(self):
        stmts = [_label(), _phi(1, ((0x10, 0), 11), ((0x20, 0), 21), ((0x30, 0), 31)), _copy(4, 1)]
        block = Block(0x1000, 8, statements=list(stmts), idx=0)
        remove_phi_sources_of_predecessor(block, Block(0x20, 4, statements=[], idx=0))
        assert isinstance(block.statements[0], Label)
        assert is_phi_assignment(block.statements[1])
        assert _dst_varid(block.statements[2]) == 4

    def test_only_the_named_statements_move(self):
        # an assignment that did not replace a phi stays where it is, even ahead of a phi
        stmts: list[Statement] = [Assignment(1, _vvar(5), Const(2, 0, 32), ins_addr=0x1000), _phi(1, ((0x10, 0), 11))]
        assert place_after_phis(stmts, []) is stmts


if __name__ == "__main__":
    unittest.main()
