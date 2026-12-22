# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest

import networkx

from angr.ailment import Block
from angr.ailment.expression import Phi, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Label, Return, Statement
from angr.go.optimization_passes.type_switch_simplifier import GoTypeSwitchSimplifier
from angr.utils.ail import is_phi_assignment


def _vvar(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 64, VirtualVariableCategory.REGISTER, oident=16)


def _phi(dst: int, *sources: tuple[int, int]) -> Assignment:
    phi = Phi(100 + dst, 64, [((addr, 0), _vvar(v)) for addr, v in sources])
    return Assignment(200 + dst, _vvar(dst), phi, ins_addr=0x30)


def _dst_varid(stmt: Statement) -> int:
    assert isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)
    return stmt.dst.varid


class TestGoTypeSwitchSimplifier(unittest.TestCase):
    def test_a_collapsed_phi_goes_behind_the_remaining_phis(self):
        # After the cache probe goes, the join block's first phi has one source from a remaining predecessor and
        # becomes a copy; the second phi keeps both. Every phi of a block comes before every statement that is
        # neither a label nor a phi, so the copy goes behind the second phi.
        a = Block(0x10, 4, statements=[], idx=0)
        b = Block(0x20, 4, statements=[], idx=0)
        join = Block(
            0x30,
            4,
            statements=[
                Label(0, "LABEL_30", ins_addr=0x30, block_idx=0),
                _phi(1, (0x10, 11), (0x40, 41)),
                _phi(2, (0x10, 12), (0x20, 22)),
                Return(0, [_vvar(1), _vvar(2)], ins_addr=0x30),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        graph.add_edge(a, join)
        graph.add_edge(b, join)
        simplifier = GoTypeSwitchSimplifier.__new__(GoTypeSwitchSimplifier)
        simplifier._graph = graph

        simplifier._collapse_single_source_phis()

        label, phi, copy, ret = join.statements
        assert isinstance(label, Label)
        assert is_phi_assignment(phi) and _dst_varid(phi) == 2
        assert isinstance(copy, Assignment) and _dst_varid(copy) == 1 and copy.src.likes(_vvar(11))
        assert isinstance(ret, Return)

    def test_the_copy_goes_behind_the_label_that_follows_the_phis(self):
        # in SSA form a block's label follows its phis; a jump to the label must still run the copy
        a = Block(0x10, 4, statements=[], idx=0)
        b = Block(0x20, 4, statements=[], idx=0)
        join = Block(
            0x30,
            4,
            statements=[
                _phi(1, (0x10, 11), (0x40, 41)),
                _phi(2, (0x10, 12), (0x20, 22)),
                Label(0, "LABEL_30", ins_addr=0x30, block_idx=0),
                Return(0, [_vvar(1), _vvar(2)], ins_addr=0x30),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        graph.add_edge(a, join)
        graph.add_edge(b, join)
        simplifier = GoTypeSwitchSimplifier.__new__(GoTypeSwitchSimplifier)
        simplifier._graph = graph

        simplifier._collapse_single_source_phis()

        phi, label, copy, ret = join.statements
        assert is_phi_assignment(phi) and _dst_varid(phi) == 2
        assert isinstance(label, Label)
        assert isinstance(copy, Assignment) and _dst_varid(copy) == 1 and copy.src.likes(_vvar(11))
        assert isinstance(ret, Return)


if __name__ == "__main__":
    unittest.main()
