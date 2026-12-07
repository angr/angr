#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from unittest import mock

import networkx

import angr
from angr.ailment import Block, Manager
from angr.ailment.expression import Const, Phi, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return, Store
from angr.rust.optimization_passes import RedundantBlockRemover
from angr.utils.ail import is_phi_assignment


class TestRustRedundantBlockRemover(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\xc3", "amd64", load_address=0x400000)
        cfg = self.proj.analyses.CFGFast(normalize=True)
        self.func = cfg.functions[0x400000]
        self.manager = Manager()

    def _vvar(self, varid: int) -> VirtualVariable:
        return VirtualVariable(self.manager.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=16)

    def _const(self, value: int) -> Const:
        return Const(self.manager.next_atom(), value, 64)

    def _define(self, varid: int, value: int, addr: int) -> Assignment:
        return Assignment(self.manager.next_atom(), self._vvar(varid), self._const(value), ins_addr=addr)

    def _jump(self, target: int, addr: int) -> Jump:
        return Jump(self.manager.next_atom(), self._const(target), ins_addr=addr)

    def _phi(self, varid: int, srcs: list[tuple[int, int]], addr: int) -> Assignment:
        phi = Phi(self.manager.next_atom(), 64, [((src, 0), self._vvar(src_varid)) for src, src_varid in srcs])
        return Assignment(self.manager.next_atom(), self._vvar(varid), phi, ins_addr=addr)

    def _run(self, graph: networkx.DiGraph) -> networkx.DiGraph:
        with mock.patch.object(angr.Project, "is_rust_binary", new_callable=mock.PropertyMock, return_value=True):
            p = RedundantBlockRemover(self.func, self.manager, graph=graph, project=self.proj, kb=self.proj.kb)
        assert p.out_graph is not None
        return p.out_graph

    def _diamond(self) -> tuple[networkx.DiGraph, Block, Block, Block]:
        # 0x400000 branches to 0x400010 and 0x400020. Both of them jump to 0x400030
        cond = self._vvar(0)
        head = Block(
            0x400000,
            1,
            statements=[
                ConditionalJump(self.manager.next_atom(), cond, self._const(0x400010), self._const(0x400020)),
            ],
        )
        left = Block(0x400010, 1, statements=[self._define(1, 1, 0x400010), self._jump(0x400030, 0x400010)])
        right = Block(0x400020, 1, statements=[self._define(2, 2, 0x400020), self._jump(0x400030, 0x400020)])
        graph = networkx.DiGraph()
        graph.add_edges_from([(head, left), (head, right)])
        return graph, head, left, right

    def test_phi_merged_into_successor_phi(self):
        graph, _, left, right = self._diamond()
        merge = Block(
            0x400030,
            1,
            statements=[self._phi(3, [(0x400010, 1), (0x400020, 2)], 0x400030), self._jump(0x400040, 0x400030)],
        )
        other = Block(0x400038, 1, statements=[self._define(4, 4, 0x400038), self._jump(0x400040, 0x400038)])
        tail = Block(
            0x400040,
            1,
            statements=[
                self._phi(5, [(0x400030, 3), (0x400038, 4)], 0x400040),
                Return(self.manager.next_atom(), [self._vvar(5)], ins_addr=0x400040),
            ],
        )
        graph.add_edges_from([(left, merge), (right, merge), (merge, tail), (other, tail)])

        out = self._run(graph)

        assert merge not in out
        assert set(out.predecessors(tail)) == {left, right, other}
        phi = tail.statements[0]
        assert isinstance(phi, Assignment) and isinstance(phi.src, Phi) and isinstance(phi.dst, VirtualVariable)
        assert {
            (src[0], vvar.varid) for src, vvar in phi.src.src_and_vvars if src is not None and vvar is not None
        } == {
            (0x400010, 1),
            (0x400020, 2),
            (0x400038, 4),
        }

    def test_phi_moved_into_only_successor(self):
        graph, _, left, right = self._diamond()
        merge = Block(
            0x400030,
            1,
            statements=[self._phi(3, [(0x400010, 1), (0x400020, 2)], 0x400030), self._jump(0x400040, 0x400030)],
        )
        tail = Block(0x400040, 1, statements=[Return(self.manager.next_atom(), [self._vvar(3)], ins_addr=0x400040)])
        graph.add_edges_from([(left, merge), (right, merge), (merge, tail)])

        out = self._run(graph)

        assert merge not in out
        assert set(out.predecessors(tail)) == {left, right}
        phi = tail.statements[0]
        assert isinstance(phi, Assignment) and isinstance(phi.src, Phi) and isinstance(phi.dst, VirtualVariable)
        assert phi.dst.varid == 3
        assert {
            (src[0], vvar.varid) for src, vvar in phi.src.src_and_vvars if src is not None and vvar is not None
        } == {
            (0x400010, 1),
            (0x400020, 2),
        }

    def _merge_block(self) -> Block:
        return Block(
            0x400030,
            1,
            statements=[self._phi(3, [(0x400010, 1), (0x400020, 2)], 0x400030), self._jump(0x400040, 0x400030)],
        )

    def _store(self, addr: int) -> Store:
        return Store(self.manager.next_atom(), self._const(0x500000), self._const(4), 8, "Iend_LE", ins_addr=addr)

    @staticmethod
    def _phi_srcs(stmt) -> set[tuple[int, int | None]]:
        assert isinstance(stmt, Assignment) and isinstance(stmt.src, Phi)
        return {(src[0], None if vvar is None else vvar.varid) for src, vvar in stmt.src.src_and_vvars if src}

    def test_phi_moved_into_successor_with_unrelated_predecessor(self):
        graph, _, left, right = self._diamond()
        merge = self._merge_block()
        other = Block(0x400038, 1, statements=[self._store(0x400038), self._jump(0x400040, 0x400038)])
        tail = Block(0x400040, 1, statements=[Return(self.manager.next_atom(), [self._vvar(3)], ins_addr=0x400040)])
        graph.add_edges_from([(left, merge), (right, merge), (merge, tail), (other, tail)])
        # make 0x400038 reachable from the entry
        graph.add_edge(next(iter(graph.predecessors(left))), other)

        out = self._run(graph)

        assert merge not in out
        assert self._phi_srcs(tail.statements[0]) == {(0x400010, 1), (0x400020, 2), (0x400038, None)}

    def test_phi_moved_into_loop_head(self):
        graph, _, left, right = self._diamond()
        merge = self._merge_block()
        loop_head = Block(
            0x400040,
            1,
            statements=[
                ConditionalJump(self.manager.next_atom(), self._vvar(3), self._const(0x400050), self._const(0x400060)),
            ],
        )
        latch = Block(0x400050, 1, statements=[self._store(0x400050), self._jump(0x400040, 0x400050)])
        end = Block(0x400060, 1, statements=[Return(self.manager.next_atom(), [], ins_addr=0x400060)])
        graph.add_edges_from(
            [
                (left, merge),
                (right, merge),
                (merge, loop_head),
                (loop_head, latch),
                (latch, loop_head),
                (loop_head, end),
            ]
        )

        out = self._run(graph)

        assert merge not in out
        assert self._phi_srcs(loop_head.statements[0]) == {(0x400010, 1), (0x400020, 2), (0x400050, 3)}

    def test_phi_block_kept_when_predecessor_also_jumps_to_successor(self):
        graph, _, left, right = self._diamond()
        merge = self._merge_block()
        left.statements = [
            self._define(1, 1, 0x400010),
            ConditionalJump(self.manager.next_atom(), self._vvar(0), self._const(0x400030), self._const(0x400040)),
        ]
        tail = Block(0x400040, 1, statements=[Return(self.manager.next_atom(), [self._vvar(3)], ins_addr=0x400040)])
        graph.add_edges_from([(left, merge), (right, merge), (merge, tail), (left, tail)])

        out = self._run(graph)

        assert merge in out
        assert is_phi_assignment(merge.statements[0])


if __name__ == "__main__":
    unittest.main()
