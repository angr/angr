#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest
from collections import defaultdict
from unittest import mock

import networkx

import angr
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Phi,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.decompiler.dephication.graph_vvar_mapping import GraphDephicationVVarMapping
from angr.analyses.decompiler.structured_codegen.c import CAssignment, CStructuredCodeGenerator, CVariable
from angr.analyses.s_liveness import SLivenessAnalysis
from angr.sim_variable import SimStackVariable
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestDephicationInterference(unittest.TestCase):
    """
    The original implementation of Dephication did not properly check for all phi variables in a congruence class.
    Instead, it only went the operands of each phi statement and checked for interference among them.

    As such, two vvars that never appear together in one phi statement can still end up in the same phi congruence
    class through a chain, but my original implementation missed these.
    """

    @staticmethod
    def _naive_congruence_classes(graph) -> dict[int, list[int]]:
        """The transitive phi closure that SSA destruction performs, as a union-find."""
        parent: dict[int, int] = {}

        def find(x: int) -> int:
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for block in graph:
            for stmt in block.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and isinstance(stmt.src, Phi):
                    for _, vvar in stmt.src.src_and_vvars:
                        if vvar is None:
                            continue
                        root_dst, root_src = find(stmt.dst.varid), find(vvar.varid)
                        if root_dst != root_src:
                            parent[max(root_dst, root_src)] = min(root_dst, root_src)

        classes = defaultdict(list)
        for varid in parent:
            classes[find(varid)].append(varid)
        return classes

    def test_congruence_classes_are_conventional(self):
        bin_path = os.path.join(test_location, "x86_64", "ALLSTAR_9base_awk")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x403010, run_ccc=False)  # gettok
        func = cfg.functions[0x403010]

        interfering: list[tuple[int, int]] = []
        original = Clinic._collect_dephi_vvar_mapping_and_rewrite_blocks

        def collect(clinic, ail_graph, arg_vvars):
            mapping, copied = original(clinic, ail_graph, arg_vvars)
            liveness = clinic.project.analyses[SLivenessAnalysis].prep()(
                clinic.function,
                func_graph=ail_graph,
                entry=next(bb for bb in ail_graph if (bb.addr, bb.idx) == clinic.entry_node_addr),
                arg_vvars=[vvar for vvar, _ in arg_vvars.values()],
            )
            interference = liveness.interference_graph()
            for members in self._naive_congruence_classes(ail_graph).values():
                for i, first in enumerate(members):
                    for second in members[i + 1 :]:
                        # first != second: a self-loop says nothing about whether two *different* vvars may share
                        # a variable, and SLivenessAnalysis puts one on nearly every node
                        if first != second and interference.has_edge(first, second):
                            interfering.append((first, second))
            return mapping, copied

        Clinic._collect_dephi_vvar_mapping_and_rewrite_blocks = collect
        try:
            dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        finally:
            Clinic._collect_dephi_vvar_mapping_and_rewrite_blocks = original

        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not interfering, (
            "simultaneously live vvars share a phi congruence class, so SSA destruction will merge them into one "
            f"variable: {interfering}"
        )

    def test_congruence_classes_causing_incorrect_branch_conditions(self):
        bin_path = os.path.join(test_location, "x86_64", "cat")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x402FA0, run_ccc=False)  # gettok
        func = cfg.functions[0x402FA0]
        dec = proj.analyses.Decompiler(func, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # check for incorrect branch conditions, which was a result of the bug in the original implementation of
        # Dephication.
        all_findings = []
        for m in re.finditer(r"!(v\d+) & (v\d+)", dec.codegen.text):
            vvar1, vvar2 = m.group(1), m.group(2)
            if vvar1 == vvar2:
                assert False, f"Found an always-false branch condition (!{vvar1} & {vvar2}) in the decompiled code."
            all_findings.append((vvar1, vvar2))
        if not all_findings:
            assert False, "Did not find any expression of the form !vvar & vvar. Maybe the decompilation is incorrect?"

    def test_phi_destination_that_is_its_own_source(self):
        # lf_skip of sdiff (diffutils) at -O2: the loop counter is `v2 = Phi(v1, v3, v2)`, where v3 = v2 - 1 on one
        # path and v2 is kept on the other. v2 is still live after v3 is defined, because the loop exits when v2 is
        # 1. The two used to share one variable, so the exit test read the decremented counter.
        bin_path = os.path.join(test_location, "x86_64", "decbench", "diffutils_sdiff_O2_noinline_stripped")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x404C70, window=0x80)
        dec = proj.analyses.Decompiler(cfg.functions[0x404C70], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        m = re.search(r"(v\d+) = (v\d+) - 1;\s+if \((v\d+) == 1\)", dec.codegen.text)
        assert m is not None, dec.codegen.text
        assert m.group(1) != m.group(2)
        assert m.group(3) == m.group(2)


class TestDephicationWithoutPhi(unittest.TestCase):
    """Liveness and the (quadratic) interference graph are only needed when there is something to coalesce."""

    @staticmethod
    def _vvar(varid: int) -> VirtualVariable:
        return VirtualVariable(varid, varid, 64, VirtualVariableCategory.REGISTER, oident=16)

    def _mapping(self, graph: networkx.DiGraph, entry: Block) -> dict[int, int]:
        proj = angr.load_shellcode(b"\x90", arch="AMD64")
        func = proj.kb.functions.function(addr=0x400000, name="dummy", create=True)
        dephi = proj.analyses[GraphDephicationVVarMapping].prep()(
            func, graph, Manager(), entry=entry, vvar_id_start=100
        )
        assert dephi.vvar_to_vvar_mapping is not None
        return dephi.vvar_to_vvar_mapping

    def test_no_phi_skips_liveness(self):
        v = self._vvar
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(0, v(1), Const(0, 1, 64), ins_addr=0x400000),
                Jump(1, Const(1, 0x400004, 64), ins_addr=0x400001),
            ],
        )
        b = Block(
            0x400004,
            4,
            statements=[
                Assignment(0, v(2), BinaryOp(0, BinaryOpKind.Add, [v(1), Const(0, 1, 64)], bits=64), ins_addr=0x400004),
                Return(1, [v(2)], ins_addr=0x400005),
            ],
        )
        graph = networkx.DiGraph([(a, b)])
        with (
            mock.patch.object(SLivenessAnalysis, "_analyze") as analyze,
            mock.patch.object(SLivenessAnalysis, "interference_graph") as interference,
        ):
            mapping = self._mapping(graph, a)
        assert mapping == {}
        analyze.assert_not_called()
        interference.assert_not_called()

    def test_phi_sources_are_still_coalesced(self):
        v = self._vvar
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(0, v(1), Const(0, 1, 64), ins_addr=0x400000),
                ConditionalJump(1, Const(1, 1, 1), Const(1, 0x400010, 64), Const(1, 0x400020, 64), ins_addr=0x400001),
            ],
        )
        b = Block(
            0x400010,
            4,
            statements=[
                Assignment(0, v(2), Const(0, 2, 64), ins_addr=0x400010),
                Jump(1, Const(1, 0x400030, 64), ins_addr=0x400011),
            ],
        )
        c = Block(
            0x400020,
            4,
            statements=[
                Assignment(0, v(3), Const(0, 3, 64), ins_addr=0x400020),
                Jump(1, Const(1, 0x400030, 64), ins_addr=0x400021),
            ],
        )
        d = Block(
            0x400030,
            4,
            statements=[
                Assignment(0, v(4), Phi(0, 64, [((0x400010, 0), v(2)), ((0x400020, 0), v(3))]), ins_addr=0x400030),
                Return(1, [v(4)], ins_addr=0x400031),
            ],
        )
        graph = networkx.DiGraph([(a, b), (a, c), (b, d), (c, d)])
        with mock.patch.object(
            SLivenessAnalysis, "interference_graph", autospec=True, side_effect=SLivenessAnalysis.interference_graph
        ) as interference:
            mapping = self._mapping(graph, a)
        interference.assert_called_once()
        assert mapping == {2: 2, 3: 2, 4: 2}


class TestDephicationAddressTaken(unittest.TestCase):
    """An address-taken vvar is read and written through its own stack slot, e.g. by `scanf(&v)`.
    Coalescing the vvar with a phi source in another slot drops the copy between the two slots."""

    @staticmethod
    def _stack(varid: int, offset: int) -> VirtualVariable:
        return VirtualVariable(varid, varid, 64, VirtualVariableCategory.STACK, oident=offset)

    def _graph(self, offset_of_other: int):
        reg = VirtualVariable(9, 9, 64, VirtualVariableCategory.REGISTER, oident=16)
        a = Block(
            0x400000,
            4,
            statements=[ConditionalJump(0, Const(0, 1, 1), Const(0, 0x400010, 64), Const(0, 0x400020, 64))],
        )
        b = Block(
            0x400010,
            4,
            statements=[
                Assignment(0, self._stack(3, offset_of_other), Const(0, 7, 64), ins_addr=0x400010),
                Jump(1, Const(1, 0x400030, 64), ins_addr=0x400011),
            ],
        )
        c = Block(
            0x400020,
            4,
            statements=[
                Assignment(0, self._stack(2, -32), Const(0, 5, 64), ins_addr=0x400020),
                Assignment(1, reg, UnaryOp(1, UnaryOpKind.Reference, self._stack(2, -32), bits=64), ins_addr=0x400021),
                Jump(2, Const(2, 0x400030, 64), ins_addr=0x400022),
            ],
        )
        phi = Phi(0, 64, [((0x400010, 0), self._stack(3, offset_of_other)), ((0x400020, 0), self._stack(2, -32))])
        d = Block(
            0x400030,
            4,
            statements=[
                Assignment(0, self._stack(4, -32), phi, ins_addr=0x400030),
                Return(1, [self._stack(4, -32)], ins_addr=0x400031),
            ],
        )
        return networkx.DiGraph([(a, b), (a, c), (b, d), (c, d)]), a

    def _dephi(self, offset_of_other: int):
        graph, entry = self._graph(offset_of_other)
        proj = angr.load_shellcode(b"\x90", arch="AMD64")
        func = proj.kb.functions.function(addr=0x400000, name="dummy", create=True)
        return proj.analyses[GraphDephicationVVarMapping].prep()(func, graph, Manager(), entry=entry, vvar_id_start=100)

    def test_address_taken_source_from_another_slot_is_copied(self):
        dephi = self._dephi(-80)
        mapping = dephi.vvar_to_vvar_mapping
        assert mapping.get(2, 2) != mapping.get(4), mapping
        assert dephi.copied_vvar_ids

    def test_address_taken_source_in_the_same_slot_is_coalesced(self):
        dephi = self._dephi(-32)
        assert dephi.vvar_to_vvar_mapping == {2: 2, 3: 2, 4: 2}
        assert not dephi.copied_vvar_ids

    def test_source_shared_by_two_predecessors_is_copied_in_each(self):
        # the address-taken vvar 2 reaches the phi of another slot from two predecessors
        s = self._stack
        reg = VirtualVariable(9, 9, 64, VirtualVariableCategory.REGISTER, oident=16)
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(0, s(2, -32), Const(0, 5, 64), ins_addr=0x400000),
                Assignment(1, reg, UnaryOp(1, UnaryOpKind.Reference, s(2, -32), bits=64), ins_addr=0x400001),
                ConditionalJump(2, Const(2, 1, 1), Const(2, 0x400010, 64), Const(2, 0x400020, 64)),
            ],
        )
        b = Block(0x400010, 4, statements=[Jump(0, Const(0, 0x400030, 64), ins_addr=0x400010)])
        c = Block(0x400020, 4, statements=[Jump(0, Const(0, 0x400030, 64), ins_addr=0x400020)])
        phi = Phi(0, 64, [((0x400010, 0), s(2, -32)), ((0x400020, 0), s(2, -32))])
        d = Block(
            0x400030,
            4,
            statements=[Assignment(0, s(4, -80), phi, ins_addr=0x400030), Return(1, [s(4, -80)], ins_addr=0x400031)],
        )
        proj = angr.load_shellcode(b"\x90", arch="AMD64")
        func = proj.kb.functions.function(addr=0x400000, name="dummy", create=True)
        proj.analyses[GraphDephicationVVarMapping].prep()(
            func, networkx.DiGraph([(a, b), (a, c), (b, d), (c, d)]), Manager(), entry=a, vvar_id_start=100
        )
        new_phi = d.statements[0].src
        assert isinstance(new_phi, Phi)
        for (addr, _), vvar in new_phi.src_and_vvars:
            assert vvar is not None and vvar.varid != 2
            pred = b if addr == b.addr else c
            # each phi entry reads the copy made in its own predecessor
            assert any(isinstance(st, Assignment) and st.dst.varid == vvar.varid for st in pred.statements)

    def test_copy_between_unified_variables_is_not_rendered(self):
        # the inserted copy and its source are the same variable once we unify variables by stack slot
        cg = mock.MagicMock()
        u, w = SimStackVariable(-32, 8, ident="is_3"), SimStackVariable(-80, 8, ident="is_4")
        x = CVariable(SimStackVariable(-32, 8, ident="is_5"), unified_variable=u, codegen=cg)
        y = CVariable(SimStackVariable(-32, 8, ident="is_6"), unified_variable=u, codegen=cg)
        z = CVariable(SimStackVariable(-80, 8, ident="is_7"), unified_variable=w, codegen=cg)
        assert CStructuredCodeGenerator._is_self_assignment(CAssignment(x, y, codegen=cg))
        assert not CStructuredCodeGenerator._is_self_assignment(CAssignment(x, z, codegen=cg))


if __name__ == "__main__":
    unittest.main()
