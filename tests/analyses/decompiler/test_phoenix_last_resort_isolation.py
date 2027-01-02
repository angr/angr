#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest
from unittest.mock import patch

import networkx

import angr
from angr import claripy
from angr.ailment import Manager
from angr.ailment.block import Block
from angr.ailment.expression import Const, Register
from angr.ailment.statement import IncompleteSwitchCaseHeadStatement, Jump
from angr.analyses.decompiler.region_overlay import OverlayManager
from angr.analyses.decompiler.structurer_nodes import (
    ConditionNode,
    MultiNode,
    SequenceNode,
)
from angr.analyses.decompiler.structuring.phoenix import PhoenixStructurer
from angr.analyses.decompiler.utils import sequence_to_blocks
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

from .test_rust_cfg_transformation import _dangling_terminators

test_location = os.path.join(bin_location, "tests")


class _Overlay:
    """Stands in for a region overlay graph: _last_resort_refinement() only calls filtered() on these."""

    def __init__(self, graph):
        self._graph = graph

    def filtered(self):
        return self._graph


class _Region:
    """Stands in for the region overlay: no edges are hidden, and only the type-4 cycle fallback reads cyclic."""

    cyclic = False

    @staticmethod
    def successors_only_hidden_edges():
        return set()


class TestPhoenixLastResortIsolation(unittest.TestCase):
    """
    Last-resort refinement buckets candidate edges by dominance, and immediate_dominators() only covers nodes
    reachable from the region head. For unreachable debris both dominance queries answer False, which is the
    first-choice bucket -- so an edge that is a node's only way in gets virtualized and the node is orphaned. No
    schema can reattach an isolated node, so the region never reduces.
    """

    @staticmethod
    def _block(m, addr):
        return Block(addr, 1, statements=[Jump(m.next_atom(), Const(m.next_atom(), addr + 1, 64), ins_addr=addr)])

    @staticmethod
    def _refine(graph, head, whitelist_edges=()):
        """Run the candidate selection, recording the edge it would virtualize instead of performing it."""
        structurer = object.__new__(PhoenixStructurer)
        structurer._improve_algorithm = False
        structurer._edge_virtualization_hints = []
        structurer.whitelist_edges = set(whitelist_edges)
        structurer._region = _Region()
        structurer._parent_region = None  # the root region
        chosen = []

        def _virtualize_edge(src, dst):
            chosen.append((src, dst))
            return True

        structurer._virtualize_edge = _virtualize_edge
        overlay = _Overlay(graph)
        progressed = PhoenixStructurer._last_resort_refinement(structurer, head, overlay, overlay)
        return progressed, chosen

    def test_edge_that_would_orphan_its_destination_is_not_picked(self):
        m = Manager()
        head = self._block(m, 0x100)
        # x -> y hangs off the region unreachable from head, and it is y's only way in
        x, y = self._block(m, 0x200), self._block(m, 0x300)
        graph = networkx.DiGraph()
        graph.add_node(head)
        graph.add_edge(x, y)

        progressed, chosen = self._refine(graph, head)

        # nothing left to virtualize; reporting no progress dissolves the region instead of orphaning y
        assert not progressed
        assert not chosen

    def test_a_safe_edge_is_still_picked(self):
        m = Manager()
        head = self._block(m, 0x100)
        a, b = self._block(m, 0x200), self._block(m, 0x300)
        # b keeps a second way in, so cutting a -> b orphans nothing
        graph = networkx.DiGraph()
        graph.add_edge(head, a)
        graph.add_edge(head, b)
        graph.add_edge(a, b)

        progressed, chosen = self._refine(graph, head)

        assert progressed
        assert chosen == [(a, b)]

    def test_orphaning_edge_is_skipped_in_favour_of_a_safe_one(self):
        m = Manager()
        head = self._block(m, 0x100)
        a, b = self._block(m, 0x200), self._block(m, 0x300)
        x, y = self._block(m, 0x400), self._block(m, 0x500)
        graph = networkx.DiGraph()
        graph.add_edge(head, a)
        graph.add_edge(head, b)
        graph.add_edge(a, b)
        graph.add_edge(x, y)

        progressed, chosen = self._refine(graph, head)

        assert progressed
        assert chosen == [(a, b)]

    def test_exit_with_a_successors_only_hidden_sibling_is_picked(self):
        # find_occurs_in_text (coreutils ptx, O2): a switch-case head's exit to the loop successor s is hidden from
        # the with-successors view, so the inner loop's exit a -> s looked like a dominance edge and was never
        # virtualized. the hidden edge still reaches s, so a does not dominate s.
        m = Manager()
        head = self._block(m, 0x100)
        a, b, s = self._block(m, 0x200), self._block(m, 0x300), self._block(m, 0x400)
        members = networkx.DiGraph([(head, a), (head, b)])
        full = networkx.DiGraph([(head, a), (head, b), (a, s)])

        class _HiddenRegion(_Region):
            @staticmethod
            def successors_only_hidden_edges():
                return {(b, s)}

            @staticmethod
            def underlying_edge_pairs(src, dst):
                return [(src, dst)]

            @staticmethod
            def complete_graph_entry_count(node):
                return 2 if node is s else 1

        structurer = object.__new__(PhoenixStructurer)
        structurer._improve_algorithm = False
        structurer._edge_virtualization_hints = []
        structurer.whitelist_edges = set()
        structurer._region = _HiddenRegion()
        structurer._parent_region = None
        chosen = []

        def _virtualize_edge(src, dst):
            chosen.append((src, dst))
            return True

        structurer._virtualize_edge = _virtualize_edge
        progressed = PhoenixStructurer._last_resort_refinement(structurer, head, _Overlay(members), _Overlay(full))

        assert progressed
        assert chosen == [(a, s)]

    def test_virtualized_edge_preserves_nested_fallthroughs(self):
        project = angr.Project(os.path.join(test_location, "x86_64", "true"), auto_load_libs=False)
        manager = Manager()
        destination = Block(0x500, 1, statements=[], idx=3)
        jump = Jump(manager.next_atom(), Const(manager.next_atom(), destination.addr, 64), target_idx=destination.idx)
        inner = ConditionNode(0x300, None, claripy.BoolS("inner"), Block(0x400, 1, statements=[jump]))
        outer = ConditionNode(0x200, None, claripy.BoolS("outer"), SequenceNode(0x300, nodes=[inner]))
        source = SequenceNode(0x100, nodes=[outer])
        head = self._block(manager, 0x80)
        tail = self._block(manager, 0x510)
        edges = [(head, source), (head, destination), (source, destination), (destination, tail)]
        overlay = OverlayManager(networkx.DiGraph(edges))
        region = overlay.root.create_subregion(head, [head, source], cyclic=False)
        with patch.object(PhoenixStructurer, "_analyze"):
            structurer = project.analyses[PhoenixStructurer].prep(fail_fast=True)(region, ail_manager=manager)

        for grouped in (False, True):
            checkpoint = overlay.checkpoint()
            if grouped:
                overlay.root.create_subregion(destination, [destination, tail], cyclic=False)
            assert structurer._last_resort_refinement(head, region.raw_graph, region.raw_graph_with_successors)
            result = next(node for node in region.members if node is not head)
            assert not overlay.graph.has_edge(result, destination)
            assert overlay.graph.has_edge(head, destination)
            assert isinstance(result, SequenceNode)
            assert len(result.nodes) == 2 and result.nodes[0] is source
            fallthrough = result.nodes[-1].statements[-1]
            assert isinstance(fallthrough, Jump)
            assert isinstance(fallthrough.target, Const)
            assert fallthrough.target.value == destination.addr
            assert fallthrough.target_idx == destination.idx
            assert inner.true_node.statements[-1] == jump

            overlay.rollback(checkpoint)
            assert overlay.graph.has_edge(source, destination)
            assert outer.false_node is None
            assert inner.false_node is None

        checkpoint = overlay.checkpoint()
        assert structurer._virtualize_edge(source, destination, raw_edge=(source, destination))
        assert source in overlay.graph
        overlay.rollback(checkpoint)

        # With a second successor the fallthrough must remain available to reach it.
        other = self._block(manager, 0x600)
        overlay.root.add_edge(source, other)
        assert structurer._virtualize_edge(source, destination)
        assert overlay.graph.has_edge(source, other)
        assert not overlay.graph.has_edge(source, destination)

    @staticmethod
    def _switch_head_block(m, addr, case_target_addrs):
        case_addrs = [(None, value, target, None, target) for value, target in enumerate(case_target_addrs)]
        head = IncompleteSwitchCaseHeadStatement(
            m.next_atom(),
            Register(m.next_atom(), 16, 32),
            case_addrs,
            ins_addr=addr,
        )
        return Block(addr, 1, statements=[head])

    def _switch_head_race_graph(self, m, wrap_head):
        region_head = self._block(m, 0x100)
        switch_head = self._switch_head_block(m, 0x200, [0x400])
        if wrap_head:
            switch_head = SequenceNode(0x200, nodes=[MultiNode(nodes=[self._block(m, 0x200)]), switch_head])
        other, target = self._block(m, 0x300), self._block(m, 0x400)
        graph = networkx.DiGraph()
        graph.add_edge(region_head, switch_head)
        graph.add_edge(region_head, other)
        graph.add_edge(switch_head, target)
        graph.add_edge(other, target)
        return graph, region_head, switch_head, other, target

    def test_switch_head_out_edge_is_not_picked_while_another_edge_exists(self):
        m = Manager()
        graph, region_head, _, other, target = self._switch_head_race_graph(m, wrap_head=False)

        progressed, chosen = self._refine(graph, region_head)

        assert progressed
        assert chosen == [(other, target)]

    def test_switch_head_wrapped_in_a_sequence_node_is_still_recognized(self):
        m = Manager()
        graph, region_head, _, other, target = self._switch_head_race_graph(m, wrap_head=True)

        progressed, chosen = self._refine(graph, region_head)

        assert progressed
        assert chosen == [(other, target)]

    def test_switch_head_out_edge_is_picked_when_nothing_else_is_left(self):
        m = Manager()
        graph, region_head, switch_head, other, target = self._switch_head_race_graph(m, wrap_head=False)
        progressed, chosen = self._refine(graph, region_head, whitelist_edges={(other.addr, target.addr)})

        assert progressed
        assert chosen == [(switch_head, target)]

    def test_bbbq_rust_root_region_structures_completely(self):
        """
        sub_410920 is where this showed up: three edges were cut that each orphaned their destination, the region
        dissolved, and the root ended up as three disconnected components. _pick_incomplete_result_from_region()
        keeps only the one at the function address, so the other two were dropped from the output.

        The same decompilation also checks that the Rust-flavor CFG transformations leave no dangling terminators.
        Both invariants need the callees' bodies: with a window under 0x10000 a handful of dangling terminators
        survive from another source and the invariant cannot be asserted at all. 0x10000 covers every callee that
        has one (sub_414480 alone runs to 0x4190b5), which is what the whole-binary CFG used to provide.
        """
        bin_path = os.path.join(test_location, "x86_64", "bbbq")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x410920,
            window=0x10000,
            expand_call_tree=False,
            run_ccc=False,
            cfg_kwargs={"data_references": True},
        )
        proj.analyses.RustSymbolRecovery()
        proj.analyses.TypeDBLoader()

        dec = proj.analyses.Decompiler(0x410920, cfg=cfg.model, flavor="rust", fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert not dec.structuring_failures

        # the blocks that used to be dropped along with the discarded components.
        structured = {b.addr for b in sequence_to_blocks(dec.seq_node)}
        for addr in (0x4115CC, 0x4115CF, 0x411435, 0x411458):
            assert addr in structured, f"{addr:#x} missing from the structured output"

        assert not _dangling_terminators(dec.ail_graph)
        # and nothing in the output jumps to a label that was never emitted
        text = dec.codegen.text
        labels = set(re.findall(r"^\s*(LABEL_\w+):", text, re.MULTILINE))
        assert not set(re.findall(r"goto (LABEL_\w+);", text)) - labels


if __name__ == "__main__":
    unittest.main()
