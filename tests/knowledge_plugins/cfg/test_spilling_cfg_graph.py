#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
"""Test cases for SpillingCFG: CFGNode views over the node records of the Rust store, and segment paging."""

from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.cfg"  # pylint:disable=redefined-builtin

import os
import pickle
import unittest
from pathlib import Path

import angr
from angr.knowledge_plugins.cfg.cfg_model import CFGModel
from angr.knowledge_plugins.cfg.cfg_node import CFGNode
from angr.knowledge_plugins.cfg.spilling_cfg import SpillingCFG, _IntKeys
from tests.common import bin_location, minimal_project
from tests.perf import perf_cfg_reflow

test_location = os.path.join(bin_location, "tests")
FAUXWARE = os.path.join(test_location, "x86_64", "fauxware")


def _node_rec(n: CFGNode) -> tuple:
    return (
        n.addr,
        n.size,
        n.block_id,
        n.name,
        n.function_address,
        n.no_ret,
        n.thumb,
        n.is_syscall,
        n.simprocedure_name,
        n.byte_string,
        tuple(n.instruction_addrs),
    )


def _edge_recs(m: CFGModel) -> list[tuple]:
    return sorted(
        (s.addr, s.size, d.addr, d.size, data["jumpkind"], data.get("ins_addr"), data.get("stmt_idx"))
        for s, d, data in m.graph.edges(data=True)
    )


class TestCFGNodeViews(unittest.TestCase):
    """CFGNode objects of an integer-keyed graph are views over the store's node records."""

    def test_remove_and_overwrite_detach_views(self):
        g = SpillingCFG()
        a = CFGNode(0x1000, 4, None, function_address=0x1000, byte_string=b"\x90" * 4)
        b = CFGNode(0x1004, 4, None, function_address=0x1000)
        g.add_edge(a, b, jumpkind="Ijk_Boring", ins_addr=0x1003, stmt_idx=-2)
        old_id = a._id

        g.remove_node(a)
        assert a._store is None and a.function_address == 0x1000 and a.byte_string == b"\x90" * 4
        # the freed id is reused by the next node of that segment; the old object is unaffected
        c = CFGNode(0x1000, 4, None, function_address=0x3000)
        g.add_node(c)
        assert c._id == old_id and a.function_address == 0x1000 and c.function_address == 0x3000

        # adding a detached node whose key exists overwrites the record and detaches the previous view
        d = CFGNode(0x1000, 4, None, function_address=0x4000, simprocedure_name=None)
        g.add_node(d)
        assert c._store is None and c.function_address == 0x3000
        assert d._id == old_id and next(g.nodes_by_addr(0x1000)) is d and d.function_address == 0x4000
        assert list(g.successors(d)) == []


class TestSegmentPaging(unittest.TestCase):
    """Node records are paged with the graph segments."""

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        cls.ref = proj.analyses.CFGFast(normalize=True).model

    def test_paged_cfgfast_matches_resident(self):
        proj = angr.Project(FAUXWARE, auto_load_libs=False, cache_limits={"cfg_segment_bytes": 1})
        model = proj.analyses.CFGFast(normalize=True).model
        graph = model.graph
        assert graph.paged and graph.segment_stats()["evictions"] > 0
        assert sorted(_node_rec(n) for n in graph.nodes()) == sorted(_node_rec(n) for n in self.ref.graph.nodes())
        assert _edge_recs(model) == _edge_recs(self.ref)

        # a mutation through a view survives the eviction of its segment
        node = model.get_any_node(proj.entry)
        assert node is not None
        node.function_address = 0x1234
        graph._graph.evict_all()
        assert graph.segment_stats()["resident_segments"] == 0
        assert node.function_address == 0x1234
        assert isinstance(graph._keys, _IntKeys)
        graph._keys.detach_all()
        node = model.get_any_node(proj.entry)
        assert node is not None and node.function_address == 0x1234

        # the store tells whether every record has a function address without loading a segment
        assert graph._graph.node_functions_complete()
        node = model.get_any_node(proj.entry)
        assert node is not None
        loads = graph.segment_stats()["loads"]
        node.function_address = None
        assert not graph._graph.node_functions_complete()
        graph._graph.evict_all()
        assert not graph._graph.node_functions_complete()
        cold = type(graph._graph).from_blobs(*graph._graph.to_blobs())
        assert not cold.node_functions_complete()
        node.function_address = proj.entry
        graph._graph.evict_all()
        assert graph._graph.node_functions_complete()
        assert type(graph._graph).from_blobs(*graph._graph.to_blobs()).node_functions_complete()
        assert graph.segment_stats()["resident_segments"] == 0
        # only the second write loaded a segment
        assert graph.segment_stats()["loads"] == loads + 1

    def test_pickle_roundtrip_paged(self):
        """Round-tripping a paged CFG through pickle must not lose nodes, node fields or edges (#6529)."""
        proj = angr.Project(FAUXWARE, auto_load_libs=False, cache_limits={"cfg_segment_bytes": 1})
        model = proj.analyses.CFGFast(normalize=True).model
        # resolved names are written back to the records (and pickled with them)
        expected = sorted(_node_rec(n) for n in model.graph.nodes())
        model.graph._graph.evict_all()
        restored = pickle.loads(pickle.dumps(model))
        # without a project, loader bytes cannot be read back
        assert sorted(_node_rec(n)[:9] for n in restored.graph.nodes()) == [r[:9] for r in expected]
        assert _edge_recs(restored) == _edge_recs(model)


class TestCFGModelIntegration(unittest.TestCase):
    """Integration tests for CFGModel with SpillingCFG."""

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        cls.model = proj.analyses.CFGFast().model

    def test_graph_queries(self):
        graph = self.model.graph
        for src, dst, data in graph.edges(data=True):
            assert isinstance(src, CFGNode) and isinstance(dst, CFGNode) and "jumpkind" in data
            assert graph.has_edge(src, dst) and graph[src][dst] == data
            assert src in list(graph.predecessors(dst)) and dst in list(graph.successors(src))
            assert (dst, data["jumpkind"]) in graph.successors_and_jumpkinds(src)
            break

    def test_get_node(self):
        model = self.model
        addrs = sorted(model.graph.node_addrs())
        assert addrs
        for block_id in addrs:
            assert model.has_node_id(block_id)
            node = model.get_node(block_id)
            assert node is not None and node.block_id == block_id
        assert not model.has_node_id(addrs[-1] + 0x1000)
        assert model.get_node(addrs[-1] + 0x1000) is None
        # an integer-keyed graph records the owners; the dict is for other keys
        assert not model._blockid_to_blockkey

    def test_lookup_outside_u64_range(self):
        """Addresses outside the u64 range (e.g., a negative loader entry) must miss, not raise."""
        model = self.model
        for addr in (-1, -2244608, 1 << 64):
            assert model.get_any_node(addr, force_fastpath=True) is None
            assert model.get_any_node(addr, anyaddr=True) is None
            assert model.get_all_nodes(addr) == []
            assert not model.graph.has_node_addr(addr)
            assert list(model.graph.nodes_by_addr(addr)) == []

    def test_get_all_nodes_spilled(self):
        """Exact lookups should only load the segment of the requested address, in graph order."""
        model = minimal_project(cache_limits={"cfg_segment_bytes": 1 << 20}).kb.cfgs["CFGFast"]
        first = CFGNode(0x1000, 8, model, block_id=0x1000)
        overlap = CFGNode(0x0FFC, 12, model, block_id=0x0FFC)
        syscall = CFGNode(0x1000, 0, model, block_id=0x1000, is_syscall=True)
        far = CFGNode(0x200000, 4, model, block_id=0x200000)
        for node in (first, overlap, syscall, far):
            model.graph.add_node(node)
        graph = model.graph
        graph._graph.evict_all()
        assert graph.paged and graph.segment_stats()["resident_segments"] == 0

        self.assertEqual(model.get_all_nodes(0x1001), [])
        self.assertEqual(model.get_all_nodes(0x1000), [first, syscall])
        self.assertEqual(model.get_all_nodes(0x1000, is_syscall=True), [syscall])
        self.assertEqual(model.get_all_nodes(0x1000, is_syscall=False), [first])
        # the segment of the far node stays evicted
        self.assertEqual(graph.segment_stats()["loads"], 1)
        self.assertEqual(graph.segment_stats()["resident_segments"], 1)
        self.assertEqual(model.get_all_nodes(0x1000, anyaddr=True), [first, overlap, syscall])
        self.assertEqual(model.get_all_nodes(0x1001, anyaddr=True), [first, overlap])

    def test_repeated_reflow_from_saved_cfg(self):
        """Clearing main in a loaded graph must leave the same blocks available on the next load."""
        perf_cfg_reflow.run(Path(FAUXWARE), repeats=2)

    def test_copy_after_indexed_lookup(self):
        """A copy must keep the clean segment left resident by an address lookup."""
        model = minimal_project(cache_limits={"cfg_segment_bytes": 1}).kb.cfgs["CFGFast"]
        first = CFGNode(0x1000, 4, model, block_id=0x1000)
        other = CFGNode(0x200000, 4, model, block_id=0x200000)
        model.graph.add_node(first)
        model.graph.add_node(other)
        self.assertEqual(model.get_all_nodes(0x1000), [first])

        copied = model.copy()
        self.assertEqual(copied.get_all_nodes(0x1000), [first])
        self.assertEqual(copied.get_all_nodes(0x200000), [other])

    def test_intersecting_region_spilled(self):
        """Overlaps can start before the region, but touching either endpoint does not count."""
        model = minimal_project(cache_limits={"cfg_segment_bytes": 1 << 20}).kb.cfgs["CFGFast"]
        left = CFGNode(0x1000, 4, model, block_id=0x1000)
        covering = CFGNode(0x1000, 12, model, block_id=0x1000)
        inside = CFGNode(0x1006, 2, model, block_id=0x1006)
        right = CFGNode(0x1008, 4, model, block_id=0x1008)
        others = [CFGNode(addr, 4, model, block_id=addr) for addr in (0x200000, 0x300000, 0x500000)]
        for node in (left, covering, inside, right, *others):
            model.graph.add_node(node)
        model.graph._graph.evict_all()
        loads = model.graph.segment_stats()["loads"]

        self.assertEqual(model.get_all_nodes_intersecting_region(0x1004, 4), {covering, inside})
        # only the segment of the region is loaded
        stats = model.graph.segment_stats()
        self.assertEqual((stats["loads"] - loads, stats["resident_segments"]), (1, 1))
        model.remove_node_and_graph_node(covering)
        self.assertEqual(model.get_all_nodes_intersecting_region(0x1004, 4), {inside})
        self.assertEqual(model.get_all_nodes(0x1000), [left])
        self.assertEqual(model.get_all_nodes_intersecting_region(0x400000, 0x1000), set())
        self.assertEqual(model.graph.segment_stats()["loads"] - loads, 1)

    def test_get_any_node(self):
        model = self.model
        for node in model.graph.nodes():
            found = model.get_any_node(node.addr)
            assert found is not None and found.addr == node.addr
            break


if __name__ == "__main__":
    unittest.main()
