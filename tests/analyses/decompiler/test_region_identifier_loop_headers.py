#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import random
import unittest

import networkx

from angr.analyses.decompiler.region_identifier import RegionIdentifier
from angr.utils.graph import dfs_back_edges, dominates, immediate_dominators


def _reference_loop_headers(ri: RegionIdentifier, graph: networkx.DiGraph) -> tuple[list[int], dict[int, set[int]]]:
    """
    Find loop headers and irreducible loop bodies by examining every strongly connected component of the graph.
    """
    back_edges = list(dfs_back_edges(graph, 0))
    heads = {t for _, t in back_edges}
    bodies: dict[int, set[int]] = {}
    idom = immediate_dominators(graph, 0)
    pseudo_heads = {t for s, t in back_edges if not dominates(idom, t, s)}
    for scc in networkx.strongly_connected_components(graph):
        if len(scc) < 2 or not scc & pseudo_heads:
            continue
        entries = {n for n in scc if any(pred not in scc for pred in graph.predecessors(n))}
        if len(entries) < 2 or any(ri._can_head_loop(graph, scc, n) for n in entries):
            continue
        ordered = sorted(scc, key=lambda n, scc=scc: (ri._nested_loop_count(graph, scc, n), ri._node_order[n]))
        head = next((n for n in ordered if ri._can_head_loop(graph, scc, n)), None)
        if head is None:
            continue
        heads -= pseudo_heads & scc
        heads.add(head)
        bodies[head] = set(scc)
    return ri._sort_nodes(heads), bodies


class TestRegionIdentifierLoopHeaders(unittest.TestCase):
    """
    RegionIdentifier only examines the strongly connected components that are reachable from pseudo loop heads.
    The loop headers and the irreducible loop bodies must be the same as the ones found by examining every strongly
    connected component.
    """

    def test_random_graphs(self):
        rng = random.Random(0x4112E0)
        with_loops = 0
        with_irreducible_bodies = 0
        for _ in range(400):
            node_count = rng.randint(3, 16)
            graph = networkx.DiGraph()
            graph.add_nodes_from(range(node_count))
            # every node is reachable from node 0
            for node in range(1, node_count):
                graph.add_edge(rng.randrange(node), node)
            for _ in range(rng.randint(1, node_count)):
                graph.add_edge(rng.randrange(node_count), rng.randrange(1, node_count))

            ri = object.__new__(RegionIdentifier)
            ri._start_node = 0
            ri._force_single_loop_entry = True
            ri._node_order = RegionIdentifier._compute_node_order(graph)

            heads = ri._find_loop_headers(graph)
            expected_heads, expected_bodies = _reference_loop_headers(ri, graph)
            assert heads == expected_heads, sorted(graph.edges)
            assert ri._irreducible_loop_bodies == expected_bodies, sorted(graph.edges)
            with_loops += bool(heads)
            with_irreducible_bodies += bool(expected_bodies)

            if heads:
                assert ri._loop_analysis is not None
                back_edges, idom = ri._loop_analysis
                assert back_edges == list(dfs_back_edges(graph, 0))
                assert idom == immediate_dominators(graph, 0)
            else:
                assert ri._loop_analysis is None

        assert with_loops > 100
        assert with_irreducible_bodies > 0


if __name__ == "__main__":
    unittest.main()
