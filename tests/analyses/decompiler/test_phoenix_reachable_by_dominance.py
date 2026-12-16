#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import random
import unittest

import networkx

from angr.analyses.decompiler.structuring.phoenix import PhoenixStructurer
from angr.utils.graph import compute_dominance_intervals, immediate_dominators


class TestPhoenixReachableByDominance(unittest.TestCase):
    """
    PhoenixStructurer uses dominance intervals to decide if a node stays reachable from the region head after
    removing one edge. The answer must be the same as the answer of a graph traversal.
    """

    @staticmethod
    def _check(graph: networkx.DiGraph, head: int) -> int:
        intervals = compute_dominance_intervals(immediate_dominators(graph, head), head)
        for src, dst in graph.edges:
            expected = PhoenixStructurer._reachable_without_edges(graph, head, dst, {(src, dst)})
            actual = PhoenixStructurer._reachable_without_edge_by_dominance(graph, intervals, head, src, dst)
            assert actual is expected, f"{src} -> {dst} in {sorted(graph.edges)}"
        return graph.number_of_edges()

    def test_loop_entered_through_dst(self):
        # 2 has two predecessors, but 3 is only reachable through 2
        graph = networkx.DiGraph([(0, 1), (1, 2), (2, 3), (3, 2), (3, 4)])
        intervals = compute_dominance_intervals(immediate_dominators(graph, 0), 0)
        assert not PhoenixStructurer._reachable_without_edge_by_dominance(graph, intervals, 0, 1, 2)
        assert PhoenixStructurer._reachable_without_edge_by_dominance(graph, intervals, 0, 3, 2)
        self._check(graph, 0)

    def test_unreachable_and_self_loop_nodes(self):
        # 5 and 6 are unreachable from the head
        graph = networkx.DiGraph([(0, 1), (0, 2), (1, 3), (2, 3), (3, 3), (5, 3), (5, 6), (6, 5), (3, 0)])
        self._check(graph, 0)

    def test_random_graphs(self):
        rng = random.Random(0x4112E0)
        checked = 0
        for _ in range(300):
            node_count = rng.randint(2, 14)
            graph = networkx.DiGraph()
            graph.add_nodes_from(range(node_count))
            for _ in range(rng.randint(1, node_count * 2)):
                graph.add_edge(rng.randrange(node_count), rng.randrange(node_count))
            checked += self._check(graph, 0)
        assert checked > 2000


if __name__ == "__main__":
    unittest.main()
