#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,disable=no-self-use
"""Test the Rust ports in angr.rustylib.graph_utils against the Python implementations on random graphs."""

from __future__ import annotations

import random
import unittest

import networkx as nx

from angr.rustylib.graph_utils import select_loop_head
from angr.utils.graph import GraphUtils, _dfs_back_edges_py, dfs_back_edges, immediate_dominators


class N:
    """A node with an address. Two nodes with different (addr, idx) pairs have different sort keys."""

    __slots__ = ("addr", "idx")

    def __init__(self, addr: int, idx: int | None = None):
        self.addr = addr
        self.idx = idx

    def __eq__(self, other):
        return isinstance(other, N) and other.addr == self.addr and other.idx == self.idx

    def __hash__(self):
        return hash((N, self.addr, self.idx))

    def __repr__(self):
        return f"N({self.addr:#x}, {self.idx})"


class M(N):
    """A node with a different type name. The type name breaks ties on (addr, idx)."""


def random_graph(rng: random.Random, n: int) -> nx.DiGraph:
    nodes: list[N] = []
    for i in range(n):
        addr = 0x400000 + rng.randrange(n * 2) * 4
        cls = M if rng.random() < 0.15 else N
        node = cls(addr, rng.randrange(3) if rng.random() < 0.3 else None)
        if node not in nodes:
            nodes.append(node)
    g = nx.DiGraph()
    g.add_nodes_from(nodes)
    m = len(nodes)
    for _ in range(rng.randint(m // 2, 3 * m)):
        g.add_edge(rng.choice(nodes), rng.choice(nodes))
    # make sure every graph has loops, a self loop and unreachable nodes
    for _ in range(2):
        a, b, c = rng.choice(nodes), rng.choice(nodes), rng.choice(nodes)
        g.add_edge(a, b)
        g.add_edge(b, c)
        g.add_edge(c, a)
    g.add_edge(nodes[-1], nodes[-1])
    return g


class TestGraphUtilsRust(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(0x5EED)
        self.graphs = [random_graph(self.rng, self.rng.randint(2, 60)) for _ in range(120)]

    def test_select_loop_head(self):
        # Removing 2 leaves no inner loops. Removing 0 leaves one.
        graph = {0: [2], 1: [2, 0, 3], 2: [0, 3, 1], 3: [2, 0]}
        assert select_loop_head(graph, [1, 3]) == 2
        # Keep a valid existing entry even if a non-entry would score better.
        assert select_loop_head(graph, [0, 1]) is None
        # Both 1 and 2 are valid and leave one inner loop. The input order breaks ties.
        tied = {0: [3, 1, 2], 1: [2], 2: [1, 3], 3: [2, 0]}
        assert select_loop_head(tied, [0, 3]) == 1
        assert select_loop_head(dict(reversed(tied.items())), [0, 3]) == 2

    def test_select_loop_head_matches_nested_components(self):
        def score(graph, component, head):
            inner = [c for c in nx.strongly_connected_components(graph.subgraph(component - {head})) if len(c) > 1]
            for loop in inner:
                entries = {n for n in loop if any(p in component - loop for p in graph.predecessors(n))}
                if len(entries) != 1 or score(graph, loop, next(iter(entries))) is None:
                    return None
            return len(inner)

        for graph in self.graphs:
            for component in nx.strongly_connected_components(graph):
                if len(component) < 3:
                    continue
                order = [n for n in graph if n in component]
                entries = self.rng.sample(order, 2)
                scores = {n: score(graph, component, n) for n in order}
                valid = {n: s for n, s in scores.items() if s is not None}
                expected = None if any(n in valid for n in entries) else min(valid, key=valid.__getitem__, default=None)
                successors = {n: [v for v in graph[n] if v in component] for n in order}
                assert select_loop_head(successors, entries) == expected

    def test_quasi_topological_sort_nodes(self):
        for g in self.graphs:
            nodes = list(g)
            assert GraphUtils.quasi_topological_sort_nodes(g) == GraphUtils._quasi_topological_sort_nodes_py(g)
            # we only pass one loop head because the Python implementation picks from several loop heads in one SCC by
            # set iteration order
            heads = [self.rng.choice(nodes)]
            subset = self.rng.sample(nodes, len(nodes) // 2)
            m_rust: dict = {}
            m_py: dict = {}
            r = GraphUtils.quasi_topological_sort_nodes(g, nodes=subset, loop_heads=heads, scc_membership=m_rust)
            p = GraphUtils._quasi_topological_sort_nodes_py(g, nodes=subset, loop_heads=heads, scc_membership=m_py)
            assert r == p
            assert m_rust == m_py

    def test_quasi_topological_sort_nodes_panic_mode(self):
        for _ in range(20):
            n = self.rng.randint(8, 30)
            nodes = [N(0x1000 + 4 * i) for i in range(n)]
            g = nx.DiGraph()
            g.add_nodes_from(nodes)
            for _ in range(n * 3):
                g.add_edge(self.rng.choice(nodes), self.rng.choice(nodes))
            r = GraphUtils.quasi_topological_sort_nodes(g, panic_mode_threshold=4)
            p = GraphUtils._quasi_topological_sort_nodes_py(g, panic_mode_threshold=4)
            assert r == p

    def test_quasi_topological_sort_nodes_python_fallback(self):
        g = nx.DiGraph([("a", "b"), ("b", "c"), ("c", "a"), ("c", "d"), ("d", "e"), ("e", "d")])
        assert GraphUtils.quasi_topological_sort_nodes(g) == GraphUtils._quasi_topological_sort_nodes_py(g)
        assert GraphUtils.quasi_topological_sort_nodes(g) == ["a", "b", "c", "d", "e"]

    def test_dfs_postorder_nodes_deterministic(self):
        for g in self.graphs:
            nodes = list(g)
            src = self.rng.choice(nodes)
            r = list(GraphUtils.dfs_postorder_nodes_deterministic(g, src))
            p = list(GraphUtils._dfs_postorder_nodes_deterministic_py(g, src))
            assert r == p
            sources = self.rng.sample(nodes, min(3, len(nodes)))
            r = list(GraphUtils.dfs_postorder_nodes_deterministic_multi(g, sources))
            p = list(GraphUtils._dfs_postorder_nodes_deterministic_multi_py(g, sources))
            assert r == p

    def test_dfs_back_edges(self):
        for g in self.graphs:
            start = self.rng.choice(list(g))
            for visit_all in (False, True):
                r = list(dfs_back_edges(g, start, visit_all_nodes=visit_all))
                p = list(_dfs_back_edges_py(g, start, visit_all_nodes=visit_all))
                assert r == p

    def test_dfs_back_edges_restart_keeps_finished_nodes(self):
        # the restart from n2 reaches n1, which the first traversal has finished, so n2 -> n1 is a cross edge and not
        # a back edge
        n0, n1, n2 = N(0x10), N(0x20), N(0x30)
        g = nx.DiGraph([(n0, n1), (n2, n1)])
        assert not list(dfs_back_edges(g, n0, visit_all_nodes=True))
        assert not list(_dfs_back_edges_py(g, n0, visit_all_nodes=True))

    def test_immediate_dominators(self):
        for g in self.graphs:
            start = self.rng.choice(list(g))
            r = immediate_dominators(g, start)
            p = nx.immediate_dominators(g, start)
            assert r == p
            assert list(r) == list(p)
        with self.assertRaises(nx.NetworkXError):
            immediate_dominators(self.graphs[0], N(1))


if __name__ == "__main__":
    unittest.main()
