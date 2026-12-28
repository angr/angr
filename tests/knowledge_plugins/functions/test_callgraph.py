#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import random
import unittest
from typing import Any

import networkx

from angr.knowledge_plugins.functions.callgraph import CallGraph

TYPES = ["call", "fakeret", "transition", "exception"]


def _adjacency(g: Any):
    return (
        list(g._node.items()),
        [(u, [(v, list(keyed.items())) for v, keyed in nbrs.items()]) for u, nbrs in g._succ.items()],
        [(v, list(nbrs)) for v, nbrs in g._pred.items()],
    )


class TestCallGraph(unittest.TestCase):
    def _assert_same(self, cg: CallGraph, ref: networkx.MultiDiGraph):
        assert len(cg) == len(ref)
        assert list(cg) == list(ref)
        assert list(cg.nodes) == list(ref.nodes)
        assert list(cg.nodes()) == list(ref.nodes())
        assert cg.number_of_nodes() == ref.number_of_nodes()
        assert cg.number_of_edges() == ref.number_of_edges()
        assert list(cg.edges) == list(ref.edges)
        assert list(cg.edges()) == list(ref.edges())
        assert list(cg.edges(data=True)) == list(ref.edges(data=True))
        assert list(cg.edges(keys=True)) == list(ref.edges(keys=True))
        assert list(cg.edges(keys=True, data=True)) == list(ref.edges(keys=True, data=True))
        assert list(cg.in_edges()) == list(ref.in_edges())
        assert list(cg.in_edges(keys=True, data=True)) == list(ref.in_edges(keys=True, data=True))
        assert len(cg.edges) == len(ref.edges)
        for n in ref:
            assert n in cg
            assert cg.has_node(n)
            assert n in cg.nodes
            assert list(cg.successors(n)) == list(ref.successors(n))
            assert list(cg.predecessors(n)) == list(ref.predecessors(n))
            assert cg.out_degree(n) == ref.out_degree(n)
            assert cg.out_degree[n] == ref.out_degree[n]
            assert cg.in_degree(n) == ref.in_degree(n)
            assert cg.in_degree[n] == ref.in_degree[n]
            assert list(cg.out_edges(n, data=True)) == list(ref.out_edges(n, data=True))
            assert list(cg.in_edges(n, data=True)) == list(ref.in_edges(n, data=True))
            assert cg[n] == {v: dict(keyed) for v, keyed in ref[n].items()}
            assert list(cg[n]) == list(ref[n])
            for v in ref:
                assert cg.has_edge(n, v) is ref.has_edge(n, v)
                assert cg.number_of_edges(n, v) == ref.number_of_edges(n, v)
        some = [*list(ref)[::2], 0x999]
        assert list(cg.edges(some)) == list(ref.edges(some))

    def _replay(self, seed: int, node_count: int, op_count: int) -> tuple[CallGraph, networkx.MultiDiGraph]:
        rng = random.Random(seed)
        cg = CallGraph()
        ref: networkx.MultiDiGraph = networkx.MultiDiGraph()
        for _ in range(op_count):
            u, v = rng.randrange(node_count), rng.randrange(node_count)
            r = rng.random()
            if r < 0.15:
                cg.add_node(u)
                ref.add_node(u)
            elif r < 0.55:
                ty = rng.choice(TYPES)
                assert cg.add_edge(u, v, type=ty) == ref.add_edge(u, v, type=ty)
            elif r < 0.6:
                assert cg.add_edge(u, v) == ref.add_edge(u, v)
            elif r < 0.75:
                ty = rng.choice(TYPES)
                cg.add_edge_once(u, v, ty)
                data = {"type": ty}
                if u not in ref or v not in ref[u] or data not in ref[u][v].values():
                    ref.add_edge(u, v, **data)
            elif r < 0.9:
                if ref.has_edge(u, v):
                    cg.remove_edge(u, v)
                    ref.remove_edge(u, v)
                else:
                    with self.assertRaises(networkx.NetworkXError):
                        cg.remove_edge(u, v)
            elif u in ref:
                cg.remove_node(u)
                ref.remove_node(u)
            else:
                with self.assertRaises(networkx.NetworkXError):
                    cg.remove_node(u)
        return cg, ref

    def test_same_answers_as_a_multidigraph(self):
        for seed in range(60):
            cg, ref = self._replay(seed, 8, 80)
            self._assert_same(cg, ref)
            assert cg.is_native
            assert not cg.has_networkx_graph

    def test_networkx_graph_is_built_on_demand(self):
        cg, ref = self._replay(1, 12, 200)
        assert not cg.has_networkx_graph
        assert _adjacency(cg.to_networkx()) == _adjacency(ref)
        assert cg.has_networkx_graph and cg.is_native
        assert cg.to_networkx() is cg.to_networkx()

        # networkx algorithms take the callgraph
        root = next(iter(ref))
        graph: Any = cg
        assert networkx.descendants(graph, root) == networkx.descendants(ref, root)
        assert networkx.single_source_shortest_path_length(
            graph, root, cutoff=2
        ) == networkx.single_source_shortest_path_length(ref, root, cutoff=2)
        assert list(networkx.strongly_connected_components(graph)) == list(networkx.strongly_connected_components(ref))
        assert list(networkx.DiGraph(cg).edges) == list(networkx.DiGraph(ref).edges)
        assert list(cg.subgraph(list(ref)[:5]).edges) == list(ref.subgraph(list(ref)[:5]).edges)
        assert dict(cg.pred[root]) == dict(ref.pred[root])
        assert dict(cg.in_degree()) == dict(ref.in_degree())
        assert _adjacency(cg.copy()) == _adjacency(ref)
        assert cg.copy() is not cg.to_networkx()

        # a change drops the cached graph
        cg.add_edge(root, root, type="call")
        ref.add_edge(root, root, type="call")
        assert not cg.has_networkx_graph
        assert _adjacency(cg.to_networkx()) == _adjacency(ref)

    def test_becomes_a_multidigraph_for_what_rust_cannot_hold(self):
        for change in (
            lambda g: g.add_node("name"),
            lambda g: g.add_node(1, color="red"),
            lambda g: g.add_edge(1, 2, type="call", weight=3),
            lambda g: g.add_edge(1, 2, type="jump"),
            lambda g: g.add_edge(1, 2, key="k"),
            lambda g: g.add_edges_from([(1, 2), (2, 3)]),
            lambda g: g.remove_nodes_from([1]),
        ):
            cg, ref = self._replay(3, 6, 40)
            cg.add_edge(1, 2, type="call")
            cg.add_edge(1, 2, type="fakeret")
            ref.add_edge(1, 2, type="call")
            ref.add_edge(1, 2, type="fakeret")
            change(cg)
            change(ref)
            assert not cg.is_native
            assert _adjacency(cg.to_networkx()) == _adjacency(ref)
            # it keeps answering, and later changes go to the same graph
            cg.add_edge_once(4, 5, "call")
            cg.add_edge_once(4, 5, "call")
            cg.remove_node(2)
            ref.add_edge(4, 5, type="call")
            ref.remove_node(2)
            assert _adjacency(cg.to_networkx()) == _adjacency(ref)
            assert list(cg.successors(4)) == list(ref.successors(4))
            assert list(cg.edges(data=True)) == list(ref.edges(data=True))

        # removing an edge that is not the last one of its node pair
        cg = CallGraph()
        cg.add_edge(1, 2, type="call")
        cg.add_edge(1, 2, type="fakeret")
        cg.remove_edge(1, 2, key=1)
        assert cg.is_native
        cg.add_edge(1, 2, type="fakeret")
        cg.remove_edge(1, 2, key=0)
        assert not cg.is_native
        assert list(cg.edges(keys=True, data=True)) == [(1, 2, 1, {"type": "fakeret"})]

        # a graph that Rust cannot hold is used as it is
        g: Any = networkx.MultiDiGraph()
        g.add_edge("a", "b")
        cg = CallGraph(g)
        assert not cg.is_native
        assert cg.to_networkx() is g
        name: Any = "a"
        assert name in cg and list(cg.successors(name)) == ["b"]


if __name__ == "__main__":
    unittest.main()
