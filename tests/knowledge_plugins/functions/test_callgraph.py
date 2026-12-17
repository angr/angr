#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import copy
import os
import pickle
import random
import unittest

import networkx

import angr
from angr.knowledge_plugins.functions.callgraph import CallGraph
from angr.utils.graph import GraphUtils
from tests.common import bin_location

TYPES = ["call", "fakeret", "transition", "exception"]


def _adjacency(g: networkx.MultiDiGraph):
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

    def test_same_answers_with_many_neighbors(self):
        # node 0 gets more successors and predecessors than the callgraph scans linearly
        rng = random.Random(7)
        cg = CallGraph()
        ref: networkx.MultiDiGraph = networkx.MultiDiGraph()
        for n in range(1, 60):
            for u, v in ((0, n), (n, 0), (n, n // 2)):
                ty = rng.choice(TYPES)
                assert cg.add_edge(u, v, type=ty) == ref.add_edge(u, v, type=ty)
        self._assert_same(cg, ref)
        for n in rng.sample(range(1, 60), 45):
            if n % 3 == 0:
                cg.remove_node(n)
                ref.remove_node(n)
            else:
                cg.remove_edge(0, n)
                ref.remove_edge(0, n)
                cg.remove_edge(n, 0)
                ref.remove_edge(n, 0)
        self._assert_same(cg, ref)
        for n in range(70, 30, -1):
            assert cg.add_edge(0, n) == ref.add_edge(0, n)
            assert cg.add_edge(n, 0, type="call") == ref.add_edge(n, 0, type="call")
            assert cg.add_edge(n, 0, type="call") == ref.add_edge(n, 0, type="call")
        self._assert_same(cg, ref)
        from_ref = CallGraph(ref)
        assert from_ref.is_native
        self._assert_same(from_ref, ref)
        assert _adjacency(cg.to_networkx()) == _adjacency(ref)

    def test_networkx_graph_is_built_on_demand(self):
        cg, ref = self._replay(1, 12, 200)
        assert not cg.has_networkx_graph
        assert _adjacency(cg.to_networkx()) == _adjacency(ref)
        assert cg.has_networkx_graph and cg.is_native
        assert cg.to_networkx() is cg.to_networkx()

        # networkx algorithms take the callgraph
        root = next(iter(ref))
        assert networkx.descendants(cg, root) == networkx.descendants(ref, root)
        assert networkx.single_source_shortest_path_length(
            cg, root, cutoff=2
        ) == networkx.single_source_shortest_path_length(ref, root, cutoff=2)
        assert list(networkx.strongly_connected_components(cg)) == list(networkx.strongly_connected_components(ref))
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

    def test_round_trips(self):
        cg, ref = self._replay(2, 12, 200)
        for other in (CallGraph(ref), pickle.loads(pickle.dumps(cg)), copy.deepcopy(cg), cg.clone()):
            assert other.is_native
            assert _adjacency(other.to_networkx()) == _adjacency(ref)
        clone = cg.clone()
        clone.add_node(0x5000)
        assert 0x5000 not in cg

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
        g: networkx.MultiDiGraph = networkx.MultiDiGraph()
        g.add_edge("a", "b")
        cg = CallGraph(g)
        assert not cg.is_native
        assert cg.to_networkx() is g
        assert "a" in cg and list(cg.successors("a")) == ["b"]

    def test_successor_map_iterates_like_a_subgraph(self):
        for seed in range(20):
            cg, ref = self._replay(seed, 30, 400)
            assert list(cg.successor_map().items()) == [(u, list(nbrs)) for u, nbrs in ref._succ.items()]
            rng = random.Random(seed)
            for count in (2, 5, 14, 16, 40):
                nodes = [rng.randrange(34) for _ in range(count)]
                sub = ref.subgraph(nodes)
                expected = [(u, list(nbrs)) for u, nbrs in sub._succ.items()]
                assert list(cg.successor_map(nodes).items()) == expected
                assert GraphUtils.quasi_topological_sort_successors(
                    cg.successor_map(nodes)
                ) == GraphUtils.quasi_topological_sort_nodes(sub)

    def test_cfg_and_calling_conventions_do_not_build_a_networkx_graph(self):
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "fauxware"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        callgraph = proj.kb.functions.callgraph
        assert isinstance(callgraph, CallGraph)
        assert callgraph.number_of_edges() > 0
        proj.analyses.CompleteCallingConventions()
        assert callgraph.is_native
        assert not callgraph.has_networkx_graph

        # a pickled function manager has the same callgraph
        funcs = pickle.loads(pickle.dumps(proj.kb.functions))
        assert funcs.callgraph.is_native
        assert _adjacency(funcs.callgraph.to_networkx()) == _adjacency(callgraph.to_networkx())
        assert _adjacency(proj.kb.functions.copy().callgraph.to_networkx()) == _adjacency(callgraph.to_networkx())


if __name__ == "__main__":
    unittest.main()
