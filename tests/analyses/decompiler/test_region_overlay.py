#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import gc
import unittest
import weakref

import networkx

from angr.analyses.decompiler.region_overlay import OverlayManager, RegionOverlay
from angr.analyses.decompiler.structuring.recursive_structurer import RecursiveStructurer
from angr.utils.graph import GraphUtils, dfs_back_edges
from angr.utils.hashing import stable_hash


class Node:
    def __init__(self, n):
        self.n = n

    @property
    def addr(self):
        return self.n

    def __repr__(self):
        return f"<Node {self.n}>"


def diamond():
    """1 -> 2 -> {3, 4} -> 5 -> 6, returns (graph, nodes-by-index)."""
    nodes = {i: Node(i) for i in range(1, 7)}
    g = networkx.DiGraph()
    g.add_edges_from(
        [
            (nodes[1], nodes[2], {"type": "transition"}),
            (nodes[2], nodes[3], {}),
            (nodes[2], nodes[4], {}),
            (nodes[3], nodes[5], {}),
            (nodes[4], nodes[5], {}),
            (nodes[5], nodes[6], {}),
        ]
    )
    return g, nodes


def edge_set(graph):
    return set(graph.edges())


class TestRegionOverlayViews(unittest.TestCase):
    def test_flat_root(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]

        assert set(mgr.root.members) == set(n.values())
        assert mgr.root.successor_nodes() == set()
        view = mgr.root.view()
        assert set(view.nodes) == set(n.values())
        assert edge_set(view) == edge_set(g)
        # edge data passes through
        assert view[n[1]][n[2]]["type"] == "transition"
        # the with-successors view of the root equals the member view
        assert edge_set(mgr.root.view_with_successors()) == edge_set(g)

    def test_subregion_views(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        assert sub.successor_nodes() == {n[6]}
        assert set(sub.view().nodes) == {n[2], n[3], n[4], n[5]}
        assert (n[5], n[6]) not in edge_set(sub.view())
        gws = sub.view_with_successors()
        assert set(gws.nodes) == {n[2], n[3], n[4], n[5], n[6]}
        assert (n[5], n[6]) in edge_set(gws)
        # external in-edge of the head is invisible in both views
        assert n[1] not in gws

        # parent view shows the subregion as a single node
        root_view = mgr.root.view()
        assert set(root_view.nodes) == {n[1], sub, n[6]}
        assert edge_set(root_view) == {(n[1], sub), (sub, n[6])}
        # quotient in-edge keeps underlying edge data
        assert root_view[n[1]][sub]["type"] == "transition"

        # region-container properties
        assert isinstance(sub, RegionOverlay)
        assert sub.graph is sub.view()
        assert sub.successors == {n[6]}
        assert sub.addr == 2

    def test_nested_subregions(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        outer = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        inner = outer.create_subregion(n[3], [n[3], n[5]], cyclic=False)

        assert inner.parent is outer
        assert outer.children == [inner]
        assert mgr.owner_of(n[3]) is inner
        assert mgr.owner_of(n[2]) is outer

        # inner region: successor 6 is found through the ancestor chain
        assert inner.successor_nodes() == {n[6]}
        # outer region view: inner is a single node; two underlying edges (2->3 via inner, 4->5 via inner)
        outer_view = outer.view()
        assert set(outer_view.nodes) == {n[2], n[4], inner}
        assert edge_set(outer_view) == {(n[2], inner), (n[2], n[4]), (n[4], inner)}
        # outer successors derived through inner's nodes
        assert outer.successor_nodes() == {n[6]}
        assert (inner, n[6]) in edge_set(outer.view_with_successors())
        # root sees only the outer region
        assert set(mgr.root.view().nodes) == {n[1], outer, n[6]}

    def test_cyclic_region_no_self_loop_in_parent(self):
        nodes = {i: Node(i) for i in range(1, 5)}
        g = networkx.DiGraph()
        g.add_edges_from([(nodes[1], nodes[2]), (nodes[2], nodes[3]), (nodes[3], nodes[2]), (nodes[3], nodes[4])])
        mgr = OverlayManager(g)
        mgr.root.head = nodes[1]
        loop = mgr.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=True)

        assert edge_set(loop.view()) == {(nodes[2], nodes[3]), (nodes[3], nodes[2])}
        assert loop.successor_nodes() == {nodes[4]}
        root_view = mgr.root.view()
        # the loop's internal back edge must not become a self-loop on the region node
        assert edge_set(root_view) == {(nodes[1], loop), (loop, nodes[4])}


class TestRecursiveStructurerOverlayScheduling(unittest.TestCase):
    @staticmethod
    def _execution_order(root: RegionOverlay) -> list[RegionOverlay]:
        """Expand child lists as the structurer's LIFO worklist does, without mutating the overlays."""
        stack = [(root, False)]
        result = []
        while stack:
            region, expanded = stack.pop()
            if expanded:
                result.append(region)
            else:
                stack.append((region, True))
                stack.extend((child, False) for child in RecursiveStructurer._child_regions_for_stack(region))
        return result

    def test_schedules_all_direct_children_without_reordering_reachable_children(self):
        nodes = {i: Node(i) for i in range(1, 9)}
        graph = networkx.DiGraph()
        graph.add_edges_from(
            [
                (nodes[1], nodes[2]),
                (nodes[2], nodes[3]),
                (nodes[3], nodes[4]),
                (nodes[5], nodes[2]),
            ]
        )
        graph.add_nodes_from((nodes[6], nodes[7], nodes[8]))
        manager = OverlayManager(graph)
        manager.root.head = nodes[1]
        reachable_0 = manager.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=False)
        reachable_1 = manager.root.create_subregion(nodes[4], [nodes[4]], cyclic=False)
        feeder = manager.root.create_subregion(nodes[5], [nodes[5]], cyclic=False)
        island = manager.root.create_subregion(nodes[6], [nodes[6], nodes[7]], cyclic=False)

        reachable_order = [
            node
            for node in GraphUtils.dfs_postorder_nodes_deterministic(manager.root.graph, manager.root.head)
            if isinstance(node, RegionOverlay)
        ]
        assert reachable_order == [reachable_1, reachable_0]

        stack_order = RecursiveStructurer._child_regions_for_stack(manager.root)
        assert stack_order == [island, feeder, *reachable_order]
        assert set(stack_order) == set(manager.root.children)

    def test_nested_head_unreachable_children_are_scheduled_once_bottom_up(self):
        head, reachable_node, outer_head, nested_node = (Node(i) for i in range(1, 5))
        graph = networkx.DiGraph([(head, reachable_node)])
        graph.add_nodes_from((outer_head, nested_node))
        manager = OverlayManager(graph)
        manager.root.head = head
        reachable = manager.root.create_subregion(reachable_node, [reachable_node], cyclic=False)
        outer = manager.root.create_subregion(outer_head, [outer_head, nested_node], cyclic=False)
        nested = outer.create_subregion(nested_node, [nested_node], cyclic=False)

        assert RecursiveStructurer._child_regions_for_stack(manager.root) == [outer, reachable]
        assert RecursiveStructurer._child_regions_for_stack(outer) == [nested]
        assert self._execution_order(manager.root) == [reachable, nested, outer, manager.root]

    def test_head_unreachable_child_dependencies_are_address_independent(self):
        for source_addr, target_addr in ((0x10, 0x20), (0x20, 0x10)):
            with self.subTest(source_addr=source_addr, target_addr=target_addr):
                head, reachable_node, ordinary_node = Node(1), Node(2), Node(3)
                source_node, target_node = Node(source_addr), Node(target_addr)
                graph = networkx.DiGraph(
                    [(head, reachable_node), (source_node, ordinary_node), (ordinary_node, target_node)]
                )
                manager = OverlayManager(graph)
                manager.root.head = head
                reachable = manager.root.create_subregion(reachable_node, [reachable_node], cyclic=False)
                source = manager.root.create_subregion(source_node, [source_node], cyclic=False)
                target = manager.root.create_subregion(target_node, [target_node], cyclic=False)

                assert RecursiveStructurer._child_regions_for_stack(manager.root) == [target, source, reachable]
                assert self._execution_order(manager.root) == [reachable, source, target, manager.root]


class TestRegionOverlayMutation(unittest.TestCase):
    def test_replace_nodes_rewires_external_edges(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        seq = Node(0x20)
        sub.replace_nodes(n[2], seq, old_node_1=n[3])
        assert sub.head is seq
        assert set(sub.members) == {seq, n[4], n[5]}
        # the external in-edge 1 -> 2 has been rewired to the new node in the complete graph
        assert g.has_edge(n[1], seq)
        assert n[2] not in g and n[3] not in g
        assert mgr.owner_of(seq) is sub
        # the parent view still shows a single region node with the same connectivity
        assert edge_set(mgr.root.view()) == {(n[1], sub), (sub, n[6])}
        assert edge_set(sub.view()) == {(seq, n[4]), (seq, n[5]), (n[4], n[5])}

    def test_hide_vs_detach(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        sub.hide_edge(n[5], n[6])
        assert sub.successor_nodes() == set()
        assert n[6] not in sub.view_with_successors()
        # the parent still sees the region exit
        assert (sub, n[6]) in edge_set(mgr.root.view())
        assert g.has_edge(n[5], n[6])

        sub.detach_edge(n[5], n[6])
        assert not g.has_edge(n[5], n[6])
        assert (sub, n[6]) not in edge_set(mgr.root.view())

    def test_remove_successor_node_is_intercepted(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        sub.remove_node(n[6])  # n[6] is a successor: must only be hidden from this region's views
        assert sub.successor_nodes() == set()
        assert n[6] in g
        assert (sub, n[6]) in edge_set(mgr.root.view())

    def test_remove_member_node(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        sub.remove_node(n[4])
        assert n[4] not in g
        assert mgr.owner_of(n[4]) is None
        assert set(sub.members) == {n[2], n[3], n[5]}
        assert n[4] not in sub.underlying_nodes()

    def test_add_edge_to_region_destination_resolves_to_entry(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        new = Node(0x10)
        mgr.root.add_node(new)
        mgr.root.add_edge(new, sub)
        assert g.has_edge(new, n[2])
        assert (new, sub) in edge_set(mgr.root.view())


class TestRegionOverlayLifecycle(unittest.TestCase):
    def _structure_to_single_node(self, sub, n):
        n1 = Node(0x21)
        sub.replace_nodes(n[2], n1, old_node_1=n[3])
        n2 = Node(0x22)
        sub.replace_nodes(n1, n2, old_node_1=n[4])
        n3 = Node(0x23)
        sub.replace_nodes(n2, n3, old_node_1=n[5])
        return n3

    def test_finalize(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        result = self._structure_to_single_node(sub, n)
        assert set(sub.members) == {result}
        sub.finalize(result)

        assert sub.replacement is result
        assert mgr.owner_of(result) is mgr.root
        assert sub not in mgr.root.children
        assert set(mgr.root.members) == {n[1], result, n[6]}
        assert edge_set(mgr.root.view()) == {(n[1], result), (result, n[6])}

    def test_finalize_updates_parent_head(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        sub = mgr.root.create_subregion(n[1], [n[1], n[2], n[3], n[4], n[5]], cyclic=False)
        mgr.root.head = sub

        m1 = Node(0x31)
        sub.replace_nodes(n[1], m1, old_node_1=n[2])
        m2 = Node(0x32)
        sub.replace_nodes(m1, m2, old_node_1=n[3])
        m3 = Node(0x33)
        sub.replace_nodes(m2, m3, old_node_1=n[4])
        m4 = Node(0x34)
        sub.replace_nodes(m3, m4, old_node_1=n[5])
        sub.finalize(m4)
        assert mgr.root.head is m4

    def test_dissolve(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        sub.hide_edge(n[3], n[5])

        sub.dissolve()
        assert sub not in mgr.root.children
        assert set(mgr.root.members) == set(n.values())
        assert mgr.owner_of(n[2]) is mgr.root
        # edges hidden in the dissolved region stay hidden in the parent
        assert (n[3], n[5]) not in edge_set(mgr.root.view())
        assert g.has_edge(n[3], n[5])

    def test_undo_rollback(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        before_edges = set(g.edges())
        before_members = set(sub.members)
        before_view = edge_set(sub.view())
        before_owner = dict(mgr._owner)

        chk = mgr.checkpoint()
        seq = Node(0x40)
        sub.replace_nodes(n[2], seq, old_node_1=n[3])
        sub.detach_edge(n[4], n[5])
        sub.hide_edge(seq, n[5])
        inner = sub.create_subregion(n[4], [n[4]], cyclic=False)
        assert set(sub.members) != before_members
        mgr.rollback(chk)

        assert set(g.edges()) == before_edges
        assert set(sub.members) == before_members
        assert edge_set(sub.view()) == before_view
        assert dict(mgr._owner) == before_owner
        assert sub.head is n[2]
        assert inner not in sub.children

    def test_undo_rollback_finalize_and_dissolve(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)

        chk = mgr.checkpoint()
        n1 = Node(0x21)
        sub.replace_nodes(n[2], n1, old_node_1=n[3])
        n2 = Node(0x22)
        sub.replace_nodes(n1, n2, old_node_1=n[4])
        n3 = Node(0x23)
        sub.replace_nodes(n2, n3, old_node_1=n[5])
        sub.finalize(n3)
        mgr.rollback(chk)

        assert sub in mgr.root.children
        assert sub.replacement is None
        assert set(sub.members) == {n[2], n[3], n[4], n[5]}
        assert mgr.owner_of(n[2]) is sub
        assert edge_set(sub.view()) == {(n[2], n[3]), (n[2], n[4]), (n[3], n[5]), (n[4], n[5])}

        chk2 = mgr.checkpoint()
        sub.dissolve()
        mgr.rollback(chk2)
        assert sub in mgr.root.children
        assert set(sub.members) == {n[2], n[3], n[4], n[5]}
        assert mgr.owner_of(n[3]) is sub


class TestRegionOverlayViewEdgeCases(unittest.TestCase):
    def test_successor_successor_edges_inside_loops(self):
        nodes = {i: Node(i) for i in range(1, 8)}
        g = networkx.DiGraph()
        # 1 -> 2 -> {3, 4}, 3 -> 4 (an edge between two successors of region {2})
        g.add_edges_from([(nodes[1], nodes[2]), (nodes[2], nodes[3]), (nodes[2], nodes[4]), (nodes[3], nodes[4])])
        mgr = OverlayManager(g)
        mgr.root.head = nodes[1]
        # inside a loop, edges between successors are part of the with-successors view
        sub = mgr.root.create_subregion(nodes[2], [nodes[2]], cyclic=False, cyclic_ancestor=True)
        assert sub.successor_nodes() == {nodes[3], nodes[4]}
        assert (nodes[3], nodes[4]) in edge_set(sub.view_with_successors())

        # outside loops, successor-successor edges are not included (matching RegionIdentifier)
        mgr2 = OverlayManager(networkx.DiGraph(g))
        sub2 = mgr2.root.create_subregion(nodes[2], [nodes[2]], cyclic=False)
        assert sub2.successor_nodes() == {nodes[3], nodes[4]}
        assert (nodes[3], nodes[4]) not in edge_set(sub2.view_with_successors())

    def test_detach_edge_removes_absorbed_successor_edge(self):
        # loop {2, 3} with successors {4, 5} and a successor-successor edge 4 -> 5
        nodes = {i: Node(i) for i in range(1, 6)}
        g = networkx.DiGraph()
        g.add_edges_from(
            [
                (nodes[1], nodes[2]),
                (nodes[2], nodes[3]),
                (nodes[3], nodes[2]),
                (nodes[3], nodes[4]),
                (nodes[3], nodes[5]),
                (nodes[4], nodes[5]),
            ]
        )
        mgr = OverlayManager(g)
        mgr.root.head = nodes[1]
        loop = mgr.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=True)

        # absorbing successor 4 into member 3 re-attaches the 4 -> 5 edge to node 3 as a view-only extra edge
        loop.absorb_successor_into(nodes[4], nodes[3])
        assert (nodes[3], nodes[5]) in loop._extra_full_edges
        assert loop.view_with_successors().has_edge(nodes[3], nodes[5])

        checkpoint = mgr.checkpoint()

        # detaching the edge must remove both the complete-graph edge and the view-only extra edge; if the extra
        # edge survived, virtualizing this edge would pick it again forever in last-resort refinement
        loop.detach_edge(nodes[3], nodes[5])
        assert not g.has_edge(nodes[3], nodes[5])
        assert (nodes[3], nodes[5]) not in loop._extra_full_edges
        assert not loop.view_with_successors().has_edge(nodes[3], nodes[5])

        # the removal is undoable
        mgr.rollback(checkpoint)
        assert g.has_edge(nodes[3], nodes[5])
        assert (nodes[3], nodes[5]) in loop._extra_full_edges
        assert loop.view_with_successors().has_edge(nodes[3], nodes[5])

    def test_extra_edge_target_leaving_successor_set_keeps_adjacency_symmetric(self):
        # regression test: the target of a view-only extra edge (absorb_successor_into) can lose its last
        # crossing edge to later structuring and drop out of successor_nodes() while the extra edge still keeps
        # it in the with-successors view. Its in-edge view must still expose the extra edge, or the view's
        # adjacency goes asymmetric and networkx.immediate_dominators crashes on it with "reduce() of empty
        # iterable with no initial value".

        # loop {2, 3} with successors {4, 5} and a successor-successor edge 4 -> 5
        nodes = {i: Node(i) for i in range(1, 6)}
        g = networkx.DiGraph()
        g.add_edges_from(
            [
                (nodes[1], nodes[2]),
                (nodes[2], nodes[3]),
                (nodes[3], nodes[2]),
                (nodes[3], nodes[4]),
                (nodes[3], nodes[5]),
                (nodes[4], nodes[5]),
            ]
        )
        mgr = OverlayManager(g)
        mgr.root.head = nodes[1]
        loop = mgr.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=True)

        # absorbing successor 4 into member 3 re-attaches the 4 -> 5 edge as the view-only extra edge (3, 5)
        loop.absorb_successor_into(nodes[4], nodes[3])
        assert (nodes[3], nodes[5]) in loop._extra_full_edges

        # node 5 loses its last crossing edge: it is no longer a successor, but the extra edge still keeps it
        # in the with-successors view
        loop.hide_edge(nodes[3], nodes[5])
        assert loop.successor_nodes() == set()
        full = loop.view_with_successors()
        assert nodes[5] in full
        assert full.has_edge(nodes[3], nodes[5])

        # (a) the view adjacency must be symmetric: the extra edge is visible from both endpoints
        assert set(full.predecessors(nodes[5])) == {nodes[3]}
        assert full.in_degree[nodes[5]] == 1
        for u, v in full.edges:
            assert u in full.pred[v], f"edge {u!r} -> {v!r} is missing from the target's in-edges"

        # (b) dominator computation over the with-successors view must not raise
        idoms = networkx.immediate_dominators(full, loop.head)
        assert idoms[nodes[5]] is nodes[3]


class TestRegionOverlayGraph(unittest.TestCase):
    def _assert_equivalent(self, rog, materialized):
        assert set(rog.nodes) == set(materialized.nodes)
        assert set(rog.edges) == set(materialized.edges)
        for n in materialized.nodes:
            assert rog.in_degree[n] == materialized.in_degree[n], n
            assert rog.out_degree[n] == materialized.out_degree[n], n
            assert set(rog.successors(n)) == set(materialized.successors(n))
            assert set(rog.predecessors(n)) == set(materialized.predecessors(n))
        assert len(rog) == len(materialized)
        assert rog.number_of_nodes() == materialized.number_of_nodes()

    def _fixtures(self):
        """Yield (overlay, description) pairs covering the existing view fixtures."""
        # diamond with a flat subregion
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        yield sub, "diamond-sub"
        yield mgr.root, "diamond-root"

        # nested subregions
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        outer = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        inner = outer.create_subregion(n[3], [n[3], n[5]], cyclic=False)
        yield inner, "nested-inner"
        yield outer, "nested-outer"
        yield mgr.root, "nested-root"

        # cyclic region with successor-successor edge potential
        nodes = {i: Node(i) for i in range(1, 6)}
        g2 = networkx.DiGraph()
        g2.add_edges_from(
            [
                (nodes[1], nodes[2]),
                (nodes[2], nodes[3]),
                (nodes[3], nodes[2]),
                (nodes[3], nodes[4]),
                (nodes[3], nodes[5]),
                (nodes[4], nodes[5]),
            ]
        )
        mgr2 = OverlayManager(g2)
        mgr2.root.head = nodes[1]
        loop = mgr2.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=True)
        yield loop, "cyclic"

        # region with hidden edges
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        sub.hide_edge(n[3], n[5])
        sub.hide_edge(n[5], n[6])
        yield sub, "hidden"

    def test_equivalence_with_materialized_views(self):
        for overlay, desc in self._fixtures():
            for full in (False, True):
                rog = overlay.view_graph(full=full)
                materialized = overlay.view_with_successors() if full else overlay.view()
                try:
                    self._assert_equivalent(rog, materialized)
                except AssertionError as ex:
                    raise AssertionError(f"fixture {desc} full={full}: {ex}") from ex

    def test_networkx_algorithm_smoke(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        rog = sub.view_graph()
        full = sub.view_graph(full=True)

        assert networkx.is_directed_acyclic_graph(rog)
        assert networkx.descendants(rog, n[2]) == {n[3], n[4], n[5]}
        assert networkx.has_path(rog, n[2], n[5])
        assert set(networkx.dfs_postorder_nodes(rog, n[2])) == {n[2], n[3], n[4], n[5]}
        assert list(GraphUtils.dfs_postorder_nodes_deterministic(rog, n[2]))[-1] is n[2]
        order = GraphUtils.quasi_topological_sort_nodes(rog)
        assert order.index(n[2]) < order.index(n[5])
        assert not list(dfs_back_edges(rog, n[2]))
        assert networkx.immediate_dominators(rog, n[2])[n[5]] is n[2]
        assert list(networkx.strongly_connected_components(rog))
        assert dict(networkx.bfs_successors(rog, n[2]))
        # constructing a real DiGraph from the view
        copied = networkx.DiGraph(full)
        assert set(copied.edges) == set(full.edges)
        # dfs_tree and subgraph
        assert set(networkx.dfs_tree(rog, n[2]).nodes) == {n[2], n[3], n[4], n[5]}
        assert set(networkx.subgraph(rog, [n[2], n[3]]).nodes) == {n[2], n[3]}
        # mutations are frozen
        try:
            rog.add_node(Node(99))
            raise AssertionError("expected frozen graph")
        except networkx.NetworkXError:
            pass

    def test_cyclic_region_view_graph(self):
        nodes = {i: Node(i) for i in range(1, 5)}
        g = networkx.DiGraph()
        g.add_edges_from([(nodes[1], nodes[2]), (nodes[2], nodes[3]), (nodes[3], nodes[2]), (nodes[3], nodes[4])])
        mgr = OverlayManager(g)
        mgr.root.head = nodes[1]
        loop = mgr.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=True)
        rog = loop.view_graph()
        assert not networkx.is_directed_acyclic_graph(rog)
        assert list(dfs_back_edges(rog, nodes[2]))

    def test_marks_filtering(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        sub.edge_marks["test_mark"].add((n[3], n[5]))

        rog = sub.view_graph()
        assert not rog.has_edge(n[3], n[5])
        assert (n[3], n[5]) not in set(rog.edges)
        assert rog.out_degree[n[3]] == 0
        assert rog.edge_marked(n[3], n[5])
        assert rog.edge_marked(n[3], n[5], "test_mark")
        assert not rog.edge_marked(n[3], n[5], "other_mark")
        # all_edges variants include the marked edge
        assert rog.has_edge(n[3], n[5], all_edges=True)
        assert rog.with_all_edges().has_edge(n[3], n[5])
        assert set(rog.with_all_edges().successors(n[3])) == {n[5]}
        # the underlying complete graph data is untouched
        assert g.has_edge(n[3], n[5])

    def test_to_acyclic(self):
        nodes = {i: Node(i) for i in range(1, 5)}
        g = networkx.DiGraph()
        g.add_edges_from([(nodes[1], nodes[2]), (nodes[2], nodes[3]), (nodes[3], nodes[2]), (nodes[3], nodes[4])])
        mgr = OverlayManager(g)
        mgr.root.head = nodes[1]
        loop = mgr.root.create_subregion(nodes[2], [nodes[2], nodes[3]], cyclic=True)
        rog = loop.view_graph()
        acyclic = rog.to_acyclic([(nodes[3], nodes[2])])
        assert networkx.is_directed_acyclic_graph(acyclic)
        assert not acyclic.has_edge(nodes[3], nodes[2])
        assert acyclic.has_edge(nodes[2], nodes[3])
        # the source view is unaffected
        assert rog.has_edge(nodes[3], nodes[2])

    def test_full_view_and_kwargs(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        rog = sub.view_graph()
        assert n[6] not in rog
        assert n[6] in rog.full_view
        assert rog.full_view.has_edge(n[5], n[6])
        assert rog.has_edge(n[5], n[6], fullgraph=True)
        assert set(rog.successors(n[5], fullgraph=True)) == {n[6]}
        assert set(rog.successors(n[5])) == set()
        assert rog.full_view.member_view is rog
        # hidden-full hides from the full view only (via the real API, which invalidates the view caches)
        sub.remove_edge_with_successors_only(n[5], n[6])
        assert not rog.full_view.has_edge(n[5], n[6])
        assert n[6] in rog.full_view  # the node is still a successor
        sub._hidden_full.clear()
        mgr._bump()

    def test_materialize_independence(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3], n[4], n[5]], cyclic=False)
        rog = sub.view_graph()
        m = rog.materialize()
        m.remove_node(n[4])
        assert n[4] in rog
        assert g.has_edge(n[2], n[4])


class TestRegionOverlayIdentity(unittest.TestCase):
    """RegionOverlays live in sets (RegionOverlay._members) and double as graph nodes, so their hash must be
    identity- and seed-independent, and their equality must stay identity-based."""

    def test_hash_is_seed_and_identity_independent(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3]], cyclic=False)
        assert hash(sub) == stable_hash((RegionOverlay, 2, None))

    def test_hash_survives_head_reassignment(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        sub = mgr.root.create_subregion(n[2], [n[2], n[3]], cyclic=False)
        h = hash(sub)
        holder = {sub, mgr.root}

        sub.head = n[3]
        assert hash(sub) == h
        assert sub in mgr.root.members
        assert sub in holder

    def test_distinct_overlays_sharing_a_head_stay_distinct(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        a = mgr.root.create_subregion(n[2], [n[2], n[3]], cyclic=False)
        b = mgr.root.create_subregion(n[4], [n[4]], cyclic=False)
        b.head = n[2]

        assert a != b
        assert len({a, b}) == 2
        d = {a: "a", b: "b"}
        assert (len(d), d[a], d[b]) == (2, "a", "b")

    def test_headless_overlay_is_hashable_and_sortable(self):
        mgr = OverlayManager(networkx.DiGraph())
        assert isinstance(hash(mgr.root), int)
        assert len(sorted([mgr.root, Node(1)], key=GraphUtils.sort_node)) == 2


class TestRegionOverlayViewLifetime(unittest.TestCase):
    def test_views_are_freed_without_garbage_collection(self):
        g, n = diamond()
        mgr = OverlayManager(g)
        mgr.root.head = n[1]
        gc_enabled = gc.isenabled()
        gc.disable()
        try:
            cached = mgr.root.view_graph()
            temporary = mgr.root.view_graph(blacklisted_edges=frozenset({(n[1], n[2])}))
            for view in (cached, temporary):
                assert len(view.nodes) == 6
                assert len(view.edges) + len(view.in_edges) > 0
                assert view.in_degree(n[5]) + view.out_degree(n[5]) + view.degree(n[5]) > 0
            assert (n[1], n[2]) not in temporary.edges
            cached_ref, temporary_ref = weakref.ref(cached), weakref.ref(temporary)
            del cached, temporary, view

            assert temporary_ref() is None
            assert cached_ref() is not None
            mgr.drop_view_caches()
            assert cached_ref() is None
            # the overlay is still usable
            assert edge_set(mgr.root.view_graph()) == edge_set(g)
        finally:
            if gc_enabled:
                gc.enable()


if __name__ == "__main__":
    unittest.main()
