# pylint:disable=protected-access,invalid-sequence-index,unsubscriptable-object
from __future__ import annotations

import logging
import os
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol, cast

import networkx
from networkx.classes.reportviews import (
    DiDegreeView,
    InDegreeView,
    InEdgeView,
    NodeView,
    OutDegreeView,
    OutEdgeView,
)

from angr.utils.graph import GraphUtils
from angr.utils.hashing import stable_hash

l = logging.getLogger(name=__name__)


class RegionBound(Protocol):
    """
    The protocol indicating the minimum capabilities of graph nodes to be managed by an overlay region.
    """

    @property
    def addr(self) -> int: ...


type Tx[U: RegionBound] = "U | RegionOverlay[U]"


def merge_edge_data(acc: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    """
    Merge the data of two complete-graph edges that are about to be merged.
    ``abnormal_entry`` merged with an untagged edge keeps the tag and gains ``normal_entry``: The jump into the body
    still becomes a goto later, but the edge must be kept.
    """
    merged = dict(acc)
    merged.update(data)
    acc_abnormal = acc.get("abnormal_entry") is not None
    data_abnormal = data.get("abnormal_entry") is not None
    if acc_abnormal != data_abnormal:
        merged["abnormal_entry"] = acc["abnormal_entry"] if acc_abnormal else data["abnormal_entry"]
        merged["normal_entry"] = True
    elif acc.get("normal_entry") or data.get("normal_entry"):
        merged["normal_entry"] = True
    return merged


class OverlayManager[T: RegionBound]:
    """
    OverlayManager owns the single (complete) control-flow graph that all RegionOverlay objects are views of, plus the
    node-to-innermost-overlay ownership map.

    All structural mutations of the complete graph must go through this class (usually via RegionOverlay methods) so
    that ownership, caches, and the undo log stay consistent.
    """

    __slots__ = (
        "_adj_epoch",
        "_node_version",
        "_overlays_with_views",
        "_owner",
        "_undo_log",
        "_version",
        "expose_loop_head_backedges",
        "graph",
        "root",
        "touched_nodes",
    )

    def __init__(self, graph: networkx.DiGraph[T], expose_loop_head_backedges: bool = False):
        self.graph = cast("networkx.DiGraph[Tx[T]]", graph)
        self.expose_loop_head_backedges = expose_loop_head_backedges
        self._version: int = 0
        # per-node topology version: bumped when an edge incident to a node changes (in the complete graph or in the
        # overlay-visibility state). RegionOverlayGraph's adjacency cache keys on this so an unrelated mutation no
        # longer evicts a node's cached adjacency. _adj_epoch is a coarse counter bumped by the lifecycle ops that
        # flip node ownership/representatives broadly (create_subregion/dissolve/finalize) and by rollback (whose
        # inverse closures mutate the graph outside the touch-instrumented primitives); a change forces a full
        # cache clear.
        self._node_version: dict[Tx[T], int] = {}
        self._adj_epoch: int = 0
        self._undo_log: list[Callable[[], None]] | None = None
        # Records every touched node. None to disable touched-node logging.
        self.touched_nodes: set[Tx[T]] | None = None

        # Overlays that have cached views.
        self._overlays_with_views: list[RegionOverlay[T]] = []

        # NOTE: this is the only callsite w/ head=None. If we can add a head param to this constructor we can clean up
        self.root = RegionOverlay(self, None, cyclic=False)
        self.root._under = set(graph)
        self.root._members = set(graph)
        self._owner: dict[Tx[T], RegionOverlay[T]] = dict.fromkeys(graph, self.root)

    def drop_view_caches(self) -> None:
        """
        Drop the cached views of all overlays.
        A cached view and its overlay refer to each other.
        """
        for overlay in self._overlays_with_views:
            for rog in overlay._rog_cache.values():
                rog._drop_caches()
            overlay._rog_cache.clear()
        self._overlays_with_views.clear()

    @property
    def version(self) -> int:
        return self._version

    @property
    def adj_epoch(self) -> int:
        return self._adj_epoch

    def owner_of(self, node: Tx[T]) -> RegionOverlay[T] | None:
        return self._owner.get(node)

    def _bump(self) -> None:
        self._version += 1

    def _touch(self, node: Tx[T]) -> None:
        """Bump a node's topology version (its cached view-adjacency must be rebuilt). Also bump every enclosing
        overlay: in an enclosing region's view the node is represented by the child overlay that contains it, so a
        change to the node's edges changes that representative's adjacency too. Monotonic; not undone on rollback,
        which bumps _adj_epoch to clear everything instead."""
        nv = self._node_version
        nv[node] = nv.get(node, 0) + 1
        touched_nodes = self.touched_nodes
        if touched_nodes is not None:
            touched_nodes.add(node)
        o = self._owner.get(node)
        while o is not None:
            nv[o] = nv.get(o, 0) + 1
            if touched_nodes is not None:
                touched_nodes.add(o)
            o = o.parent

    def _bump_epoch(self) -> None:
        self._adj_epoch += 1

    #
    # Undo log
    #
    # Every mutation primitive appends an inverse closure when a transaction is active. rollback() replays the
    # inverses in reverse order, restoring both the complete graph and all overlay bookkeeping.
    #

    def checkpoint(self) -> int:
        if self._undo_log is None:
            self._undo_log = []
        return len(self._undo_log)

    def _record(self, inverse: Callable[[], None]) -> None:
        if self._undo_log is not None:
            self._undo_log.append(inverse)

    def rollback(self, to: int) -> None:
        assert self._undo_log is not None
        while len(self._undo_log) > to:
            self._undo_log.pop()()
        self._bump()
        # inverse closures mutate self.graph directly, bypassing the per-node touch instrumentation; force a full
        # adjacency-cache clear
        self._bump_epoch()

    def commit(self, to: int) -> None:
        """
        Discard undo information past the given checkpoint. If the checkpoint is 0, stop recording entirely.
        """
        assert self._undo_log is not None
        del self._undo_log[to:]
        if to == 0:
            self._undo_log = None

    #
    # Complete-graph mutation primitives. These do not touch overlay membership; RegionOverlay methods compose them
    # with membership updates.
    #

    def _graph_add_node(self, node) -> None:
        if node not in self.graph:
            self.graph.add_node(node)
            self._record(lambda: self.graph.remove_node(node))
        self._touch(node)
        self._bump()

    def _graph_remove_node(self, node) -> None:
        in_edges = [(src, data) for src, _, data in self.graph.in_edges(node, data=True)]
        out_edges = [(dst, data) for _, dst, data in self.graph.out_edges(node, data=True)]
        self.graph.remove_node(node)

        def inverse():
            self.graph.add_node(node)
            for src, data in in_edges:
                self.graph.add_edge(src, node, **data)
            for dst, data in out_edges:
                self.graph.add_edge(node, dst, **data)

        self._record(inverse)
        # the node and every former neighbor lose an incident edge
        self._touch(node)
        for src, _ in in_edges:
            self._touch(src)
        for dst, _ in out_edges:
            self._touch(dst)
        self._bump()

    def graph_add_edge(self, src, dst, **data) -> None:
        existed = self.graph.has_edge(src, dst)
        old_data = dict(self.graph[src][dst]) if existed else None
        if old_data is not None and data:
            data = merge_edge_data(old_data, data)
        self.graph.add_edge(src, dst, **data)

        if existed:

            def inverse():
                self.graph[src][dst].clear()
                self.graph[src][dst].update(old_data)  # type:ignore

        else:

            def inverse():
                self.graph.remove_edge(src, dst)

        self._record(inverse)
        self._touch(src)
        self._touch(dst)
        self._bump()

    def graph_strip_entry_tags(self, src, dst) -> None:
        """Drop the abnormal_entry / normal_entry tags of an edge."""
        attrs = self.graph[src][dst]
        removed = {k: attrs.pop(k) for k in ("abnormal_entry", "normal_entry") if k in attrs}
        if removed:
            self._record(lambda: attrs.update(removed))

    def graph_remove_edge(self, src, dst) -> None:
        old_data = dict(self.graph[src][dst])
        self.graph.remove_edge(src, dst)
        self._record(lambda: self.graph.add_edge(src, dst, **old_data))  # type:ignore
        self._touch(src)
        self._touch(dst)
        self._bump()

    def _set_owner(self, node, new_owner: RegionOverlay | None) -> None:
        old_owner = self._owner.get(node)
        if new_owner is None:
            self._owner.pop(node, None)
        else:
            self._owner[node] = new_owner

        def inverse():
            if old_owner is None:
                self._owner.pop(node, None)
            else:
                self._owner[node] = old_owner

        self._record(inverse)


class RegionOverlay[T: RegionBound]:
    """
    A single-entry region marked over the complete graph held by an OverlayManager. The region tree is built out of
    RegionOverlay objects (RegionIdentifier emits them) and they are the only region type the decompiler uses.

    Overlays form a tree (nested, never overlapping). An overlay's members are either complete-graph nodes it owns
    directly or child overlays. The region graph and the region graph-with-successors are derived on demand from the
    complete graph by quotienting child overlays into single nodes; *successors* are likewise derived from edges that
    cross the region boundary, so they can never go stale.

    Read-only API (``head``, ``graph``, ``graph_with_successors``, ``successors``, ``cyclic``, ``addr``) mirrors the
    region container consumers expect; ``graph``/``graph_with_successors``/``successors`` are lazy zero-copy views.

    Mutation verbs:

    - true structural changes (``add_node``, ``remove_node``, ``add_edge``, ``detach_edge``, ``replace_nodes``)
      pass through to the complete graph, so the effects are immediately visible to all enclosing regions;
    - ``hide_edge`` removes an edge from this overlay's views only (the old "remove it from region graphs but keep
      the parent edge" pattern);
    - ``finalize(result_node)`` collapses a fully-structured region into a single node of its parent;
    - ``dissolve()`` merges an unsuccessfully-structured region back into its parent.
    """

    __slots__ = (
        "_cache_succs",
        "_detached_into_counts",
        "_detached_succ_counts",
        "_extra_full_edges",
        "_hash",
        "_hidden",
        "_hidden_full",
        "_members",
        "_mgr",
        "_rog_cache",
        "_under",
        "children",
        "cyclic",
        "cyclic_ancestor",
        "edge_marks",
        "head",
        "parent",
        "replacement",
    )

    def __init__(
        self,
        mgr: OverlayManager[T],
        head: Tx[T] | None,
        cyclic: bool,
        cyclic_ancestor: bool = False,
        parent: RegionOverlay | None = None,
    ):
        self._mgr = mgr
        self.head = head
        self.cyclic = cyclic
        self.cyclic_ancestor = cyclic_ancestor
        self.parent = parent
        self.children: list[RegionOverlay] = []
        self._members: set[Tx[T]] = set()
        self._under: set[T] = set()
        # successor entry node -> number of member edges to it that were virtualized into gotos (detach_edge);
        # finalize() does not reconnect a successor whose every member edge was virtualized
        self._detached_succ_counts: dict[T, int] = {}
        # entry of a successor region -> number of member edges virtualized into gotos that jump into that region
        # somewhere other than its entry (see finalize())
        self._detached_into_counts: dict[T, int] = {}
        # edges (pairs of complete-graph nodes) hidden from this overlay's views only
        self._hidden: set[tuple[Tx[T], Tx[T]]] = set()
        # view-level edge pairs hidden from the with-successors view only
        self._hidden_full: set[tuple[Tx[T], Tx[T]]] = set()
        # view-level edge pairs injected into the with-successors view only (successor absorption)
        self._extra_full_edges: set[tuple[Tx[T], Tx[T]]] = set()
        # scratch edge marks (e.g., Phoenix's cyclic_refinement_outgoing), scoped to this overlay
        self.edge_marks: defaultdict[str, set[tuple[Tx[T], Tx[T]]]] = defaultdict(set)
        # the node this overlay was finalized into, if any
        self.replacement = None

        self._cache_succs: tuple[int, set] | None = None
        # cached RegionOverlayGraph view objects, keyed by (full, include_marked)
        self._rog_cache: dict[tuple[bool, bool], RegionOverlayGraph] = {}
        self._hash: int | None = None

    def __repr__(self):
        if not self._members:
            return f"<RegionOverlay {self.head!r} (empty)>"
        return f"<RegionOverlay {self.head!r} of {len(self._members)} members, {len(self._under)} nodes>"

    def __eq__(self, other):
        # an overlay is a mutable container that doubles as a graph node and a set member: two distinct overlays must
        # never compare equal, or adding both to a graph or a set would silently merge them and corrupt the region tree
        return self is other

    def __hash__(self):
        # object.__hash__ is derived from id(), which makes the iteration order of any set of overlays (and with it the
        # decompiler output) differ between runs. hash on the head address instead, and cache it: self.head is
        # reassigned all over the structuring code, and a moving hash would lose the overlay in every set holding it.
        if self._hash is None:
            try:
                head_addr = self.head.addr  # type:ignore[union-attr]
            except (AttributeError, TypeError):
                # no head yet (the manager root), or a head that has none itself
                head_addr = None
            self._hash = stable_hash((RegionOverlay, head_addr, getattr(self.head, "idx", None)))
        return self._hash

    @property
    def addr(self):
        if self.head is None:
            raise TypeError("Region with no head has no address")
        return self.head.addr

    #
    # Tree and membership
    #

    @property
    def manager(self) -> OverlayManager[T]:
        return self._mgr

    @property
    def members(self) -> set[Tx[T]]:
        return self._members

    def ancestors(self) -> set[RegionOverlay]:
        """All overlays enclosing this one, including this one itself."""
        result = set()
        node: RegionOverlay | None = self
        while node is not None:
            result.add(node)
            node = node.parent
        return result

    def underlying_nodes(self) -> set[T]:
        """All complete-graph nodes inside this region (including nodes of nested regions)."""
        return self._under

    @staticmethod
    def _underlying(x) -> set[T]:
        return x._under if isinstance(x, RegionOverlay) else {x}

    def create_subregion(
        self, head: Tx[T], members: Iterable, cyclic: bool, cyclic_ancestor: bool = False
    ) -> RegionOverlay[T]:
        """
        Carve a new child overlay out of this overlay. ``members`` must be a subset of this overlay's members
        (complete-graph nodes owned by this overlay and/or existing child overlays); ``head`` must be one of them.
        """
        members = set(members)
        assert members
        assert head in members
        assert members.issubset(self._members), "subregion members must be members of the parent overlay"

        sub = RegionOverlay(self._mgr, head, cyclic, cyclic_ancestor=cyclic_ancestor, parent=self)
        sub._members = members
        for m in members:
            if isinstance(m, RegionOverlay):
                m.parent = sub
                self.children.remove(m)
                sub.children.append(m)
                sub._under |= m._under
            else:
                self._mgr._set_owner(m, sub)
                sub._under.add(m)
        self._members -= members
        self._members.add(sub)
        self.children.append(sub)
        # sub._under is a subset of self._under (and of all ancestors); no _under updates needed upward
        self._mgr._record(lambda: self._undo_create_subregion(sub))
        # reparenting flips the representatives of the moved nodes for enclosing views
        self._mgr._bump_epoch()
        self._mgr._bump()
        return sub

    def _undo_create_subregion(self, sub: RegionOverlay) -> None:
        # note: _set_owner inverses are recorded separately and run after this in reverse order
        self._members.discard(sub)
        self.children.remove(sub)
        for m in sub._members:
            if isinstance(m, RegionOverlay):
                m.parent = self
                self.children.append(m)
            self._members.add(m)
        self._mgr._bump()

    def _representative_in(self, node):
        """
        Map a complete-graph node to the member of this overlay that represents it (the node itself, or the child
        overlay containing it). Returns None if the node is not inside this overlay.
        """
        o = self._mgr.owner_of(node)
        if o is None:
            return None
        if o is self:
            return node
        cur = o
        while cur.parent is not None and cur.parent is not self:
            cur = cur.parent
        return cur if cur.parent is self else None

    def representative(self, node: T) -> Tx[T] | None:
        """The node standing for a complete-graph node in this overlay's with-successors view."""
        rep = self._representative_in(node)
        return rep if rep is not None else self._representative_outside(node)

    def _representative_outside(self, node):
        """
        Map a complete-graph node outside this overlay to its representative at the closest enclosing level: the node
        itself if it is directly owned by an ancestor, otherwise the topmost overlay around it that does not
        enclose this overlay.
        """
        anc = self.ancestors()
        o = self._mgr.owner_of(node)
        if o is None:
            return None
        if o in anc:
            return node
        cur = o
        while cur.parent is not None and cur.parent not in anc:
            cur = cur.parent
        return cur

    #
    # Derived views
    #

    def _is_hidden(self, src: Tx[T], dst: Tx[T]) -> bool:
        return (src, dst) in self._hidden

    def _hidden_context_head_under(self) -> set[Tx[T]]:
        """
        Crossing edges that target the head of the region's processing context (the nearest cyclic ancestor, or
        the root region) were invisible during region identification: in-edges of the head are stripped before
        acyclic analysis. With ``expose_loop_head_backedges`` (used by Phoenix-based structuring, which forms
        breaks/continues from these back-edges), the views expose them anyway; without it (Dream), they stay
        hidden so the views match what region identification saw. Cyclic regions themselves are identified before
        any stripping, so their views are unaffected.
        """
        if self.cyclic or self._mgr.expose_loop_head_backedges:
            return frozenset()
        anc = self.parent
        while anc is not None and not anc.cyclic and anc.parent is not None:
            anc = anc.parent
        if anc is None or anc.head is None or anc.head in self._under:
            return frozenset()
        return self._underlying(anc.head)

    def _crossing_out_edges(self) -> Iterator[tuple[Tx[T], Tx[T], dict[str, Any]]]:
        """All complete-graph edges leaving this region, except hidden ones."""
        graph = self._mgr.graph
        under = self._under
        hidden_head = self._hidden_context_head_under()
        for u in under:
            if u not in graph:
                continue
            for v, data in graph.adj[u].items():
                if v not in under and v not in hidden_head and not self._is_hidden(u, v):
                    yield u, v, data

    @property
    def _in_loop(self) -> bool:
        return self.cyclic or self.cyclic_ancestor

    def successor_nodes(self) -> set[Tx[T]]:
        """
        The derived successor set of this region: representatives of all complete-graph nodes targeted by edges
        leaving the region.
        """
        cached = self._cache_succs
        if cached is not None and cached[0] == self._mgr.version:
            return cached[1]
        succs = set()
        for _, v, _ in self._crossing_out_edges():
            rep = self._representative_outside(v)
            if rep is not None:
                succs.add(rep)
        self._cache_succs = (self._mgr.version, succs)
        return succs

    def _quotient_edges(self, with_successors: bool) -> Iterator[tuple[Tx[T], Tx[T], dict[str, Any]]]:
        """
        Derive the edges of the region view (member -> member, and if requested member -> successor and
        successor -> successor) from the complete graph.
        """
        graph = self._mgr.graph
        under = self._under
        member_of: dict[Tx[T], Tx[T]] = {}
        for m in self._members:
            for n in self._underlying(m):
                member_of[n] = m

        succs = self.successor_nodes() if with_successors else None
        hidden_head = self._hidden_context_head_under()

        for u in under:
            if u not in graph:
                continue
            rep_u = member_of.get(u)
            if rep_u is None:
                continue
            for v, data in graph.adj[u].items():
                if self._is_hidden(u, v):
                    continue
                if v in under:
                    rep_v = member_of.get(v)
                    if rep_v is None or (rep_u is rep_v and isinstance(rep_u, RegionOverlay)):
                        # edge internal to a child overlay
                        continue
                    yield rep_u, rep_v, data
                elif with_successors and v not in hidden_head:
                    rep_v = self._representative_outside(v)
                    if rep_v is not None:
                        yield rep_u, rep_v, data

        if with_successors and self._in_loop:
            # successor -> successor edges: RegionIdentifier only added these for cyclic regions and for acyclic
            # regions nested inside cyclic regions
            assert succs is not None
            for s0 in succs:
                under_s0 = self._underlying(s0)
                for u in under_s0:
                    if u not in graph:
                        continue
                    for v in graph.adj[u]:
                        if v in under_s0:
                            continue
                        for s1 in succs:
                            if s1 is not s0 and v in self._underlying(s1):
                                yield s0, s1, graph.adj[u][v]
                                break

    def view_graph(
        self, full: bool = False, include_marked: bool = False, blacklisted_edges: frozenset = frozenset()
    ) -> RegionOverlayGraph[T]:
        """A zero-copy, networkx-compatible view of this region (see RegionOverlayGraph)."""
        if blacklisted_edges:
            return RegionOverlayGraph(
                self, full=full, include_marked=include_marked, blacklisted_edges=blacklisted_edges
            )
        key = (full, include_marked)
        rog = self._rog_cache.get(key)
        if rog is None:
            rog = RegionOverlayGraph(self, full=full, include_marked=include_marked)
            if not self._rog_cache:
                self._mgr._overlays_with_views.append(self)
            self._rog_cache[key] = rog
        return rog

    #
    # Per-node view-edge iterators: the same visibility rules as _quotient_edges, computed for a single view
    # node so that RegionOverlayGraph can answer adjacency queries without materializing anything.
    #

    def _iter_view_out_edges(self, n, full: bool) -> Iterator[tuple[Tx[T], dict[str, Any]]]:
        """Visible out-edges of view node ``n`` (a member, or a successor in the full view), deduplicated."""
        graph = self._mgr.graph
        under = self._under
        seen: set = set()
        if n in self._members:
            hidden_head = self._hidden_context_head_under() if full else None
            for u in self._underlying(n):
                if u not in graph:
                    continue
                for v, data in graph.adj[u].items():
                    if (u, v) in self._hidden:
                        continue
                    if v in under:
                        rep_v = self._representative_in(v)
                        if rep_v is None or (rep_v is n and isinstance(n, RegionOverlay)):
                            # edge internal to a child overlay
                            continue
                        if rep_v not in seen:
                            seen.add(rep_v)
                            yield rep_v, data
                    elif hidden_head is not None and v not in hidden_head:
                        rep_v = self._representative_outside(v)
                        if rep_v is not None and rep_v not in seen:
                            seen.add(rep_v)
                            yield rep_v, data
            if full:
                for u, v in self._extra_full_edges:
                    if u is n and v not in seen:
                        seen.add(v)
                        yield v, {}
            return

        if not full:
            return
        # n is a successor node, or a view-only node that only extra edges (absorb_successor_into) keep in the
        # view: such a node may have lost all of its crossing edges to later structuring, dropping it from
        # successor_nodes() while extra edges still reference it -- its extra-edge adjacency must survive, or the
        # view's adjacency goes asymmetric (an edge visible from its source with no matching in-edge at its target)
        succs = self.successor_nodes()
        if n in succs and self._in_loop:
            under_n = self._underlying(n)
            for u in under_n:
                if u not in graph:
                    continue
                for v, data in graph.adj[u].items():
                    if v in under_n:
                        continue
                    for s1 in succs:
                        if s1 is not n and v in self._underlying(s1):
                            if s1 not in seen:
                                seen.add(s1)
                                yield s1, data
                            break
        for u, v in self._extra_full_edges:
            if u is n and v not in seen:
                seen.add(v)
                yield v, {}

    def _iter_view_in_edges(self, n: Tx[T], full: bool) -> Iterator[tuple[Tx[T], dict[str, Any]]]:
        """Visible in-edges of view node ``n``, deduplicated. The transpose of _iter_view_out_edges."""
        graph = self._mgr.graph
        under = self._under
        seen: set = set()
        if n in self._members:
            # in-edges of members only ever come from fellow members (successor-to-member edges are never part
            # of region views)
            for u in self._underlying(n):
                if u not in graph:
                    continue
                for p, data in graph.pred[u].items():
                    if (p, u) in self._hidden:
                        continue
                    if p in under:
                        rep_p = self._representative_in(p)
                        if rep_p is None or (rep_p is n and isinstance(n, RegionOverlay)):
                            continue
                        if rep_p not in seen:
                            seen.add(rep_p)
                            yield rep_p, data
            if full:
                for u, v in self._extra_full_edges:
                    if v is n and u not in seen:
                        seen.add(u)
                        yield u, {}
            return

        if not full:
            return
        # n is a successor node, or a view-only node that only extra edges (absorb_successor_into) keep in the
        # view; see _iter_view_out_edges -- the extra-edge scan below must run for both kinds, or an extra edge
        # would be visible from its source but missing from its target's in-edges
        succs = self.successor_nodes()
        if n in succs:
            hidden_head = self._hidden_context_head_under()
            in_loop = self._in_loop
            under_n = self._underlying(n)
            for u in under_n:
                if u not in graph:
                    continue
                for p, data in graph.pred[u].items():
                    if p in under:
                        # a member's crossing edge into this successor
                        if (p, u) in self._hidden or u in hidden_head:
                            continue
                        rep_p = self._representative_in(p)
                        if rep_p is not None and rep_p not in seen:
                            seen.add(rep_p)
                            yield rep_p, data
                    elif in_loop and p not in under_n:
                        # a successor-to-successor edge
                        rep_p = self._representative_outside(p)
                        if rep_p is not None and rep_p is not n and rep_p in succs and rep_p not in seen:
                            seen.add(rep_p)
                            yield rep_p, data
        for u, v in self._extra_full_edges:
            if v is n and u not in seen:
                seen.add(u)
                yield u, {}

    def view(self) -> RegionOverlayGraph[T]:
        """The region graph (members only): a zero-copy networkx-compatible view; treat it as read-only."""
        return self.view_graph(full=False)

    def view_with_successors(self) -> RegionOverlayGraph[T]:
        """The region graph including successor nodes: a zero-copy view; treat it as read-only."""
        return self.view_graph(full=True)

    @property
    def raw_graph(self) -> RegionOverlayGraph[T]:
        """The member view including marked edges (the old graph with cyclic_refinement_outgoing attrs present)."""
        return self.view_graph(full=False, include_marked=True)

    @property
    def raw_graph_with_successors(self) -> RegionOverlayGraph[T]:
        """The with-successors view including marked edges."""
        return self.view_graph(full=True, include_marked=True)

    #
    # Region-container read-only API
    #

    @property
    def graph(self) -> networkx.DiGraph[Tx[T]]:
        return self.view()

    @property
    def graph_with_successors(self) -> networkx.DiGraph[Tx[T]]:
        return self.view_with_successors()

    @property
    def successors(self) -> set[Tx[T]]:
        return self.successor_nodes()

    @property
    def full_graph(self) -> None:
        return None

    #
    # Mutations
    #

    def _invalidate(self) -> None:
        self._mgr._bump()

    def _on_node_added(self, node) -> None:
        self._mgr._set_owner(node, self)
        self._members.add(node)
        node_ = node
        anc: RegionOverlay | None = self
        while anc is not None:
            anc._under.add(node_)
            anc = anc.parent

        def inverse():
            self._members.discard(node)
            a: RegionOverlay | None = self
            while a is not None:
                a._under.discard(node)
                a = a.parent

        self._mgr._record(inverse)

    def _on_node_removed(self, node) -> None:
        owner = self._mgr.owner_of(node)
        assert owner is not None
        self._mgr._set_owner(node, None)
        owner._members.discard(node)
        anc: RegionOverlay | None = owner
        while anc is not None:
            anc._under.discard(node)
            anc = anc.parent

        def inverse():
            owner._members.add(node)
            a: RegionOverlay | None = owner
            while a is not None:
                a._under.add(node)
                a = a.parent

        self._mgr._record(inverse)

    def complete_graph_entry_count(self, node: Tx[T], excluding: Iterable[Tx[T]] = ()) -> int:
        """
        The number of edges entering a node in the complete graph, counted over every region. For a region object,
        the entries of its head from outside the region (its own back edges do not count). Entries from the nodes in
        ``excluding``, or from under the region objects in it, are not counted.
        """
        excluded: set[T] = set()
        for src in excluding:
            excluded |= self._underlying(src)
        if isinstance(node, RegionOverlay):
            entry = self._resolve_entry(node)
            if entry is None or entry not in self._mgr.graph:
                return 0
            excluded |= node._under
            node = entry
        return sum(1 for pred in self._mgr.graph.predecessors(node) if pred not in excluded)

    def external_entry_count(self, node: Tx[T]) -> int:
        """
        The number of edges entering a node (a successor of this region) from nodes that are not under this region:
        the entries it keeps once every edge from this region to it has been virtualized.
        """
        entry = self._resolve_entry(node)
        if entry is None or entry not in self._mgr.graph:
            return 0
        under_node = self._underlying(node)
        return sum(
            1 for pred in self._mgr.graph.predecessors(entry) if pred not in self._under and pred not in under_node
        )

    def _entered_within_parent(self, node: Tx[T]) -> bool:
        """
        Whether a successor of this region is a member of the enclosing region whose entry another node of the
        enclosing region (not under this region and not under the successor) has an edge to: the enclosing region
        still reaches it without any edge from this region.
        """
        parent = self.parent
        entry = self._resolve_entry(node)
        if parent is None or entry is None or entry not in self._mgr.graph or entry not in parent._under:
            return False
        under_node = self._underlying(node)
        return any(
            pred in parent._under and pred not in self._under and pred not in under_node
            for pred in self._mgr.graph.predecessors(entry)
        )

    def add_node(self, node) -> None:
        """Insert a new node into the complete graph as a direct member of this region."""
        assert node not in self._mgr.graph
        self._mgr._graph_add_node(node)
        self._on_node_added(node)
        self._invalidate()

    def remove_node(self, node: Tx[T], absorbed_into: Tx[T] | None = None, absorb_out_edges: bool = True) -> None:
        """
        Remove a node. If ``node`` is a member (or a member overlay's node), it is removed from the complete graph
        for real. If it is a successor of this region, the removal is interpreted as hiding all edges from this
        region to it (the successor belongs to an enclosing region and must survive).

        When the node's content has been absorbed into another node during structuring, pass that node as
        ``absorbed_into``: in-edges from outside this region (e.g. abnormal loop entries) are then rewired to it
        instead of being dropped, so enclosing regions keep their entry edges. With ``absorb_out_edges`` (the
        default), out-edges crossing the region boundary (e.g. loop exits) are rewired to it as well, so the
        complete graph never loses the region's exit flow; pass False only when the caller re-establishes every
        successor edge explicitly.
        """
        if isinstance(node, RegionOverlay) or node not in self._under:
            # successor removal: hide all crossing edges into it
            self.hide_edge_to_successor(node)
            return
        external_in_edges = []
        # (dst, data, hide, marks): edges to rewire onto absorbed_into in the complete graph
        rewire_out_edges: list[tuple[Tx[T], dict[str, Any], bool, list[str]]] = []
        if absorbed_into is not None:
            external_in_edges = [
                (src, data)
                for src, _, data in self._mgr.graph.in_edges(node, data=True)
                if src not in self._under and src is not absorbed_into and (src, node) not in self._hidden
            ]
            if absorb_out_edges:
                hidden_head = self._hidden_context_head_under()
                graph = self._mgr.graph
                for _, dst, data in graph.out_edges(node, data=True):
                    if dst is absorbed_into:
                        continue
                    # rewire every out-edge onto the absorbing node.
                    # an edge hidden in this region is rewired and stays hidden.
                    # a marked edge (e.g. a loop exit already rewritten into a break) keeps its marks
                    # instead of being hidden: marks die with this region if it dissolves, hidden edges do not.
                    hidden = (node, dst) in self._hidden
                    marks = [key for key, pairs in self.edge_marks.items() if (node, dst) in pairs]
                    if not hidden and not marks:
                        crossing = dst not in self._members and (dst not in self._under or dst in hidden_head)
                        if crossing:
                            # test if the region-crossing out-edge from the absorbing node is hidden. we hide the
                            # out-edge if it's not visible in the current view.
                            hidden = not (
                                graph.has_edge(absorbed_into, dst) and (absorbed_into, dst) not in self._hidden
                            )
                    rewire_out_edges.append((dst, data, hidden, marks))
        self._mgr._graph_remove_node(node)
        self._on_node_removed(node)
        for src, data in external_in_edges:
            self._mgr.graph_add_edge(src, absorbed_into, **data)
        hidden_added = []
        if absorbed_into is not None:
            for dst, data, hide, marks in rewire_out_edges:
                self._mgr.graph_add_edge(absorbed_into, dst, **data)
                if hide and (absorbed_into, dst) not in self._hidden:
                    self._hidden.add((absorbed_into, dst))
                    hidden_added.append((absorbed_into, dst))
                for key in marks:
                    self.mark_edge(absorbed_into, dst, **{key: True})
            if hidden_added:
                self._mgr._record(lambda: self._hidden.difference_update(hidden_added))
        self._invalidate()

    def hide_edge_to_successor(self, succ) -> None:
        under_succ = self._underlying(succ)
        graph = self._mgr.graph
        added = []
        for u in self._under:
            if u not in graph:
                continue
            for v in graph.adj[u]:
                if v in under_succ and (u, v) not in self._hidden:
                    self._hidden.add((u, v))
                    added.append((u, v))
        if added:
            self._mgr._record(lambda: self._hidden.difference_update(added))
            self._mgr._touch(succ)
            for u, _ in added:
                rep = self._representative_in(u)
                if rep is not None:
                    self._mgr._touch(rep)
            self._invalidate()

    def underlying_edge_pairs(self, src: Tx[T], dst: Tx[T]) -> list[tuple[Tx[T], Tx[T]]]:
        graph = self._mgr.graph
        under_src = sorted(self._underlying(src), key=GraphUtils.sort_node)
        under_dst = self._underlying(dst)
        pairs = []
        for u in under_src:
            if u not in graph:
                continue
            for v in graph.adj[u]:
                if v in under_dst:
                    pairs.append((u, v))
        return pairs

    def add_edge(self, src: Tx[T], dst: Tx[T], **data) -> None:
        """
        Add a real edge to the complete graph. Overlay endpoints are resolved to underlying nodes: the destination
        resolves to its entry (head chain); overlay sources are not supported. Endpoints that are not in the
        complete graph yet become members of this region (mirroring networkx's implicit node creation).
        """
        assert not isinstance(src, RegionOverlay), "edges from a region object are ambiguous; use a concrete node"
        dst_ = dst
        while isinstance(dst_, RegionOverlay):
            dst_ = dst_.head
        assert dst_ is not None
        if src not in self._mgr.graph:
            self.add_node(src)
        if dst_ not in self._mgr.graph:
            self.add_node(dst_)
        self._mgr.graph_add_edge(src, dst_, **data)
        if (src, dst_) in self._hidden:
            self._hidden.discard((src, dst_))
            self._mgr._record(lambda: self._hidden.add((src, dst_)))
        self._invalidate()

    def _detach_underlying(self, u: T, v: T) -> None:
        self._mgr.graph_remove_edge(u, v)
        if v not in self._under:
            rep = self._representative_outside(v)
            entry = self._resolve_entry(rep) if rep is not None else None
            if entry is None or entry is v:
                self._detached_succ_counts[v] = self._detached_succ_counts.get(v, 0) + 1
                self._mgr._record(lambda: self._detached_succ_counts.__setitem__(v, self._detached_succ_counts[v] - 1))
            else:
                # v is a block inside a successor region other than its entry, such as a block in a loop body that a
                # goto jumps into: count the edge under the region's entry, which is what finalize() looks up
                self._detached_into_counts[entry] = self._detached_into_counts.get(entry, 0) + 1
                self._mgr._record(
                    lambda: self._detached_into_counts.__setitem__(entry, self._detached_into_counts[entry] - 1)
                )

    def detach_raw_edge(self, u: T, v: T) -> None:
        """
        Remove exactly one complete-graph edge. Unlike detach_edge, other edges between the view nodes representing
        u and v are kept (e.g. a block that jumps both to a loop's entry and into its body).
        """
        self._detach_underlying(u, v)
        self._invalidate()

    def detach_edge(self, src: Tx[T], dst: Tx[T]) -> None:
        """
        Remove an edge from the complete graph for real (e.g., when the edge has been virtualized into a goto).
        Overlay endpoints remove all underlying edges between the two node sets.
        """
        for u, v in self.underlying_edge_pairs(src, dst):
            self._detach_underlying(u, v)
        # the edge may (also) exist as a view-only extra edge introduced by absorb_successor_into(); such edges
        # have no complete-graph counterpart, so drop them here or the edge would survive its own virtualization
        # (last-resort refinement would then pick it again forever)
        extra = [(u, v) for u, v in self._extra_full_edges if u is src and v is dst]
        if extra:
            self._extra_full_edges.difference_update(extra)
            self._mgr._record(lambda: self._extra_full_edges.update(extra))
            self._mgr._touch(src)
            self._mgr._touch(dst)
        self._invalidate()

    def mark_edge(self, src: Tx[T], dst: Tx[T], **attrs) -> None:
        """
        Mark a view-level edge (e.g. cyclic_refinement_outgoing) so RegionOverlayGraph hides it by default.
        Marks live in overlay state, never reach the complete graph, and are remapped/cleared with the region.
        """
        for attr, value in attrs.items():
            assert value is True, "only boolean marks are supported"
            if (src, dst) not in self.edge_marks[attr]:
                self.edge_marks[attr].add((src, dst))
                self._mgr._record(lambda k=attr: self.edge_marks[k].discard((src, dst)))
                self._mgr._touch(src)
                self._mgr._touch(dst)
                self._invalidate()

    def absorb_successor_into(self, succ: Tx[T], new_node: Tx[T]) -> None:
        """
        Absorb a successor node into a structured member node in this region's with-successors view only (the
        successor still belongs to an enclosing region): the successor's view out-edges are re-attached to the
        member node as view-only extra edges, then the successor disappears from this region's views.
        """
        added: list[tuple[Tx[T], Tx[T]]] = []
        for dst, _ in self.view_with_successors().overlay._iter_view_out_edges(succ, full=True):
            if dst is not new_node and (new_node, dst) not in self._extra_full_edges:
                self._extra_full_edges.add((new_node, dst))
                added.append((new_node, dst))
        if added:
            self._mgr._record(lambda: self._extra_full_edges.difference_update(added))
            self._mgr._touch(new_node)
            for _, dst in added:
                self._mgr._touch(dst)
        self.hide_edge_to_successor(succ)

    def drop_edge_marks_from(self, node: Tx[T], key: str) -> None:
        """Clear marks on all out-edges of a node (the new_node after a replace), undoably."""
        removed = [(u, v) for (u, v) in self.edge_marks[key] if u is node]
        if removed:
            self.edge_marks[key].difference_update(removed)
            self._mgr._record(lambda: self.edge_marks[key].update(removed))
            self._mgr._touch(node)
            for _, v in removed:
                self._mgr._touch(v)
            self._invalidate()

    def remove_edge_with_successors_only(self, src: Tx[T], dst: Tx[T]) -> None:
        """
        Hide an edge from the with-successors view only, leaving the member view and the complete graph alone (a
        rare asymmetric bookkeeping pattern in Phoenix's switch-case structuring).
        """
        if (src, dst) not in self._hidden_full:
            self._hidden_full.add((src, dst))
            self._mgr._record(lambda: self._hidden_full.discard((src, dst)))
            self._mgr._touch(src)
            self._mgr._touch(dst)
            self._invalidate()

    def successors_only_hidden_edges(self) -> set[tuple[Tx[T], Tx[T]]]:
        """The view-level edges that remove_edge_with_successors_only() hid from the with-successors view."""
        return self._hidden_full

    def hide_edge(self, src: Tx[T], dst: Tx[T]) -> None:
        """
        Remove an edge from this overlay's views only. Enclosing regions still see the underlying edge(s).
        """
        added: list[tuple[Tx[T], Tx[T]]] = []
        for u, v in self.underlying_edge_pairs(src, dst):
            if (u, v) not in self._hidden:
                self._hidden.add((u, v))
                added.append((u, v))
        if added:
            self._mgr._record(lambda: self._hidden.difference_update(added))
            self._mgr._touch(src)
            self._mgr._touch(dst)
            self._invalidate()

    def replace_nodes(
        self, old_node_0: Tx[T], new_node: Tx[T], old_node_1: Tx[T] | None = None, self_loop: bool = True
    ) -> None:
        """
        Replace one or two member nodes with a new node, preserving and rewiring all underlying edges (including
        edges from/to nodes outside this region, which is how results become visible to enclosing regions).

        Mirrors StructurerBase.replace_nodes, with one deliberate difference: in-edges of ``old_node_1`` from
        outside this region are rewired to ``new_node`` instead of being dropped (they are entry edges owned by
        enclosing regions, e.g. abnormal loop entries).
        """
        graph = self._mgr.graph
        assert old_node_0 in graph
        assert old_node_0 in self._under

        in_edges = [(src, data) for src, _, data in graph.in_edges(old_node_0, data=True)]
        out_edges = list(graph.out_edges(old_node_0, data=True))
        in_edges_1 = []
        if old_node_1 is not None:
            assert old_node_1 in graph and old_node_1 in self._under
            in_edges_1 = [(src, data) for src, _, data in graph.in_edges(old_node_1, data=True)]
            out_edges += list(graph.out_edges(old_node_1, data=True))

        old_nodes = {old_node_0} if old_node_1 is None else {old_node_0, old_node_1}

        self._mgr._graph_remove_node(old_node_0)
        self._on_node_removed(old_node_0)
        if old_node_1 is not None:
            self._mgr._graph_remove_node(old_node_1)
            self._on_node_removed(old_node_1)
        if new_node not in self._mgr.graph:
            # note: new_node may be one of the old nodes (e.g., a node is merged into an existing structured node
            # that takes its place), or an existing member that absorbs the old nodes
            self._mgr._graph_add_node(new_node)
            self._on_node_added(new_node)

        for src, data in in_edges:
            if src not in old_nodes:
                self._mgr.graph_add_edge(src, new_node, **data)
            elif src is old_node_1 and self_loop:
                self._mgr.graph_add_edge(new_node, new_node, **data)
        for src, data in in_edges_1:
            if src not in old_nodes and src not in self._under:
                # entry edge from an enclosing region (e.g., abnormal loop entry): keep it attached
                self._mgr.graph_add_edge(src, new_node, **data)
            # in-edges of old_node_1 from inside the region are dropped, matching StructurerBase.replace_nodes
        for src, dst, data in out_edges:
            if dst not in old_nodes:
                self._mgr.graph_add_edge(new_node, dst, **data)
            elif src is old_node_1 and dst is old_node_0 and self_loop:
                self._mgr.graph_add_edge(new_node, new_node, **data)

        self._remap_bookkeeping(old_nodes, new_node)

        if self.head in old_nodes:
            old_head = self.head
            self.head = new_node
            self._mgr._record(lambda: setattr(self, "head", old_head))
        self._invalidate()

    def _remap_bookkeeping(self, old_nodes: set[Tx[T]], new_node: Tx[T]) -> None:
        """Remap hidden edges and edge marks that reference replaced nodes, here and in all enclosing overlays."""
        anc = self
        while anc is not None:
            for attr in ("_hidden", "_hidden_full", "_extra_full_edges"):
                pairs: set[tuple[Tx[T], Tx[T]]] = getattr(anc, attr)
                stale = [(u, v) for u, v in pairs if u in old_nodes or v in old_nodes]
                if stale:
                    remapped = [
                        (new_node if u in old_nodes else u, new_node if v in old_nodes else v) for u, v in stale
                    ]
                    pairs.difference_update(stale)
                    pairs.update(remapped)

                    def undo_0(pairs=pairs, stale=stale, remapped=remapped):  # pylint:disable=dangerous-default-value
                        pairs.difference_update(remapped)
                        pairs.update(stale)

                    self._mgr._record(undo_0)

            for key, marks in self.edge_marks.items():
                stale = [(u, v) for u, v in marks if u in old_nodes or v in old_nodes]
                if stale:
                    remapped = [
                        (new_node if u in old_nodes else u, new_node if v in old_nodes else v) for u, v in stale
                    ]
                    marks.difference_update(stale)
                    marks.update(remapped)

                    def undo_1(k=key, stale=stale, remapped=remapped):
                        self.edge_marks[k].difference_update(remapped)
                        self.edge_marks[k].update(stale)

                    self._mgr._record(undo_1)

            anc = anc.parent

    #
    # Region lifecycle
    #

    def snapshot_successors(self) -> dict[Tx[T], int]:
        """
        Capture this region's structural successors and how many member edges reach each, taken before the region
        is structured. finalize() uses it to re-establish the region-to-successor edges that structuring removes
        when it refines the corresponding control-flow edges into breaks, and to tell successors whose every member
        edge was virtualized into a goto (see detach_edge()).
        """
        counts: dict[Tx[T], int] = {}
        for _, v, _ in self._crossing_out_edges():
            rep = self._representative_outside(v)
            if rep is not None:
                counts[rep] = counts.get(rep, 0) + 1
        return counts

    @staticmethod
    def _resolve_entry(node) -> T | None:
        while isinstance(node, RegionOverlay):
            node = node.head
        return node

    def finalize(self, result_node: Tx[T] | None = None, succ_snapshot: set[Tx[T]] | None = None):
        """
        Collapse this fully-structured region into its parent: the region must consist of a single member node
        (the structuring result), which takes the region's place among the parent's members. Returns that node.

        ``succ_snapshot`` (from snapshot_successors() before structuring) is used to re-establish the edges from
        result_node to the region's successors: structuring may have removed the live control-flow edges (refining them
        into breaks), but the structured region still flows to those successors and enclosing regions must see that.

        A successor whose every member edge was virtualized into a goto (detach_edge()) is a pure goto target and must
        NOT be reconnected. Consider a loop with two exits, where ``err`` is shared with other loops of the function::

                while (1) {
                    if (s->bsLive >= 8) break;             // exit A: the loop successor
                    if (s->strm->avail_in == 0) goto err;  // exit B: virtualized into a goto by cyclic refinement
                    refill();
                }
                uc = take_bits();                          // A
                ...
            err:
                retVal = BZ_DATA_ERROR;
                goto save_state_and_return;

        The loop region has successors A and err. Cyclic refinement keeps A as the loop successor (a break) and turns
        the exit to err into a goto statement, removing that edge from the complete graph. Reconnecting err here would
        give the loop node two successors in the parent region, one real and one fictitious: the ITE schema finds no
        conditions on them, the sequence schema needs a single successor, and last-resort refinement keeps both edges
        because each target would be orphaned, so the parent region can never be structured. With only A reconnected,
        the loop node is sequenced with A as usual and err stays reachable through its gotos. Cyclic refinement never
        virtualizes an exit that is its target's only entry in the complete graph: the region bails and dissolves into
        its parent, where the target is a member and the acyclic schemas structure it with the loop.

        A goto may also jump into the body of a successor region rather than to its entry: abnormal entries into a
        loop are virtualized that way. When every member edge to such a successor became a goto, the successor is left
        unconnected only if another member of the enclosing region still enters it. Reconnecting it then would give
        the region a path to the successor's entry that the code does not have, and last-resort refinement in the
        enclosing region could make that path a goto. Otherwise this region is the enclosing region's only way to the
        successor, or the successor lies outside the enclosing region, which then needs the edge to keep it as its own
        successor; it is reconnected, and the gotos jump into it.
        """
        parent = self.parent
        assert parent is not None, "cannot finalize the root overlay"
        if result_node is None:
            assert len(self._members) == 1
            (result_node,) = self._members
        assert result_node in self._members
        assert not isinstance(result_node, RegionOverlay)
        assert len(self._members) == 1, "finalize requires the region to have been reduced to a single node"

        # region-internal edges never escape to enclosing regions; a leftover self-loop on the result node (e.g.
        # a structured-away back edge) must not surface as a parent-level edge
        if self._mgr.graph.has_edge(result_node, result_node):
            self._mgr.graph_remove_edge(result_node, result_node)

        # re-establish the region-to-successor edges (see docstring). forward exits are reconnected; the one
        # exception is the immediate enclosing loop head: an edge to it is this region's continue (back) edge,
        # which structuring turns into a continue rather than a graph edge, so reconnecting it would add a
        # spurious predecessor that breaks the enclosing loop's do-while / loop detection.
        if succ_snapshot:
            graph = self._mgr.graph
            parent_loop_head = None
            if self.parent is not None and self.parent.cyclic and self.parent.head is not None:
                parent_loop_head = self._resolve_entry(self.parent.head)
            for s in sorted(succ_snapshot, key=GraphUtils.sort_node):
                s_entry = self._resolve_entry(s)
                if s_entry is None or s_entry is result_node or s_entry is parent_loop_head:
                    continue
                member_edges = succ_snapshot[s] if isinstance(succ_snapshot, dict) else 1
                detached = self._detached_succ_counts.get(s_entry, 0)
                if detached >= member_edges:
                    # every member edge to this successor became a goto: a pure goto target, not reconnected
                    continue
                detached_into = self._detached_into_counts.get(s_entry, 0)
                if detached + detached_into >= member_edges and self._entered_within_parent(s):
                    # every member edge became a goto, some of them into the successor's body, and the enclosing
                    # region reaches the successor from elsewhere (see docstring)
                    continue
                if s_entry in graph and not graph.has_edge(result_node, s_entry):
                    self._mgr.graph_add_edge(result_node, s_entry)

        self._members.discard(result_node)
        self._under.discard(result_node)
        self._mgr._set_owner(result_node, parent)
        parent._members.discard(self)
        parent._members.add(result_node)
        parent.children.remove(self)
        self.replacement = result_node
        old_hidden = self._hidden
        old_hidden_full = self._hidden_full
        old_extra_full = self._extra_full_edges
        old_marks = self.edge_marks
        self._hidden = set()
        self._hidden_full = set()
        self._extra_full_edges = set()
        self.edge_marks = defaultdict(set)
        if parent.head is self:
            parent.head = result_node

        def inverse():
            if parent.head is result_node:
                parent.head = self
            self.replacement = None
            self._hidden = old_hidden
            self._hidden_full = old_hidden_full
            self._extra_full_edges = old_extra_full
            self.edge_marks = old_marks
            parent.children.append(self)
            parent._members.discard(result_node)
            parent._members.add(self)
            self._members.add(result_node)
            self._under.add(result_node)

        self._mgr._record(inverse)
        # result_node's ownership moves child -> parent, flipping its representative for the parent/enclosing views
        self._mgr._bump_epoch()
        self._invalidate()
        return result_node

    # NOTE: this function seems unused
    def collapse_to(self, result_node: RegionOverlay[T]):
        """
        Collapse this region into its parent by replacing all of its member nodes with a single external result
        node (the structuring result). Used by structurers that compute their result without destructively
        reducing the complete graph (e.g. DreamStructurer): the region's members are still present, so their
        crossing in/out edges are rewired onto ``result_node`` and the members are removed. Returns result_node.

        This is the non-self-collapsing counterpart of finalize(); the legacy GraphRegion path called
        replace_region() for the same purpose.
        """
        parent = self.parent
        assert parent is not None, "cannot collapse the root overlay"
        graph = self._mgr.graph
        assert result_node not in graph, "collapse result node must not already be in the complete graph"

        under = sorted(self._under, key=GraphUtils.sort_node)
        underset = self._under

        # capture crossing edges (one endpoint inside the region, the other outside) before removing the members
        in_edges: list[tuple[Tx[T], dict[str, Any]]] = []
        out_edges: list[tuple[Tx[T], dict[str, Any]]] = []
        seen_in: set = set()
        seen_out: set = set()
        for u in under:
            if u not in graph:
                continue
            for src, _, data in graph.in_edges(u, data=True):
                if src not in underset and src not in seen_in:
                    seen_in.add(src)
                    in_edges.append((src, data))
            for _, dst, data in graph.out_edges(u, data=True):
                if dst not in underset and dst not in seen_out:
                    seen_out.add(dst)
                    out_edges.append((dst, data))

        # remove every member node from the complete graph (region-internal edges vanish with them)
        for u in under:
            if u in graph:
                self._mgr._graph_remove_node(u)
            self._on_node_removed(u)

        # insert the result node in the region's place and rewire its crossing edges onto it
        self._mgr._graph_add_node(result_node)
        parent._on_node_added(result_node)
        for src, data in in_edges:
            if src in graph and not graph.has_edge(src, result_node):
                self._mgr.graph_add_edge(src, result_node, **data)
        for dst, data in out_edges:
            if dst in graph and not graph.has_edge(result_node, dst):
                self._mgr.graph_add_edge(result_node, dst, **data)

        # reparent: drop this overlay from its parent, leaving result_node in its place
        parent._members.discard(self)
        parent.children.remove(self)
        self.replacement = result_node
        old_hidden = self._hidden
        old_hidden_full = self._hidden_full
        old_extra_full = self._extra_full_edges
        old_marks = self.edge_marks
        self._hidden = set()
        self._hidden_full = set()
        self._extra_full_edges = set()
        self.edge_marks = defaultdict(set)
        if parent.head is self:
            parent.head = result_node

        def inverse():
            if parent.head is result_node:
                parent.head = self
            self.replacement = None
            self._hidden = old_hidden
            self._hidden_full = old_hidden_full
            self._extra_full_edges = old_extra_full
            self.edge_marks = old_marks
            parent.children.append(self)
            parent._members.add(self)

        self._mgr._record(inverse)
        self._mgr._bump_epoch()
        self._invalidate()
        return result_node

    def dissolve(self) -> None:
        """
        Merge this region back into its parent (the failure path of structuring): members are reparented, and
        edges hidden in this region stay hidden in the parent (matching how partially-structured region graphs
        were merged back before).
        """
        parent = self.parent
        assert parent is not None, "cannot dissolve the root overlay"

        members = set(self._members)
        for m in members:
            if isinstance(m, RegionOverlay):
                m.parent = parent
                self.children.remove(m)
                parent.children.append(m)
            else:
                self._mgr._set_owner(m, parent)
            parent._members.add(m)
        self._members.clear()
        parent._members.discard(self)
        parent.children.remove(self)
        # edges hidden inside this region stay hidden; edges hidden across its boundary (exits that structuring
        # absorbed into nodes of this region) become visible again, since the parent now owns these nodes directly
        # and must see every exit to place the targets
        under = self._under
        hidden = {(u, v) for u, v in self._hidden - parent._hidden if u in under and v in under}
        parent._hidden |= hidden
        if parent.head is self:
            parent.head = self.head

        def inverse():
            if parent.head is self.head:
                parent.head = self
            parent._hidden -= hidden
            parent.children.append(self)
            parent._members.add(self)
            self._members.update(members)
            for m in members:
                if isinstance(m, RegionOverlay):
                    m.parent = self
                    parent.children.remove(m)
                    self.children.append(m)
                parent._members.discard(m)

        self._mgr._record(inverse)
        # reparenting members flips their representatives for the parent/enclosing views
        self._mgr._bump_epoch()
        self._invalidate()


# When True, every adjacency-cache HIT is re-derived and asserted equal to the cached value. This is the
# verifier for the per-node invalidation: if any mutation fails to touch a node whose adjacency it changed, a
# stale hit will mismatch and raise. Expensive; off by default, opt in with ANGR_PARANOID_ADJ=1 for validation.
_PARANOID_ADJ_CHECK = bool(os.environ.get("ANGR_PARANOID_ADJ"))


class _OverlayViewState[T: RegionBound]:
    """
    The view settings and the node caches of a RegionOverlayGraph.
    The storage mappings of the graph use this object, so that they do not refer to the graph.
    """

    __slots__ = ("_ns_cache", "_sn_cache", "blacklisted_edges", "full", "include_marked", "overlay")

    def __init__(
        self,
        overlay: RegionOverlay[T],
        full: bool,
        include_marked: bool,
        blacklisted_edges: frozenset[tuple[Tx[T], Tx[T]]],
    ):
        self.overlay = overlay
        self.full = full
        self.include_marked = include_marked
        self.blacklisted_edges = blacklisted_edges
        self._ns_cache: tuple[int, frozenset] | None = None
        self._sn_cache: tuple[int, tuple] | None = None

    def _node_set(self) -> frozenset[Tx[T]]:
        version = self.overlay.manager.version
        cached = self._ns_cache
        if cached is not None and cached[0] == version:
            return cached[1]
        if self.full:
            nodes = self.overlay.members | self.overlay.successor_nodes()
            # absorbed-successor edges introduce view-only nodes that are not crossing-edge successors
            nodes |= {v for _, v in self.overlay._extra_full_edges}
            ns = frozenset(nodes)
        else:
            ns = frozenset(self.overlay.members)
        self._ns_cache = (version, ns)
        return ns

    def _sorted_nodes(self) -> tuple[Tx[T], ...]:
        """
        The view's nodes in a deterministic order. _node_set() is a frozenset, so iterating it directly would leave
        the graph's node order at the mercy of object hashes.
        """
        version = self.overlay.manager.version
        cached = self._sn_cache
        if cached is not None and cached[0] == version:
            return cached[1]
        sn = tuple(sorted(self._node_set(), key=GraphUtils.sort_node))
        self._sn_cache = (version, sn)
        return sn

    def _pair_visible(self, src: Tx[T], dst: Tx[T]) -> bool:
        if not self.include_marked and any((src, dst) in marks for marks in self.overlay.edge_marks.values()):
            return False
        if (src, dst) in self.blacklisted_edges:
            return False
        return not (self.full and (src, dst) in self.overlay._hidden_full)


class _OverlayNodeAtlas[T: RegionBound](Mapping[Tx[T], dict[str, Any]]):
    """Lazy node mapping of a RegionOverlayGraph: the overlay's view nodes, attributes from the complete graph."""

    __slots__ = ("_view",)

    def __init__(self, view: _OverlayViewState[T]):
        self._view = view

    def __len__(self):
        return len(self._view._node_set())

    def __iter__(self):
        return iter(self._view._node_set())

    def __contains__(self, n):
        try:
            return n in self._view._node_set()
        except TypeError:
            return False

    def __getitem__(self, n):
        if n not in self._view._node_set():
            raise KeyError(n)
        shared = self._view.overlay.manager.graph
        return shared.nodes[n] if n in shared else {}


class _OverlayAdjInner[T: RegionBound](Mapping[Tx[T], dict[str, Any]]):
    """Adjacency of one view node: target -> edge data, derived on construction from the overlay."""

    __slots__ = ("_d",)

    def __init__(self, view: _OverlayViewState[T], n, pred: bool):
        overlay = view.overlay
        it = overlay._iter_view_in_edges(n, view.full) if pred else overlay._iter_view_out_edges(n, view.full)
        if pred:
            self._d = {t: data for t, data in it if view._pair_visible(t, n)}
        else:
            self._d = {t: data for t, data in it if view._pair_visible(n, t)}

    def __len__(self):
        return len(self._d)

    def __iter__(self):
        return iter(self._d)

    def __contains__(self, n):
        return n in self._d

    def __getitem__(self, n):
        return self._d[n]


class _OverlayAdjAtlas[T: RegionBound](Mapping[Tx[T], _OverlayAdjInner[T]]):
    """Outer adjacency mapping of a RegionOverlayGraph: view node -> _OverlayAdjInner."""

    __slots__ = ("_cache", "_epoch", "_pred", "_succ_cache", "_succ_version", "_view")

    def __init__(self, view: _OverlayViewState[T], pred: bool):
        self._view = view
        self._pred = pred
        # Phoenix queries the same node's adjacency repeatedly (.successors/.predecessors/.in_degree/.out_degree/
        # .has_edge all route through here); cache the derived _OverlayAdjInner per node, keyed by that node's
        # topology version so an unrelated mutation does not evict it. _epoch tracks the manager's coarse epoch
        # (bumped by lifecycle ops / rollback) and forces a full clear when it changes.
        self._cache: dict[Tx[T], tuple[int, _OverlayAdjInner]] = {}
        self._epoch: int | None = None
        # successor-node adjacency cache: a successor's view adjacency depends on the whole region's successor
        # set and view state, not just on that node, so it cannot be keyed by the node's own version. Key the
        # whole cache by the manager's global version instead (bumped by every mutation and view-state change,
        # the same invariant _node_set relies on): reads between two mutations -- dominator fixpoints, SAILR's
        # per-edge in_degree queries -- hit the cache, and any mutation drops it wholesale.
        self._succ_cache: dict[Tx[T], _OverlayAdjInner] = {}
        self._succ_version: int | None = None

    def __len__(self):
        return len(self._view._node_set())

    def __iter__(self):
        return iter(self._view._node_set())

    def __contains__(self, n):
        try:
            return n in self._view._node_set()
        except TypeError:
            return False

    def __getitem__(self, n):
        if n not in self._view._node_set():
            raise KeyError(n)
        overlay = self._view.overlay
        # Member nodes are cached per node version: their view-adjacency is a function of graph.adj[n] (plus
        # this overlay's own visibility state), all of which bump n's node version when they change, so the
        # cached order and keyset stay correct. Non-member (successor) nodes are cached in _succ_cache, keyed
        # by the manager's global version (see __init__).
        if n not in overlay.members:
            mgr = overlay.manager
            if self._succ_version != mgr.version:
                self._succ_cache.clear()
                self._succ_version = mgr.version
            succ_inner = self._succ_cache.get(n)
            if succ_inner is None:
                succ_inner = _OverlayAdjInner(self._view, n, self._pred)
                self._succ_cache[n] = succ_inner
            elif _PARANOID_ADJ_CHECK:
                fresh = _OverlayAdjInner(self._view, n, self._pred)
                # order-sensitive: Phoenix structuring depends on neighbor iteration order, not just the set
                assert list(fresh._d.items()) == list(succ_inner._d.items()), (
                    f"stale adjacency for successor node {n!r} (pred={self._pred}) in overlay {overlay!r}: "
                    f"a mutation changed its neighbors (or their order) without bumping the manager version"
                )
            return succ_inner
        mgr = overlay.manager
        if self._epoch != mgr._adj_epoch:
            self._cache.clear()
            self._epoch = mgr._adj_epoch
        nv = mgr._node_version.get(n, 0)
        entry = self._cache.get(n)
        if entry is None or entry[0] != nv:
            inner = _OverlayAdjInner(self._view, n, self._pred)
            self._cache[n] = (nv, inner)
            return inner
        if _PARANOID_ADJ_CHECK:
            fresh = _OverlayAdjInner(self._view, n, self._pred)
            # order-sensitive: Phoenix structuring depends on neighbor iteration order, not just the set
            assert list(fresh._d.items()) == list(entry[1]._d.items()), (
                f"stale adjacency for node {n!r} (pred={self._pred}) in overlay {overlay!r}: "
                f"a mutation changed its neighbors (or their order) without bumping its node version"
            )
        return entry[1]


class RegionOverlayGraph[T: RegionBound](networkx.DiGraph[Tx[T]] if TYPE_CHECKING else networkx.DiGraph):
    """
    A read-only, networkx-compatible view of a RegionOverlay that stores no copy of the region's subgraph: all
    queries traverse the original complete graph through the overlay's membership. Compatible with every networkx
    algorithm and DiGraph read method because the graph's storage mappings are replaced with lazy atlases.

    - ``full`` selects the with-successors view (the old graph_with_successors) over the member view.
    - Edges marked through RegionOverlay.mark_edge (e.g. cyclic_refinement_outgoing) are filtered out by
      default; pass ``all_edges=True`` to the query methods, or use with_all_edges(), to include them.
    - to_acyclic() derives a view with additional edges blacklisted (e.g. the region head's in-edges), replacing
      the acyclic graph copies that structuring used to make.
    """

    def __init__(
        self,
        overlay: RegionOverlay[T],
        full: bool = False,
        include_marked: bool = False,
        blacklisted_edges: frozenset[tuple[Tx[T], Tx[T]]] = frozenset(),
    ):
        super().__init__()
        self.overlay = overlay
        self.full = full
        self.include_marked = include_marked
        self.blacklisted_edges = frozenset(blacklisted_edges)
        self._view = _OverlayViewState(overlay, full, include_marked, self.blacklisted_edges)
        # replace the graph's storage with lazy atlases; assigning _adj also assigns _succ
        succ_atlas = _OverlayAdjAtlas(self._view, pred=False)
        pred_atlas = _OverlayAdjAtlas(self._view, pred=True)
        self._adj_atlases = (succ_atlas, pred_atlas)
        self._adj = succ_atlas
        self._pred = pred_atlas
        self._node = _OverlayNodeAtlas(self._view)
        networkx.freeze(self)

    #
    # internals
    #

    def _drop_caches(self) -> None:
        for atlas in self._adj_atlases:
            atlas._cache.clear()
            atlas._succ_cache.clear()
        self._view._ns_cache = None
        self._view._sn_cache = None

    def _node_set(self) -> frozenset[Tx[T]]:
        return self._view._node_set()

    def _sorted_nodes(self) -> tuple[Tx[T], ...]:
        return self._view._sorted_nodes()

    def _pair_visible(self, src: Tx[T], dst: Tx[T]) -> bool:
        return self._view._pair_visible(src, dst)

    # networkx caches these views on the graph, and the views refer to the graph. We create them on demand instead.

    @property
    def nodes(self):  # type: ignore[reportIncompatibleVariableOverride]
        return NodeView(self)

    @property
    def edges(self):  # type: ignore[reportIncompatibleVariableOverride]
        return OutEdgeView(self)

    @property
    def out_edges(self):  # type: ignore[reportIncompatibleVariableOverride]
        return OutEdgeView(self)

    @property
    def in_edges(self):  # type: ignore[reportIncompatibleVariableOverride]
        return InEdgeView(self)

    @property
    def degree(self):  # type: ignore[reportIncompatibleVariableOverride]
        return DiDegreeView(self)

    @property
    def in_degree(self):  # type: ignore[reportIncompatibleVariableOverride]
        return InDegreeView(self)

    @property
    def out_degree(self):  # type: ignore[reportIncompatibleVariableOverride]
        return OutDegreeView(self)

    def _variant(self, fullgraph: bool | None, all_edges: bool | None = None) -> RegionOverlayGraph[T]:
        full = self.full if fullgraph is None else fullgraph
        include_marked = self.include_marked if all_edges is None else all_edges
        if full == self.full and include_marked == self.include_marked:
            return self
        return self.overlay.view_graph(
            full=full, include_marked=include_marked, blacklisted_edges=self.blacklisted_edges
        )

    #
    # derived views
    #

    @property
    def full_view(self) -> RegionOverlayGraph[T]:
        """The with-successors sibling of this view (zero-copy)."""
        return self._variant(True, None)

    @property
    def member_view(self) -> RegionOverlayGraph[T]:
        """The members-only sibling of this view (zero-copy)."""
        return self._variant(False, None)

    def with_all_edges(self) -> RegionOverlayGraph[T]:
        """A sibling view that includes edges marked through RegionOverlay.mark_edge."""
        return self._variant(None, True)

    def filtered(self) -> RegionOverlayGraph[T]:
        """A sibling view that hides edges marked through RegionOverlay.mark_edge (the default)."""
        return self._variant(None, False)

    def to_acyclic_by_order(self, node_order: Mapping[Tx[T], int]) -> RegionOverlayGraph[T]:
        """
        An acyclic view of this graph, obtained by blacklisting back edges (edges whose source is ordered at or
        after their destination in ``node_order``). Replaces utils.graph.to_acyclic_graph without a copy.
        """
        back_edges = [(u, v) for u, v in self.edges if node_order[u] >= node_order[v]]
        return self.to_acyclic(back_edges)

    def to_acyclic(self, blacklisted_edges: Sequence[tuple[Tx[T], Tx[T]]]) -> RegionOverlayGraph[T]:
        """
        A new view with the given (view-level) edges additionally blacklisted; used to traverse the region as an
        acyclic graph without copying it.
        """
        return RegionOverlayGraph(
            self.overlay,
            full=self.full,
            include_marked=self.include_marked,
            blacklisted_edges=self.blacklisted_edges.union(blacklisted_edges),
        )

    def reverse_view(self) -> RegionOverlayGraph[T]:
        """The reversed view of this graph (zero-copy)."""
        g = RegionOverlayGraph(
            self.overlay,
            full=self.full,
            include_marked=self.include_marked,
            blacklisted_edges=frozenset({(v, u) for u, v in self.blacklisted_edges}),
        )
        # swap the adjacency mappings to reverse the graph
        g._succ, g._pred = g._pred, g._succ  # type: ignore
        # g._adj is synced with _succ
        return g

    def materialize(self) -> networkx.DiGraph[Tx[T]]:
        """An independent networkx.DiGraph copy of this view."""
        g: networkx.DiGraph[Tx[T]] = networkx.DiGraph()
        g.add_nodes_from(self._node_set())
        for u in self._node_set():
            for v, data in self._adj[u].items():
                g.add_edge(u, v, **data)
        return g

    #
    # queries with view-selection keyword arguments (methods only; subscripted degree views cannot take kwargs,
    # use .full_view / .member_view for those)
    #

    def edge_marked(self, u: Tx[T], v: Tx[T], mark_name: str | None = None) -> bool:
        if mark_name is not None:
            return (u, v) in self.overlay.edge_marks.get(mark_name, set())
        return any((u, v) in marks for marks in self.overlay.edge_marks.values())

    def successors(self, n: Tx[T], fullgraph: bool | None = None, all_edges: bool | None = None):
        g = self._variant(fullgraph, all_edges)
        if g is self:
            return super().successors(n)
        return g.successors(n)

    def predecessors(self, n: Tx[T], fullgraph: bool | None = None, all_edges: bool | None = None):
        g = self._variant(fullgraph, all_edges)
        if g is self:
            return super().predecessors(n)
        return g.predecessors(n)

    def has_edge(self, u: Tx[T], v: Tx[T], fullgraph: bool | None = None, all_edges: bool | None = None) -> bool:
        g = self._variant(fullgraph, all_edges)
        if g is self:
            return super().has_edge(u, v)
        return g.has_edge(u, v)

    #
    # overrides for inherited methods that would construct self.__class__() without arguments
    #

    # NOTE: this does not respect the intended semantics of as_view
    def copy(self, as_view: bool = False) -> networkx.DiGraph[Tx[T]]:
        return self.materialize()

    def subgraph(self, nodes) -> networkx.DiGraph[Tx[T]]:
        # Build only the induced subgraph (cost O(induced subgraph)) instead of materialize()+restrict (cost O(whole
        # region graph)): callers (e.g. quasi_topological_sort_nodes' SCC handling) want a small induced subgraph and
        # then mutate it. Returns an independent, mutable networkx.DiGraph with exactly the nodes/edges/data (and the
        # same node/edge iteration order) that self.materialize().subgraph(nodes) would have produced.
        if not isinstance(nodes, Iterable):
            raise TypeError("Please use the non-pathological versions of the NetworkX api")
        node_set = self._node_set()
        selset = {n for n in nodes if n in node_set}
        g: networkx.DiGraph[Tx[T]] = networkx.DiGraph()
        g.add_nodes_from(n for n in node_set if n in selset)
        for u in g:
            for v, data in self._adj[u].items():
                if v in selset:
                    g.add_edge(u, v, **data)
        return g

    # NOTE: this does not respect the intended semantics of as_view
    def to_directed(self, as_view: bool = False) -> networkx.DiGraph[Tx[T]]:
        return self.materialize()
