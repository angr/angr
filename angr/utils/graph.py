from __future__ import annotations

import logging
import sys
from collections import OrderedDict, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast

import networkx
import networkx.algorithms

from angr.rustylib import graph_utils as _rust_graph
from angr.utils.hashing import stable_hash

if TYPE_CHECKING:
    from angr.analyses.decompiler.region_overlay import RegionOverlayGraph

l = logging.getLogger(__name__)

# nodes without an idx sort after every idx-carrying node at the same address
_NO_IDX = sys.maxsize


def as_networkx(graph) -> networkx.DiGraph:
    """
    Return a plain networkx DiGraph for `graph`.

    The graph of a CFGModel is a SpillingCFG, which networkx algorithms cannot run on directly.
    We return a networkx graph unchanged.
    """
    to_networkx = getattr(graph, "to_networkx", None)
    return to_networkx() if to_networkx is not None else graph


def shallow_reverse[T](g: networkx.DiGraph[T]) -> networkx.DiGraph[T]:
    """
    Make a shallow copy of a directional graph and reverse the edges. This is a workaround to solve the issue that one
    cannot easily make a shallow reversed copy of a graph in NetworkX 2, since networkx.reverse(copy=False) now returns
    a GraphView, and GraphViews are always read-only.

    :param networkx.DiGraph g:  The graph to reverse.
    :return:                    A new networkx.DiGraph that has all nodes and all edges of the original graph, with
                                edges reversed.
    """

    new_g = networkx.DiGraph()

    new_g.add_nodes_from(g.nodes())
    for src, dst, data in g.edges(data=True):
        new_g.add_edge(dst, src, **data)

    return new_g


def inverted_idoms[T](
    graph: networkx.DiGraph[T], end_node: T | None = None
) -> tuple[networkx.DiGraph[T], dict[T, T] | None]:
    """
    Invert the given graph and generate the immediate dominator tree on the inverted graph. This is useful for
    computing post-dominators.

    :param graph:   The graph to invert and generate immediate dominator tree for.
    :return:        A tuple of the inverted graph and the immediate dominator tree.
    """

    inverted_graph: networkx.DiGraph = shallow_reverse(graph)
    end_nodes = {n for n in graph.nodes() if graph.out_degree(n) == 0} if end_node is None else {end_node}
    if end_nodes:
        if len(end_nodes) > 1:
            # make sure there is only one end node
            dummy_node = "DUMMY_NODE"
            for end_node2 in end_nodes:
                inverted_graph.add_edge(dummy_node, end_node2)
            endnode = dummy_node
        else:
            endnode = next(iter(end_nodes))  # pick the end node

        idoms = immediate_dominators(inverted_graph, endnode)
        idoms[endnode] = endnode
    else:
        idoms = None
    return inverted_graph, idoms


def dfs_preorder_nodes[T](graph: networkx.DiGraph[T], source: T) -> list[T]:
    """
    Nodes reachable from source in depth-first preorder, i.e., in the node order of networkx.dfs_tree(graph, source),
    without building the tree.
    """

    visited = {source}
    order = [source]
    stack = [graph.successors(source)]
    while stack:
        for child in stack[-1]:
            if child not in visited:
                visited.add(child)
                order.append(child)
                stack.append(graph.successors(child))
                break
        else:
            stack.pop()
    return order


def to_acyclic_graph[T](
    graph: networkx.DiGraph[T], node_order: dict[T, int] | None = None, loop_heads: list[T] | None = None
) -> networkx.DiGraph[T]:
    """
    Convert a given DiGraph into an acyclic graph.

    :param graph:           The graph to convert.
    :param ordered_nodes:   A list of nodes sorted in a topological order.
    :param loop_heads:      A list of known loop head nodes.
    :return:                The converted acyclic graph.
    """

    if node_order is None:
        # take the quasi-topological order of the graph
        ordered_nodes = GraphUtils.quasi_topological_sort_nodes(graph, loop_heads=loop_heads)
        node_order = {n: i for i, n in enumerate(ordered_nodes)}

    # add each node and its edge into the graph
    edges_to_remove = []
    for src, dst in graph.edges():
        src_order = node_order[src]
        dst_order = node_order[dst]
        if src_order >= dst_order:
            # this is a back edge, we need to remove it
            edges_to_remove.append((src, dst))

    acyclic_graph = graph.copy()
    acyclic_graph.remove_edges_from(edges_to_remove)
    return acyclic_graph


def dfs_back_edges[T](
    graph: networkx.DiGraph[T],
    start_node: T,
    *,
    visit_all_nodes: bool = False,
    visited: set[T] | None = None,
    finished: set[T] | None = None,
) -> Iterator[tuple[T, T]]:
    """
    Perform an iterative DFS traversal of the graph, returning back edges.

    :param graph:       The graph to traverse.
    :param start_node:  The node where to start the traversal.
    :returns:           An iterator of 'backward' edges.
    """
    if start_node not in graph:
        return  # Ensures that the start node is in the graph
    if visited is None and finished is None:
        try:
            edges = _rust_graph.dfs_back_edges(graph._succ, start_node, visit_all_nodes)
        except (TypeError, OverflowError):
            # we fall back to the Python implementation for nodes without integer sort keys
            edges = None
        if edges is not None:
            yield from edges
            return
    yield from _dfs_back_edges_py(
        graph, start_node, visit_all_nodes=visit_all_nodes, visited=visited, finished=finished
    )


def _dfs_back_edges_py[T](
    graph: networkx.DiGraph[T],
    start_node: T,
    *,
    visit_all_nodes: bool = False,
    visited: set[T] | None = None,
    finished: set[T] | None = None,
) -> Iterator[tuple[T, T]]:
    """
    The Python implementation of `dfs_back_edges`.
    """
    if start_node not in graph:
        return

    visited = set() if visited is None else visited  # Tracks visited nodes
    # Tracks nodes whose descendants are fully explored. Shared across restarts: an edge into a node finished by an
    # earlier traversal is not a back edge
    finished = set() if finished is None else finished
    stack = [(start_node, iter(sorted(graph[start_node], key=GraphUtils.sort_node)))]

    while stack:
        node, children = stack[-1]
        visited.add(node)

        try:
            child = next(children)
            if child in visited:
                if child not in finished:
                    yield node, child  # Found a back edge
            elif child not in finished:  # Check if the child has not been finished
                stack.append((child, iter(sorted(graph[child], key=GraphUtils.sort_node))))
        except StopIteration:
            stack.pop()  # Done with this node's children
            finished.add(node)  # Mark this node as finished

    if visit_all_nodes:
        while len(visited) < len(graph):
            # If we need to visit all nodes, we can start from unvisited nodes
            node = min(set(graph) - visited, key=GraphUtils.sort_node)
            yield from _dfs_back_edges_py(graph, node, visited=visited, finished=finished)


def immediate_dominators[T](graph: networkx.DiGraph[T], start: T) -> dict[T, T]:
    """
    The Rust port of `networkx.immediate_dominators`.

    The returned dict has the same keys in the same order as the dict that networkx returns.
    """
    if start not in graph:
        raise networkx.NetworkXError("start is not in G")
    return _rust_graph.immediate_dominators(graph._succ, start)


def subgraph_between_nodes[T](
    graph: networkx.DiGraph[T], source: T, frontier: Iterable[T], include_frontier: bool = False
) -> networkx.DiGraph[T]:
    """
    For a directed graph, return a subgraph that includes all nodes going from a source node to a target node.

    :param networkx.DiGraph graph:  The directed graph.
    :param source:                  The source node.
    :param list frontier:           A collection of target nodes.
    :param bool include_frontier:   Should nodes in frontier be included in the subgraph.
    :return:                        A subgraph.
    :rtype:                         networkx.DiGraph
    """

    frontier = set(frontier)

    if source not in graph or any(node not in graph for node in frontier):
        raise KeyError("Source node or frontier nodes are not in the source graph.")

    # Precompute, with a single reverse multi-source traversal, the set of nodes that can reach any frontier node.
    # Not expanding the predecessors of the source is exactly equivalent to removing every incoming edge of the
    # source before the search, which is what this function used to do on a full copy of the graph.
    reaches_frontier = set(frontier)
    reverse_queue = deque(frontier)
    while reverse_queue:
        node = reverse_queue.popleft()
        if node == source:
            continue
        for pred in graph.predecessors(node):
            if pred not in reaches_frontier:
                reaches_frontier.add(pred)
                reverse_queue.append(pred)

    g0 = networkx.DiGraph()

    # BFS on graph and add new nodes to g0
    queue = deque([source])
    traversed = set()

    while queue:
        node = queue.popleft()
        traversed.add(node)

        for _, succ, data in graph.out_edges(node, data=True):
            if succ == source or g0.has_edge(node, succ):
                continue

            g0.add_edge(node, succ, **data)
            if succ in traversed or succ in frontier:
                continue
            if succ in reaches_frontier:
                queue.append(succ)

    # recursively remove all nodes that have less than two neighbors, using a degree worklist instead of rescanning
    # the whole graph after every removal
    def _removable(n) -> bool:
        return n not in frontier and n is not source and (g0.out_degree[n] == 0 or g0.in_degree[n] == 0)

    to_remove = deque(n for n in g0 if _removable(n))
    queued = set(to_remove)
    while to_remove:
        node = to_remove.popleft()
        queued.discard(node)
        if node not in g0 or not _removable(node):
            continue
        neighbors = [*g0.predecessors(node), *g0.successors(node)]
        g0.remove_node(node)
        for neighbor in neighbors:
            if neighbor in g0 and neighbor not in queued and _removable(neighbor):
                queued.add(neighbor)
                to_remove.append(neighbor)

    if not include_frontier:
        # remove the frontier nodes
        g0.remove_nodes_from(frontier)

    return g0


def dominates[T](idom: dict[T, T], dominator_node: T, node: T) -> bool:
    n = node
    while n:
        if n == dominator_node:
            return True
        n = idom[n] if n in idom and n != idom[n] else None
    return False


def compute_dominance_intervals[T](idom: dict[T, T], head: T) -> dict[T, tuple[int, int]]:
    """
    Compute entry/exit (Euler tour) intervals over the dominator tree described by ``idom``, so that dominance
    queries answer in O(1) via dominates_by_intervals() instead of dominates()'s O(tree depth) chain walk.
    Only nodes present in ``idom`` (i.e., reachable from the head) get an interval.
    """
    children: dict[T, list[T]] = {}
    for n, d in idom.items():
        if n != d:
            children.setdefault(d, []).append(n)
    intervals: dict[T, tuple[int, int]] = {}
    entry: dict[T, int] = {}
    time = 0
    stack: list[tuple[T, bool]] = [(head, False)]
    while stack:
        node, exiting = stack.pop()
        if exiting:
            intervals[node] = (entry[node], time)
            time += 1
            continue
        if node in entry:
            continue
        entry[node] = time
        time += 1
        stack.append((node, True))
        for child in children.get(node, ()):
            stack.append((child, False))
    return intervals


def dominates_by_intervals[T](intervals: dict[T, tuple[int, int]], dominator_node: T, node: T) -> bool:
    """
    O(1) equivalent of dominates() over intervals from compute_dominance_intervals(). Node objects must be
    truthy (all AIL and structurer nodes are), which is the only case where dominates() behaves differently.
    """
    if dominator_node == node:
        return True
    a = intervals.get(dominator_node)
    b = intervals.get(node)
    if a is None or b is None:
        return False
    return a[0] <= b[0] and b[1] <= a[1]


#
# Dominance frontier
#


def compute_dominance_frontier[T](graph: networkx.DiGraph[T], domtree: networkx.DiGraph[T]) -> dict[T, set[T]]:
    """
    Compute a dominance frontier based on the given post-dominator tree.

    This implementation is based on figure 2 of paper An Efficient Method of Computing Static Single Assignment
    Form by Ron Cytron, etc.

    :param graph:   The graph where we want to compute the dominance frontier.
    :param domtree: The dominator tree
    :returns:       A dict of dominance frontier
    """

    df = {}

    # Perform a post-order search on the dominator tree
    for x in networkx.dfs_postorder_nodes(domtree):
        if x not in graph:
            # Skip nodes that are not in the graph
            continue

        df[x] = set()

        # local set
        for y in graph.successors(x):
            if x not in domtree.predecessors(y):
                df[x].add(y)

        # up set
        if x is None:
            continue

        for z in domtree.successors(x):
            if z is x:
                continue
            if z not in df:
                continue
            for y in df[z]:
                if x not in list(domtree.predecessors(y)):
                    df[x].add(y)

    return df


#
# Dominators and post-dominators
#


class TemporaryNode:
    """
    A temporary node.

    Used as the start node and end node in post-dominator tree generation. Also used in some test cases.
    """

    __slots__ = ["_label"]

    def __init__(self, label):
        self._label = label

    def __repr__(self):
        return f"TN[{self._label}]"

    def __eq__(self, other):
        return bool(isinstance(other, TemporaryNode) and other._label == self._label)

    def __hash__(self):
        return stable_hash(("TemporaryNode", self._label))


class ContainerNode[T]:
    """
    A container node.

    Only used in dominator tree generation. We did this so we can set the index property without modifying the
    original object.
    """

    __slots__ = ["_obj", "index"]

    def __init__(self, obj: T):
        self._obj = obj
        self.index: int | None = None

    @property
    def obj(self) -> T:
        return self._obj

    def __eq__(self, other: object):
        if isinstance(other, ContainerNode):
            return self._obj is other._obj
        return False

    def __hash__(self):
        # __eq__ compares the wrapped object by identity, so collisions are harmless; what matters is that the
        # value is the same in every process. builtin hash() over a str is PYTHONHASHSEED-randomised, which made
        # dominator-tree node order -- and through it Phoenix's refinement decisions -- depend on the seed.
        return stable_hash(("CN", hash(self._obj)))

    def __repr__(self):
        return f"CN[{self._obj!r}]"


class Dominators[T]:
    """
    Describes dominators in a graph.
    """

    dom: networkx.DiGraph[T]

    def __init__(self, graph: networkx.DiGraph[T], entry_node: T, successors_func=None, reverse=False):
        self._l = logging.getLogger("utils.graph.dominators")
        self._graph_successors_func = successors_func

        self._reverse = reverse  # Set it to True to generate a post-dominator tree.

        # Temporary variables
        self._ancestor: list[ContainerNode | None] | None = None
        self._semi: list[ContainerNode] | None = None
        self._label = None

        # Output
        self.dom = None  # type: ignore # this is guaranteed to be not null after the __init__ returns
        self.prepared_graph = None

        self._construct(graph, entry_node)

    def _graph_successors(self, graph, node):
        """
        Return the successors of a node in the graph.
        This method can be overridden in case there are special requirements with the graph and the successors. For
        example, when we are dealing with a control flow graph, we may not want to get the FakeRet successors.

        :param graph: The graph.
        :param node:  The node of which we want to get the successors.
        :return:      An iterator of successors.
        :rtype:       iter
        """

        if self._graph_successors_func is not None:
            return self._graph_successors_func(graph, node)

        return graph.successors(node)

    def _construct(self, graph, entry_node):
        """
        Find post-dominators for each node in the graph.

        This implementation is based on paper A Fast Algorithm for Finding Dominators in a Flow Graph by Thomas
        Lengauer and Robert E. Tarjan from Stanford University, ACM Transactions on Programming Languages and Systems,
        Vol. 1, No. 1, July 1979
        """

        # Step 1

        _prepared_graph, vertices, parent = self._prepare_graph(graph, entry_node)
        # vertices is a list of ContainerNode instances
        # parent is a dict storing the mapping from ContainerNode to ContainerNode
        # Each node in prepared_graph is a ContainerNode instance

        assert self._semi is not None

        bucket: dict[int, set[ContainerNode]] = defaultdict(set)
        dom: list[ContainerNode | None] = [None] * (len(vertices))
        self._ancestor = [None] * (len(vertices) + 1)  # type: ignore

        for i in range(len(vertices) - 1, 0, -1):
            w = vertices[i]

            # Step 2
            if w not in parent:
                # It's one of the start nodes
                continue

            predecessors = _prepared_graph.predecessors(w)
            for v in predecessors:
                u = self._pd_eval(v)
                if self._semi[u.index].index < self._semi[w.index].index:
                    self._semi[w.index] = self._semi[u.index]

            bucket[vertices[self._semi[w.index].index].index].add(w)

            self._pd_link(parent[w], w)

            # Step 3
            for v in bucket[parent[w].index]:
                u = self._pd_eval(v)
                assert u.index is not None and v.index is not None
                if self._semi[u.index].index < self._semi[v.index].index:
                    dom[v.index] = u
                else:
                    dom[v.index] = parent[w]

            bucket[parent[w].index].clear()

        for i in range(1, len(vertices)):
            w = vertices[i]
            if w not in parent:
                continue
            if dom[w.index].index != vertices[self._semi[w.index].index].index:
                dom[w.index] = dom[dom[w.index].index]

        self.dom = networkx.DiGraph()  # The post-dom tree described in a directional graph
        for i in range(1, len(vertices)):
            if dom[i] is not None and vertices[i] is not None:
                self.dom.add_edge(dom[i].obj, vertices[i].obj)  # type: ignore

        # Output
        self.prepared_graph = _prepared_graph

    def _prepare_graph(self, graph, entry):
        # We want to reverse the graph, and label each node according to its order in a DFS
        new_graph = networkx.DiGraph()

        n = entry

        queue = [n]
        start_node = TemporaryNode("start_node")
        # Put the start_node into a Container as well
        start_node = ContainerNode(start_node)
        # Create the end_node, too
        end_node = ContainerNode(TemporaryNode("end_node"))

        container_nodes = {}

        traversed_nodes = set()
        endnode_encountered = False
        while queue:
            node = queue.pop()

            successors = list(self._graph_successors(graph, node))

            # Put it into a container
            if node in container_nodes:
                container_node = container_nodes[node]
            else:
                container_node = ContainerNode(node)
                container_nodes[node] = container_node

            traversed_nodes.add(container_node)

            if len(successors) == 0:
                # Note that this condition may never be satisfied if there is no real "end node" in the graph: the graph
                # may end with a loop.
                if self._reverse:
                    # Add an edge between the start node and this node
                    endnode_encountered = True
                    new_graph.add_edge(start_node, container_node)
                else:
                    # Add an edge between our this node and end node
                    endnode_encountered = True
                    new_graph.add_edge(container_node, end_node)

            for s in successors:
                if s in container_nodes:
                    container_s = container_nodes[s]
                else:
                    container_s = ContainerNode(s)
                    container_nodes[s] = container_s
                if self._reverse:
                    new_graph.add_edge(container_s, container_node)  # Reversed
                else:
                    new_graph.add_edge(container_node, container_s)  # Reversed
                if container_s not in traversed_nodes:
                    queue.append(s)

        if not endnode_encountered:
            # the graph is a circle with no end node. we run it with DFS to identify an end node
            nn = next((nn for nn in networkx.dfs_postorder_nodes(graph) if nn in container_nodes), None)
            if nn is not None:
                if self._reverse:
                    new_graph.add_edge(start_node, container_nodes[nn])
                else:
                    new_graph.add_edge(container_nodes[nn], end_node)
            else:
                # the graph must be empty - totally unexpected!
                raise RuntimeError("Cannot find any end node candidates in the graph. Is the graph empty?")

        if self._reverse:
            # Add the end node
            new_graph.add_edge(container_nodes[n], end_node)
        else:
            # Add the start node
            new_graph.add_edge(start_node, container_nodes[n])

        all_nodes_count = new_graph.number_of_nodes()
        self._l.debug("There should be %d nodes in all", all_nodes_count)
        counter = 0
        vertices: list[Any] = [ContainerNode("placeholder")]
        scanned_nodes = set()
        parent = {}
        while True:
            # DFS from the current start node
            stack = [start_node]
            while len(stack) > 0:
                node = stack.pop()
                if node in scanned_nodes:
                    continue
                counter += 1

                # Mark it as scanned
                scanned_nodes.add(node)

                # Put the container node into vertices list
                vertices.append(node)

                # Put each successors into the stack
                successors = new_graph.successors(node)

                # Set the index property of it
                node.index = counter

                for s in successors:
                    if s not in scanned_nodes:
                        stack.append(s)
                        parent[s] = node

            if counter >= all_nodes_count:
                break

            self._l.debug(
                "%d nodes are left out during the DFS. They must formed a cycle themselves.", all_nodes_count - counter
            )
            # Find those nodes
            leftovers = [s for s in traversed_nodes if s not in scanned_nodes]
            new_graph.add_edge(start_node, leftovers[0])
            # We have to start over...
            counter = 0
            parent = {}
            scanned_nodes = set()
            vertices = [ContainerNode("placeholder")]

        self._semi = vertices[::]
        self._label = vertices[::]

        return new_graph, vertices, parent

    def _pd_link(self, v, w):
        assert self._ancestor is not None
        self._ancestor[w.index] = v

    def _pd_eval(self, v):
        assert self._ancestor is not None
        assert self._semi is not None
        assert self._label is not None

        if self._ancestor[v.index] is None:
            return v

        # pd_compress without recursion
        queue = []
        current = v
        ancestor = self._ancestor[current.index]
        greater_ancestor = self._ancestor[ancestor.index]
        while greater_ancestor is not None:
            queue.append(current)
            current, ancestor = ancestor, greater_ancestor
            greater_ancestor = self._ancestor[ancestor.index]

        for vv in reversed(queue):
            if (
                self._semi[self._label[self._ancestor[vv.index].index].index].index
                < self._semi[self._label[vv.index].index].index
            ):
                self._label[vv.index] = self._label[self._ancestor[vv.index].index]
            self._ancestor[vv.index] = self._ancestor[self._ancestor[vv.index].index]

        return self._label[v.index]

    def _pd_compress(self, v):
        assert self._ancestor is not None
        assert self._semi is not None
        assert self._label is not None

        if self._ancestor[self._ancestor[v.index].index] is not None:
            self._pd_compress(self._ancestor[v.index])
            if (
                self._semi[self._label[self._ancestor[v.index].index].index].index
                < self._semi[self._label[v.index].index].index
            ):
                self._label[v.index] = self._label[self._ancestor[v.index].index]
            self._ancestor[v.index] = self._ancestor[self._ancestor[v.index].index]


class PostDominators[T](Dominators[T]):
    """
    Describe post-dominators in a graph.
    """

    def __init__(self, graph: networkx.DiGraph[T], entry_node: T, successors_func=None):
        super().__init__(graph, entry_node, successors_func=successors_func, reverse=True)

    @property
    def post_dom(self) -> networkx.DiGraph[T]:
        return self.dom


class SCCPlaceholder:
    """
    Describes a placeholder for strongly-connected-components in a graph.
    """

    __slots__ = (
        "addr",
        "scc_id",
    )

    def __init__(self, scc_id, addr):
        self.scc_id = scc_id
        self.addr = addr

    def __eq__(self, other):
        return isinstance(other, SCCPlaceholder) and other.scc_id == self.scc_id and other.addr == self.addr

    def __hash__(self):
        return stable_hash(("scc_placeholder", self.scc_id))

    def __repr__(self):
        return f"SCCPlaceholder({self.scc_id}, addr={self.addr:#x})"


class GraphUtils:
    """
    A helper class with some static methods and algorithms implemented, that in fact, might take more than just normal
    CFGs.
    """

    @staticmethod
    def find_merge_points(function_addr, function_endpoints, graph):  # pylint:disable=unused-argument
        """
        Given a local transition graph of a function, find all merge points inside, and then perform a
        quasi-topological sort of those merge points.

        A merge point might be one of the following cases:
        - two or more paths come together, and ends at the same address.
        - end of the current function

        :param int function_addr: Address of the function.
        :param list function_endpoints: Endpoints of the function. They typically come from Function.endpoints.
        :param networkx.DiGraph graph: A local transition graph of a function. Normally it comes from Function.graph.
        :return: A list of ordered addresses of merge points.
        :rtype: list
        """

        merge_points = set()

        for node in graph.nodes():
            if graph.in_degree(node) > 1:
                merge_points.add(node)

        ordered_merge_points = GraphUtils.quasi_topological_sort_nodes(graph, nodes=list(merge_points))

        return [n.addr for n in ordered_merge_points]

    @staticmethod
    def find_widening_points(function_addr, function_endpoints, graph):  # pylint: disable=unused-argument
        """
        Given a local transition graph of a function, find all widening points inside.

        Correctly choosing widening points is very important in order to not lose too much information during static
        analysis. We mainly consider merge points that has at least one loop back edges coming in as widening points.

        :param int function_addr: Address of the function.
        :param list function_endpoints: Endpoints of the function, typically coming from Function.endpoints.
        :param networkx.DiGraph graph: A local transition graph of a function, normally Function.graph.
        :return: A list of addresses of widening points.
        :rtype: list
        """

        sccs = networkx.strongly_connected_components(graph)

        widening_addrs = set()

        for scc in sccs:
            if len(scc) == 1:
                node = next(iter(scc))
                if graph.has_edge(node, node):
                    # self loop
                    widening_addrs.add(node.addr)
            else:
                for n in scc:
                    predecessors = graph.predecessors(n)
                    if any(p not in scc for p in predecessors):
                        widening_addrs.add(n.addr)
                        break

        return list(widening_addrs)

    @staticmethod
    def dfs_postorder_nodes_deterministic[T](graph: networkx.DiGraph[T], source: T) -> Iterator[T]:
        if source in graph:
            try:
                return iter(_rust_graph.dfs_postorder_nodes_deterministic(graph._succ, [source]))
            except (TypeError, OverflowError):
                # we fall back to the Python implementation for nodes without integer sort keys
                pass
        return GraphUtils._dfs_postorder_nodes_deterministic_py(graph, source)

    @staticmethod
    def _dfs_postorder_nodes_deterministic_py[T](graph: networkx.DiGraph[T], source: T) -> Iterator[T]:
        visited = set()
        stack: list[tuple[Any, bool]] = [(source, True)]  # NodeType, is_pre_visit
        while stack:
            node, pre_visit = stack.pop()
            if pre_visit and node not in visited:
                visited.add(node)
                stack.append((node, False))
                for succ in sorted(graph.successors(node), key=GraphUtils.sort_node):
                    if succ not in visited:
                        stack.append((succ, True))
            elif not pre_visit:
                yield node

    @staticmethod
    def dfs_postorder_nodes_deterministic_multi[T](graph: networkx.DiGraph[T], sources: Iterable[T]) -> Iterator[T]:
        """
        Deterministic post-order DFS covering multiple source nodes with a single shared ``visited`` set. Equivalent to
        ``dfs_postorder_nodes_deterministic`` over a synthetic super-source connected to every node in ``sources``
        (sources are traversed in ``_sort_node`` order), but without mutating the graph -- so it works directly on a
        zero-copy overlay view. Use it for multi-entry acyclic graphs.
        """
        sources = list(sources)
        if all(s in graph for s in sources):
            try:
                return iter(_rust_graph.dfs_postorder_nodes_deterministic(graph._succ, sources))
            except (TypeError, OverflowError):
                pass
        return GraphUtils._dfs_postorder_nodes_deterministic_multi_py(graph, sources)

    @staticmethod
    def _dfs_postorder_nodes_deterministic_multi_py[T](graph: networkx.DiGraph[T], sources: Iterable[T]) -> Iterator[T]:
        visited: set = set()
        # seeding the stack with the sources in ascending _sort_node order makes the LIFO stack pop them largest-first,
        # exactly as a synthetic super-source's sorted successors would have been expanded.
        stack: list[tuple[Any, bool]] = [(s, True) for s in sorted(sources, key=GraphUtils.sort_node)]
        while stack:
            node, pre_visit = stack.pop()
            if pre_visit and node not in visited:
                visited.add(node)
                stack.append((node, False))
                for succ in sorted(graph.successors(node), key=GraphUtils.sort_node):
                    if succ not in visited:
                        stack.append((succ, True))
            elif not pre_visit:
                yield node

    @staticmethod
    def reverse_post_order_sort_nodes(graph, nodes=None):
        """
        Sort a given set of nodes in reverse post ordering.

        :param networkx.DiGraph graph: A local transition graph of a function.
        :param iterable nodes: A collection of nodes to sort.
        :return: A list of sorted nodes.
        :rtype: list
        """

        # keying on the node instead of node.addr keeps address-tied nodes (duplicated blocks) apart
        post_order = list(GraphUtils.dfs_postorder_nodes_deterministic_multi(graph, graph.nodes()))

        if nodes is None:
            return reversed(post_order)

        node_to_index = {n: i for (i, n) in enumerate(post_order)}
        return sorted(nodes, key=lambda n: node_to_index[n], reverse=True)

    @staticmethod
    def sort_node(node) -> tuple[int, int, int, str]:
        """
        A sorter to make a deterministic order of nodes. The key is a total order: nodes sharing an address (duplicated
        blocks) are separated by their idx instead of falling back on insertion order.
        """
        try:
            addr = node.addr
        except (AttributeError, TypeError):
            # no addr at all, or a RegionOverlay with no head
            addr = None
        if isinstance(addr, int):
            idx = getattr(node, "idx", None)
            # the type name separates an AIL block from the structured node that replaced it: they share an address
            # and, both being idx-less, would otherwise tie
            return 0, addr, idx if isinstance(idx, int) else _NO_IDX, type(node).__name__
        if isinstance(node, int):
            return 0, node, _NO_IDX, ""
        if isinstance(node, str):
            return 1, 0, 0, node
        # nothing to order on; sorting is stable, so these keep their existing relative order
        return 2, 0, 0, type(node).__name__

    @staticmethod
    def sort_edge(edge):
        """
        A sorter to make a deterministic order of edges.
        """
        _src, _dst = edge
        src_addr, dst_addr = 0, 0
        if hasattr(_src, "addr"):
            src_addr = _src.addr
        elif isinstance(_src, int):
            src_addr = _src

        if hasattr(_dst, "addr"):
            dst_addr = _dst.addr
        elif isinstance(_dst, int):
            dst_addr = _dst

        return src_addr + dst_addr

    @staticmethod
    def quasi_topological_sort_nodes[T](
        graph: networkx.DiGraph[T],
        nodes: list[T] | None = None,
        loop_heads: list[T] | None = None,
        panic_mode_threshold: int = 3000,
        scc_membership: dict[T, int] | None = None,
    ) -> list[T]:
        """
        Sort a given set of nodes from a graph based on the following rules:

        # - if A -> B and not B -> A, then we have A < B
        # - if A -> B and B -> A, then the ordering is undefined

        Following the above rules gives us a quasi-topological sorting of nodes in the graph. It also works for cyclic
        graphs.

        :param graph:       A local transition graph of the function.
        :param nodes:       A list of nodes to sort. None if you want to sort all nodes inside the graph.
        :param loop_heads:  A list of nodes that should be treated loop heads.
        :param panic_mode_threshold: Threshold of nodes in an SCC to begin aggressively removing edges.
        :param scc_membership: A dict that we fill with the index of the non-trivial strongly connected component
                            of each node.
        :return:            A list of ordered nodes.
        """

        # fast path for single node graphs
        number_of_nodes = graph.number_of_nodes()
        if number_of_nodes == 0:
            return []
        if number_of_nodes == 1:
            if nodes is None:
                return list(graph.nodes)
            return [n for n in graph.nodes() if n in nodes]

        try:
            ordered_nodes, membership = _rust_graph.quasi_topological_sort_nodes(
                graph._succ, loop_heads, panic_mode_threshold, scc_membership is not None
            )
        except (TypeError, OverflowError):
            # we fall back to the Python implementation for nodes without integer addresses
            return GraphUtils._quasi_topological_sort_nodes_py(
                graph, nodes, loop_heads, panic_mode_threshold, scc_membership
            )
        if scc_membership is not None and membership is not None:
            scc_membership.update(membership)
        if nodes is None:
            return ordered_nodes
        node_set = set(nodes)
        return [n for n in ordered_nodes if n in node_set]

    @staticmethod
    def quasi_topological_sort_successors(
        successors: Mapping[int, Sequence[int]], panic_mode_threshold: int = 3000
    ) -> list[int]:
        """
        `quasi_topological_sort_nodes` for a graph that is given as the successors of each node.
        """

        if len(successors) <= 1:
            return list(successors)
        try:
            ordered_nodes, _ = _rust_graph.quasi_topological_sort_nodes(successors, None, panic_mode_threshold, False)
        except (TypeError, OverflowError):
            graph: networkx.DiGraph[int] = networkx.DiGraph(successors)
            return GraphUtils._quasi_topological_sort_nodes_py(graph, None, None, panic_mode_threshold, None)
        return ordered_nodes

    @staticmethod
    def _quasi_topological_sort_nodes_py[T](
        graph: networkx.DiGraph[T],
        nodes: list[T] | None = None,
        loop_heads: list[T] | None = None,
        panic_mode_threshold: int = 3000,
        scc_membership: dict[T, int] | None = None,
    ) -> list[T]:
        """
        The Python implementation of `quasi_topological_sort_nodes`.
        """

        # fast path for single node graphs
        number_of_nodes = graph.number_of_nodes()
        if number_of_nodes == 0:
            return []
        if number_of_nodes == 1:
            if nodes is None:
                return list(graph.nodes)
            return [n for n in graph.nodes() if n in nodes]

        # make a copy to the graph since we are gonna modify it
        graph_copy = networkx.DiGraph()

        # find all strongly connected components in the graph
        sccs = sorted(
            (scc for scc in networkx.strongly_connected_components(graph) if len(scc) > 1),
            key=lambda x: (len(x), min(node.addr if hasattr(node, "addr") else node for node in x)),
        )
        comp_indices = {}
        for i, scc in enumerate(sccs):
            scc_addr = min(node.addr if hasattr(node, "addr") else node for node in scc)
            for node in scc:
                if node not in comp_indices:
                    comp_indices[node] = (i, scc_addr)
                if scc_membership is not None:
                    scc_membership[node] = i

        # collapse all strongly connected components
        for src, dst in sorted(graph.edges(), key=GraphUtils.sort_edge):
            scc_index, scc_addr = comp_indices.get(src, (None, None))
            if scc_index is not None:
                src = SCCPlaceholder(scc_index, scc_addr)
            scc_index, scc_addr = comp_indices.get(dst, (None, None))
            if scc_index is not None:
                dst = SCCPlaceholder(scc_index, scc_addr)

            if isinstance(src, SCCPlaceholder) and isinstance(dst, SCCPlaceholder) and src == dst:
                if src not in graph_copy:
                    graph_copy.add_node(src)
                continue
            if src == dst:
                if src not in graph_copy:
                    graph_copy.add_node(src)
                continue

            graph_copy.add_edge(src, dst)

        # add loners
        out_degree_zero_nodes = [node for (node, degree) in graph.out_degree() if degree == 0]  # type: ignore
        for node in out_degree_zero_nodes:
            if graph.in_degree(node) == 0:
                graph_copy.add_node(node)

        class NodeWithAddr:
            """
            Temporary node class.
            """

            def __init__(self, addr: int):
                self.addr = addr

        # topological sort on acyclic graph `graph_copy`
        heads = [nn for nn in graph_copy if graph_copy.in_degree[nn] == 0]
        if len(heads) > 1:
            head = NodeWithAddr(-1)
            for real_head in heads:
                graph_copy.add_edge(head, real_head)
        else:
            assert heads
            head = heads[0]
        tmp_nodes = reversed(list(GraphUtils._dfs_postorder_nodes_deterministic_py(graph_copy, head)))
        ordered_nodes = []
        for n in tmp_nodes:
            if isinstance(n, NodeWithAddr):
                continue
            if isinstance(n, SCCPlaceholder):
                GraphUtils._append_scc(
                    graph,
                    ordered_nodes,
                    sccs[n.scc_id],
                    loop_head_candidates=loop_heads,
                    panic_mode_threshold=panic_mode_threshold,
                )
            else:
                ordered_nodes.append(n)

        if nodes is None:
            return ordered_nodes
        return [n for n in ordered_nodes if n in set(nodes)]

    @staticmethod
    def _append_scc(
        graph: networkx.DiGraph,
        ordered_nodes: list,
        scc: set,
        loop_head_candidates: list | None = None,
        panic_mode_threshold: int = 3000,
    ) -> None:
        """
        Append all nodes from a strongly connected component to a list of ordered nodes and ensure the topological
        order.

        :param graph: The graph where all nodes belong to.
        :param ordered_nodes:     Ordered nodes.
        :param scc:           A set of nodes that forms a strongly connected component in the graph.
        :param panic_mode_threshold: Threshold of nodes in an SCC to begin aggressively removing edges.
        """

        loop_head = None

        if loop_head_candidates is not None:
            # find the first node that appears in loop_heads
            loop_head_candidates_set = set(loop_head_candidates)
            for n in scc:
                if n in loop_head_candidates_set:
                    loop_head = n
                    break

        if loop_head is None:
            for parent_node in reversed(ordered_nodes):
                # find all successors to this node
                succs = set(graph.successors(parent_node))
                scc_succs = scc.intersection(succs)
                if len(scc_succs) == 1:
                    loop_head = next(iter(scc_succs))
                    break
                if len(scc_succs) > 1:
                    # calculate the distance between each pair of nodes within scc_succs, pick the one with the
                    # shortest total distance
                    sorted_scc_succs = sorted(scc_succs, key=GraphUtils.sort_node)
                    scc_node_distance = defaultdict(int)
                    for scc_succ in sorted_scc_succs:
                        for other_node in sorted_scc_succs:
                            if other_node is scc_succ:
                                continue
                            scc_node_distance[scc_succ] += networkx.algorithms.shortest_path_length(
                                graph, scc_succ, other_node
                            )
                    distance_to_node = {v: k for k, v in scc_node_distance.items()}
                    lowest_distance = min(distance_to_node)
                    loop_head = distance_to_node[lowest_distance]
                    break

        if loop_head is None:
            # pick the first one
            loop_head = min(scc, key=GraphUtils.sort_node)

        subgraph: networkx.DiGraph = graph.subgraph(scc).copy()  # type: ignore
        for src, _ in list(subgraph.in_edges(loop_head)):
            subgraph.remove_edge(src, loop_head)

        # panic mode: if the strongly connected component has too many edges (imagine an almost complete graph), it
        # will take too long to converge if we only remove one node out of the component each time. we introduce a
        # panic mode that will aggressively remove edges

        if len(subgraph) > panic_mode_threshold and len(subgraph.edges) > len(subgraph) * 1.4:
            for n0, n1 in sorted(_dfs_back_edges_py(subgraph, loop_head), key=GraphUtils.sort_edge):
                subgraph.remove_edge(n0, n1)
                if len(subgraph.edges) <= len(subgraph) * 1.4:
                    break

        ordered_nodes.extend(GraphUtils._quasi_topological_sort_nodes_py(subgraph))

    @staticmethod
    def loop_nesting_forest(graph: networkx.DiGraph, start_node) -> OrderedDict[Any, networkx.DiGraph]:
        """
        Generates the loop-nesting forest for the provided directional graph. This is *not* the algorithm proposed by
        Ramalingam.

        :param graph:       the graph to generate the loop-nesting forest for.
        :param start_node:  the node to start traversing the graph from.
        :return:            An ordered dict of loop heads to their corresponding loop nodes.
        """

        # TODO: Should we replace this function using dfs_back_edges()?

        loop_head_to_loop_nodes = OrderedDict()

        graph_copy = networkx.DiGraph(graph)

        while True:
            cycles_iter = networkx.simple_cycles(graph_copy)
            try:
                cycle = next(cycles_iter)
            except StopIteration:
                break

            loop_backedge = (None, None)

            for n in networkx.dfs_preorder_nodes(graph_copy, source=start_node):
                if n in cycle:
                    idx = cycle.index(n)
                    loop_backedge = (cycle[-1], cycle[idx]) if idx == 0 else (cycle[idx - 1], cycle[idx])
                    break

            loop_head = loop_backedge[1]
            loop_head_to_loop_nodes[loop_head] = networkx.DiGraph(graph_copy.subgraph(cycle))

            graph_copy.remove_edge(*loop_backedge)

        return loop_head_to_loop_nodes


class LinkedListNode[T]:
    """
    A node in a linked list.
    """

    __slots__ = ("next", "prev", "v")

    def __init__(self, v: T):
        self.v: T = v
        self.next: LinkedListNode[T] | None = None
        self.prev: LinkedListNode[T] | None = None

    def __repr__(self):
        return f"LLNode({self.v!r})"


class DirectedGraphHelper[T]:
    """
    A helper class for accelerating some graph algorithms on directed graphs.

    _node_order keeps a dictionary of nodes and their order in a quasi-topological sort of the region full graph
    (graph_with_successors). _generate_node_order() initializes this dictionary. we then update this dictionary when
    new nodes are created.

    We do not populate _node_order when working on acyclic graphs because it's not used for acyclic graphs.

    With graph_version, _node_order is tagged with the graph version it is valid for, and readers regenerate it once
    the graph has changed.
    """

    def __init__(
        self,
        graph: networkx.DiGraph[T],
        cyclic_graph: bool,
        head: T,
        graph_version: Callable[[], int] | None = None,
    ):
        self._graph: networkx.DiGraph[T] = graph
        self._cyclic_graph = cyclic_graph
        self._head: T | None = head
        self._node_order: dict[T, int] | None = None
        self._graph_version = graph_version
        self._node_order_version: int | None = None
        self._postorder_node_to_llnode: dict[T, LinkedListNode[T]] | None = None
        self._postorder_node_ll: LinkedListNode[T] | None = None
        self._postorder_node_head: LinkedListNode[T] | None = None

    def _generate_postorder_cache(self):
        self._postorder_node_to_llnode = {}

        if self._node_order is None and self._cyclic_graph:
            self._generate_node_order()
            acyclic_graph = cast("RegionOverlayGraph[T]", self._graph).to_acyclic_by_order(self._node_order)
        else:
            acyclic_graph = self._graph

        assert self._head is not None
        sorted_nodes = list(GraphUtils.dfs_postorder_nodes_deterministic(acyclic_graph, self._head))
        if len(sorted_nodes) < len(acyclic_graph):
            # some nodes are unreachable from the head (e.g., when edge marks hide the head's out-edges from this
            # view). they must still be present in the cache because node-replacement updates may reference them;
            # append them after the head so iteration from the head is unaffected.
            seen = set(sorted_nodes)
            rest = sorted((n for n in acyclic_graph if n not in seen), key=GraphUtils.sort_node)
            for node in GraphUtils.dfs_postorder_nodes_deterministic_multi(acyclic_graph, rest):
                if node not in seen:
                    seen.add(node)
                    sorted_nodes.append(node)
        for i, node in enumerate(sorted_nodes):
            llnode = LinkedListNode(node)
            self._postorder_node_to_llnode[node] = llnode
            if i == 0:
                self._postorder_node_head = llnode
            else:
                prev_node = sorted_nodes[i - 1]
                assert self._postorder_node_to_llnode is not None
                prev_llnode = self._postorder_node_to_llnode[prev_node]
                prev_llnode.next = llnode
                llnode.prev = prev_llnode

    def _generate_node_order(self):
        ordered_nodes = GraphUtils.quasi_topological_sort_nodes(
            self._graph,
            loop_heads=[self._head],
        )
        self._node_order = {n: i for i, n in enumerate(ordered_nodes)}
        self._node_order_version = self._graph_version() if self._graph_version is not None else None

    def node_order_is_current(self) -> bool:
        if self._node_order is None:
            return False
        return self._graph_version is None or self._node_order_version == self._graph_version()

    def resync_node_order(self, was_current: bool) -> None:
        """
        Call after mirroring a node merge through replace_node(s): an order that was current before the merge still is.
        """
        if was_current and self._node_order is not None and self._graph_version is not None:
            self._node_order_version = self._graph_version()

    def _current_node_order(self) -> dict[T, int]:
        if not self.node_order_is_current():
            self._generate_node_order()
        assert self._node_order is not None
        return self._node_order

    def reset(self):
        self._node_order = None
        self._postorder_node_to_llnode = None
        self._postorder_node_ll = None
        self._postorder_node_head = None

    def _invalidate_postorder_cache(self) -> None:
        self._postorder_node_to_llnode = None
        self._postorder_node_ll = None
        self._postorder_node_head = None

    def dfs_postorder_nodes_deterministic(self, source: T) -> Iterator[T]:
        """
        Post-order DFS traversal of the directed graph using cache. Avoids acyclic-graph conversion or full-graph
        traversal when cache is available.
        """

        if self._postorder_node_to_llnode is None:
            self._generate_postorder_cache()

        assert self._postorder_node_to_llnode is not None
        llnode = self._postorder_node_head
        while llnode is not None:
            yield llnode.v
            if llnode.v == source:
                break
            llnode = llnode.next

    def replace_node(self, old_node: T, new_node: T):
        """
        Update cache when a node is replaced in the graph.
        """

        if self._postorder_node_to_llnode is not None:
            if old_node not in self._postorder_node_to_llnode:
                # last resort: the cache is stale; invalidate it so that it gets regenerated on demand. this should
                # not happen - fix the offending graph updater if it does.
                l.warning("replace_node: Node %r is not in the postorder cache.", old_node)
                self._invalidate_postorder_cache()
            else:
                llnode = self._postorder_node_to_llnode.pop(old_node)
                self._postorder_node_to_llnode[new_node] = llnode
                llnode.v = new_node

        if self._node_order is not None:
            if old_node not in self._node_order:
                # last resort: the cache is stale; invalidate it so that it gets regenerated on demand. this should
                # not happen - fix the offending graph updater if it does.
                l.warning("replace_node: Node %r is not in the node order cache.", old_node)
                self._node_order = None
            else:
                self._node_order[new_node] = self._node_order.pop(old_node)

        if old_node == self._head:
            self._head = new_node

    def replace_nodes(self, old_node_0: T, old_node_1: T, new_node: T) -> None:
        """
        Update cache when multiple nodes are replaced by a single node in the graph.
        """

        if self._postorder_node_to_llnode is not None and (
            old_node_0 not in self._postorder_node_to_llnode or old_node_1 not in self._postorder_node_to_llnode
        ):
            # last resort: a node was added to the graph without updating the cache; invalidate the cache so that
            # it gets regenerated on demand. this should not happen - fix the offending graph updater if it does.
            l.warning("replace_nodes: Node %r or %r is not in the postorder cache.", old_node_0, old_node_1)
            self._invalidate_postorder_cache()

        if self._postorder_node_to_llnode is not None:
            old_nodes_succs: set[T | None] = set()
            for old_node in [old_node_0, old_node_1]:
                llnode = self._postorder_node_to_llnode[old_node]
                if llnode.next is None:
                    old_nodes_succs.add(None)
                if llnode.next is not None and llnode.next.v not in [old_node_0, old_node_1]:
                    old_nodes_succs.add(llnode.next.v)

            if len(old_nodes_succs) == 1:
                # old nodes have the same parent or they are consecutive
                succ = old_nodes_succs.pop()
                # pop the old nodes before inserting the new node: new_node may be the same object as old_node_0 or
                # old_node_1 (e.g., when a node is absorbed into its successor in place), in which case popping the
                # old nodes last would remove the newly inserted entry.
                llnode_0 = self._postorder_node_to_llnode.pop(old_node_0)
                llnode_1 = self._postorder_node_to_llnode.pop(old_node_1)
                llnode_0.v = new_node
                llnode_0.next = self._postorder_node_to_llnode[succ] if succ is not None else None
                if llnode_0.next is not None:
                    llnode_0.next.prev = llnode_0
                self._postorder_node_to_llnode[new_node] = llnode_0
                # unlink llnode_1
                if llnode_0.prev == llnode_1:
                    llnode_0.prev = llnode_1.prev
                    if llnode_1.prev is not None:
                        llnode_1.prev.next = llnode_0
                if self._postorder_node_head is llnode_1:
                    self._postorder_node_head = llnode_0
            elif not old_nodes_succs:
                raise ValueError("Cannot replace nodes with no parent in postorder cache")
            else:
                # two parents; nothing we can do here, we have to invalidate the postorder cache
                self._invalidate_postorder_cache()

        if self._node_order is not None:
            if old_node_0 not in self._node_order or old_node_1 not in self._node_order:
                # last resort: the cache is stale; invalidate it so that it gets regenerated on demand. this should
                # not happen - fix the offending graph updater if it does.
                l.warning("replace_nodes: Node %r or %r is not in the node order cache.", old_node_0, old_node_1)
                self._node_order = None
            else:
                order_0 = self._node_order.pop(old_node_0)
                order_1 = self._node_order.pop(old_node_1)
                self._node_order[new_node] = min(order_0, order_1)

        if self._head in [old_node_0, old_node_1]:
            self._head = new_node

    def remove_node(self, node: T):
        """
        Update cache when a node is removed from the graph.
        """

        if self._postorder_node_to_llnode is not None and node in self._postorder_node_to_llnode:
            llnode = self._postorder_node_to_llnode.pop(node)
            if llnode.prev is not None:
                llnode.prev.next = llnode.next
            if llnode.next is not None:
                llnode.next.prev = llnode.prev
            if self._postorder_node_head is llnode:
                self._postorder_node_head = llnode.next

        if self._node_order is not None:
            self._node_order.pop(node, None)

        if node == self._head:
            self._head = None  # type: ignore

    def add_node_successor(self, node: T, successor: T) -> None:
        if self._postorder_node_to_llnode is not None and successor not in self._postorder_node_to_llnode:
            if node not in self._postorder_node_to_llnode:
                # last resort: the cache is stale; invalidate it so that it gets regenerated on demand. this should
                # not happen - fix the offending graph updater if it does.
                l.warning("add_node_successor: Node %r is not in the postorder cache.", node)
                self._invalidate_postorder_cache()
            else:
                llnode = self._postorder_node_to_llnode[node]
                succ_node = LinkedListNode(successor)
                succ_node.next = llnode.next
                succ_node.prev = llnode
                if llnode.next is not None:
                    llnode.next.prev = succ_node
                llnode.next = succ_node
                self._postorder_node_to_llnode[successor] = succ_node

        if self._node_order is not None and successor not in self._node_order:
            if node not in self._node_order:
                # last resort: the cache is stale; invalidate it so that it gets regenerated on demand. this should
                # not happen - fix the offending graph updater if it does.
                l.warning("add_node_successor: Node %r is not in the node order cache.", node)
                self._node_order = None
            else:
                for nn, o in list(self._node_order.items()):
                    if o > self._node_order[node]:
                        self._node_order[nn] = o + 1
                order = self._node_order[node]
                self._node_order[successor] = order + 1

    def get_node_order(self) -> dict[T, int]:
        return self._current_node_order()

    def to_acyclic_by_order(self, graph: RegionOverlayGraph[T]) -> networkx.DiGraph[T]:
        return graph.to_acyclic_by_order(self.get_node_order())

    def sort_nodes_by_order(self, nodes: list[T]) -> list[T]:
        self._current_node_order()
        assert self._node_order is not None
        if any(n not in self._node_order for n in nodes):
            # last resort: the cache is stale; regenerate it. this should not happen - fix the offending graph
            # updater if it does.
            l.warning("sort_nodes_by_order: Some nodes are not in the node order cache.")
            self._generate_node_order()

        assert self._node_order is not None
        return sorted(nodes, key=lambda n: self._node_order[n])  # type: ignore

    def loop_heads(self) -> set[T]:
        loop_heads = set()

        if not self._cyclic_graph:
            return loop_heads

        self._current_node_order()
        assert self._node_order is not None
        if any(src not in self._node_order or dst not in self._node_order for src, dst in self._graph.edges()):
            # last resort: the cache is stale; regenerate it. this should not happen - fix the offending graph
            # updater if it does.
            l.warning("loop_heads: Some nodes are not in the node order cache.")
            self._generate_node_order()
        assert self._node_order is not None

        for src, dst in self._graph.edges():
            if self._node_order[src] >= self._node_order[dst]:
                loop_heads.add(dst)
        return loop_heads
