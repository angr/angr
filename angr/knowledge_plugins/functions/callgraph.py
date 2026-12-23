from __future__ import annotations

from collections.abc import Iterable, Iterator
from collections.abc import Set as AbstractSet
from typing import Any

import networkx

from angr.knowledge_plugins.native_addr import is_native_addr
from angr.rustylib.recovery_functions import (  # pylint:disable=import-error
    CG_CALL,
    CG_EXCEPTION,
    CG_FAKERET,
    CG_NONE,
    CG_TRANSITION,
)
from angr.rustylib.recovery_functions import (  # pylint:disable=import-error
    CallGraph as NativeCallGraph,
)

_TYPE_NAMES: dict[int, str] = {
    CG_CALL: "call",
    CG_FAKERET: "fakeret",
    CG_TRANSITION: "transition",
    CG_EXCEPTION: "exception",
}
_TYPE_IDS: dict[str, int] = {v: k for k, v in _TYPE_NAMES.items()}

# networkx methods that change the graph and that CallGraph does not implement
_NETWORKX_MUTATORS = frozenset(
    {
        "add_nodes_from",
        "add_edges_from",
        "add_weighted_edges_from",
        "remove_nodes_from",
        "remove_edges_from",
        "update",
        "clear_edges",
    }
)


def _data_of(ty: int) -> dict[str, str]:
    return {} if ty == CG_NONE else {"type": _TYPE_NAMES[ty]}


class CallGraph:
    """
    The callgraph of a FunctionManager. It has the interface of a networkx.MultiDiGraph whose nodes are function
    addresses and whose edges have a ``type``, but it is not a networkx graph: the graph is stored in Rust.

    - Membership tests, successors, predecessors, degrees, nodes, edges and the methods that add or remove one
      node or one edge are answered from the Rust graph.
    - Everything else that a MultiDiGraph has is answered by a MultiDiGraph that is built on first use and cached
      until the callgraph changes. `to_networkx()` returns it. Treat it as read-only.
    - The Rust graph cannot hold nodes that are not addresses, node attributes, or edge attributes other than a
      known ``type``. When the callgraph gets one of these, or when one of the networkx methods in
      `_NETWORKX_MUTATORS` is called, it becomes a MultiDiGraph for good.

    The dicts that this class returns are copies. Changing them does not change the callgraph.
    """

    __slots__ = ("_native", "_nx")

    def __init__(self, graph: NativeCallGraph | networkx.MultiDiGraph[int] | None = None):
        # the Rust graph; None once the callgraph has become a MultiDiGraph
        self._native: NativeCallGraph | None
        # the cached MultiDiGraph, or the callgraph itself when _native is None
        self._nx: networkx.MultiDiGraph[int] | None = None
        if graph is None:
            self._native = NativeCallGraph()
        elif isinstance(graph, NativeCallGraph):
            self._native = graph
        else:
            native = None
            if type(graph) is networkx.MultiDiGraph and not graph.graph:  # pylint:disable=unidiomatic-typecheck
                native = NativeCallGraph.from_networkx(graph)
            self._native = native
            if native is None:
                self._nx = graph

    #
    # the networkx side
    #

    @property
    def is_native(self) -> bool:
        """
        Whether the callgraph is stored in Rust.
        """
        return self._native is not None

    @property
    def has_networkx_graph(self) -> bool:
        """
        Whether a MultiDiGraph of the callgraph exists.
        """
        return self._nx is not None

    def to_networkx(self) -> networkx.MultiDiGraph[int]:
        """
        The callgraph as a MultiDiGraph. It is cached until the callgraph changes and must not be changed.
        """
        g = self._nx
        if g is None:
            assert self._native is not None
            g = networkx.MultiDiGraph()
            self._native.fill_networkx(g)
            self._nx = g
        return g

    def _become_networkx(self) -> networkx.MultiDiGraph[int]:
        g = self.to_networkx()
        self._native = None
        return g

    def __getattr__(self, name: str) -> Any:
        if name in CallGraph.__slots__ or (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        if name in _NETWORKX_MUTATORS:
            return getattr(self._become_networkx(), name)
        return getattr(self.to_networkx(), name)

    def __reduce__(self):
        return CallGraph, (self.copy(),)

    def __repr__(self) -> str:
        return f"<CallGraph with {self.number_of_nodes()} nodes and {self.number_of_edges()} edges>"

    def copy(self, as_view: bool = False) -> networkx.MultiDiGraph[int]:
        """
        A new MultiDiGraph with the nodes and edges of the callgraph.
        """
        native = self._native
        if native is None:
            assert self._nx is not None
            return self._nx.copy(as_view=as_view)
        g: networkx.MultiDiGraph[int] = networkx.MultiDiGraph()
        native.fill_networkx(g)
        return g

    def clone(self) -> CallGraph:
        """
        An independent CallGraph with the same nodes and edges.
        """
        native = self._native
        if native is None:
            assert self._nx is not None
            return CallGraph(networkx.MultiDiGraph(self._nx))
        return CallGraph(native.copy())

    #
    # queries
    #

    @staticmethod
    def is_directed() -> bool:
        return True

    @staticmethod
    def is_multigraph() -> bool:
        return True

    def __contains__(self, n: object) -> bool:
        native = self._native
        if native is None:
            return n in self._nx  # type: ignore[operator]
        return is_native_addr(n) and native.contains(n)  # type: ignore[arg-type]

    has_node = __contains__

    def __len__(self) -> int:
        native = self._native
        return len(self._nx) if native is None else native.number_of_nodes()  # type: ignore[arg-type]

    def __iter__(self) -> Iterator[int]:
        native = self._native
        return iter(self._nx if native is None else native.nodes())  # type: ignore[arg-type]

    def __getitem__(self, u: int) -> Any:
        native = self._native
        if native is None:
            return self._nx[u]  # type: ignore[index]
        if not (is_native_addr(u) and native.contains(u)):
            raise KeyError(u)
        out: dict[int, dict[int, dict[str, str]]] = {}
        for _, v, ty in native.out_edges(u):
            keyed = out.setdefault(v, {})
            keyed[len(keyed)] = _data_of(ty)
        return out

    def number_of_nodes(self) -> int:
        return len(self)

    def number_of_edges(self, u: int | None = None, v: int | None = None) -> int:
        native = self._native
        if native is None:
            return self._nx.number_of_edges(u, v)  # type: ignore[union-attr]
        if u is None:
            return native.number_of_edges()
        if not (is_native_addr(u) and is_native_addr(v)):
            return 0
        return len(native.edge_types(u, v))  # type: ignore[arg-type]

    def has_edge(self, u: int, v: int, key: int | None = None) -> bool:
        native = self._native
        if native is None:
            return self._nx.has_edge(u, v, key)  # type: ignore[union-attr]
        if not (is_native_addr(u) and is_native_addr(v)):
            return False
        if key is None:
            return native.has_edge(u, v)
        return isinstance(key, int) and 0 <= key < len(native.edge_types(u, v))

    def successors(self, n: int) -> Iterator[int]:
        native = self._native
        if native is None:
            return self._nx.successors(n)  # type: ignore[union-attr]
        if not (is_native_addr(n) and native.contains(n)):
            raise networkx.NetworkXError(f"The node {n} is not in the digraph.")
        return iter(native.successors(n))

    neighbors = successors

    def predecessors(self, n: int) -> Iterator[int]:
        native = self._native
        if native is None:
            return self._nx.predecessors(n)  # type: ignore[union-attr]
        if not (is_native_addr(n) and native.contains(n)):
            raise networkx.NetworkXError(f"The node {n} is not in the digraph.")
        return iter(native.predecessors(n))

    def successor_map(self, nodes: Iterable[int] | None = None) -> dict[int, list[int]]:
        """
        The successors of every node, or of the subgraph of the given nodes. Nodes and successors come in the
        order in which `subgraph(nodes)._succ` of a MultiDiGraph iterates.
        """
        native = self._native
        if native is None:
            assert self._nx is not None
            g = self._nx if nodes is None else self._nx.subgraph(nodes)
            return {u: list(nbrs) for u, nbrs in g.succ.items()}
        if nodes is None:
            return dict(native.successor_lists())
        # networkx iterates over the smaller of the node set and the adjacency
        selected = {n for n in nodes if n in self}
        if 2 * len(selected) < native.number_of_nodes():
            ordered = list(selected)
        else:
            ordered = [n for n in native.nodes() if n in selected]
        out: dict[int, list[int]] = {}
        for u in ordered:
            succs = native.successors(u)
            if 2 * len(selected) < len(succs):
                in_succs = set(succs)
                out[u] = [v for v in selected if v in in_succs]
            else:
                out[u] = [v for v in succs if v in selected]
        return out

    @property
    def nodes(self) -> Any:
        native = self._native
        if native is None:
            return self._nx.nodes  # type: ignore[union-attr]
        return _Nodes(self)

    @property
    def edges(self) -> Any:
        native = self._native
        if native is None:
            return self._nx.edges  # type: ignore[union-attr]
        return _Edges(self, native, True)

    out_edges = edges

    @property
    def in_edges(self) -> Any:
        native = self._native
        if native is None:
            return self._nx.in_edges  # type: ignore[union-attr]
        return _Edges(self, native, False)

    @property
    def out_degree(self) -> Any:
        native = self._native
        if native is None:
            return self._nx.out_degree  # type: ignore[union-attr]
        return _Degree(self, native, True)

    @property
    def in_degree(self) -> Any:
        native = self._native
        if native is None:
            return self._nx.in_degree  # type: ignore[union-attr]
        return _Degree(self, native, False)

    #
    # changes
    #

    def add_node(self, n: int, **attr) -> None:
        native = self._native
        if native is not None and not attr and is_native_addr(n):
            native.add_node(n)
            self._nx = None
            return
        self._become_networkx().add_node(n, **attr)

    def add_edge(self, u: int, v: int, key: int | None = None, **attr) -> int:
        native = self._native
        if native is not None and is_native_addr(u) and is_native_addr(v):
            ty = None
            if not attr:
                ty = CG_NONE
            elif len(attr) == 1 and isinstance(attr.get("type"), str):
                ty = _TYPE_IDS.get(attr["type"])
            if ty is not None and (key is None or key == len(native.edge_types(u, v))):
                self._nx = None
                return native.add_edge(u, v, ty)
        return self._become_networkx().add_edge(u, v, key, **attr)

    def add_edge_once(self, u: int, v: int, type: str) -> None:  # pylint:disable=redefined-builtin
        """
        Add an edge of the given type unless the two nodes have one.
        """
        native = self._native
        if native is not None and is_native_addr(u) and is_native_addr(v):
            if native.add_edge_once(u, v, _TYPE_IDS[type]):
                self._nx = None
            return
        g = self._become_networkx()
        data = {"type": type}
        if u not in g or v not in g[u] or data not in g[u][v].values():
            g.add_edge(u, v, **data)

    def remove_node(self, n: int) -> None:
        native = self._native
        if native is None:
            self._nx.remove_node(n)  # type: ignore[union-attr]
            return
        if not (is_native_addr(n) and native.remove_node(n)):
            raise networkx.NetworkXError(f"The node {n} is not in the digraph.")
        self._nx = None

    def remove_edge(self, u: int, v: int, key: int | None = None) -> None:
        native = self._native
        if native is not None and is_native_addr(u) and is_native_addr(v):
            count = len(native.edge_types(u, v))
            if count == 0 or (key is not None and not (isinstance(key, int) and 0 <= key < count)):
                raise networkx.NetworkXError(f"The edge {u}-{v} is not in the graph.")
            if key is None or key == count - 1:
                native.remove_edge(u, v)
                self._nx = None
                return
        self._become_networkx().remove_edge(u, v, key)

    def clear(self) -> None:
        native = self._native
        if native is None:
            self._nx.clear()  # type: ignore[union-attr]
            return
        native.clear()
        self._nx = None


class _Nodes(AbstractSet):
    """
    `MultiDiGraph.nodes` of a callgraph that is stored in Rust.
    """

    __slots__ = ("_cg",)

    def __init__(self, cg: CallGraph):
        self._cg = cg

    @classmethod
    def _from_iterable(cls, it):
        return set(it)

    def __contains__(self, n: object) -> bool:
        return n in self._cg

    def __len__(self) -> int:
        return len(self._cg)

    def __iter__(self) -> Iterator[int]:
        return iter(self._cg)

    def __getitem__(self, n: int) -> dict:
        if n not in self._cg:
            raise KeyError(n)
        return {}

    def __call__(self, data: Any = False, default: Any = None) -> Any:
        if data is False:
            return self
        return self._cg.to_networkx().nodes(data=data, default=default)

    def __getattr__(self, name: str) -> Any:
        if name == "_cg" or (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return getattr(self._cg.to_networkx().nodes, name)


class _Edges:
    """
    `MultiDiGraph.edges` (or `in_edges`) of a callgraph that is stored in Rust.
    """

    __slots__ = ("_cg", "_native", "_out")

    def __init__(self, cg: CallGraph, native: NativeCallGraph, out: bool):
        self._cg = cg
        self._native = native
        self._out = out

    def _networkx_view(self) -> Any:
        g = self._cg.to_networkx()
        return g.edges if self._out else g.in_edges

    def _raw(self, n: int | None) -> list[tuple[int, int, int]]:
        return self._native.out_edges(n) if self._out else self._native.in_edges(n)

    def _keyed(self, raw: list[tuple[int, int, int]]) -> Iterator[tuple[int, int, int, int]]:
        # the edges of a node pair are adjacent, and their keys count from 0
        last: tuple[int, int] | None = None
        key = 0
        for u, v, ty in raw:
            key = key + 1 if (u, v) == last else 0
            last = (u, v)
            yield u, v, key, ty

    def __call__(self, nbunch: Any = None, data: Any = False, keys: bool = False, default: Any = None) -> Any:
        if not ((data is True or data is False) and default is None):
            return self._networkx_view()(nbunch, data=data, keys=keys, default=default)
        cg = self._cg
        if nbunch is None:
            raw = self._raw(None)
        elif nbunch in cg:
            raw = self._raw(nbunch)
        elif isinstance(nbunch, (list, tuple, set, frozenset)):
            raw = []
            for n in nbunch:
                if n in cg:
                    raw.extend(self._raw(n))
        else:
            return self._networkx_view()(nbunch, data=data, keys=keys, default=default)
        if keys:
            if data:
                return [(u, v, k, _data_of(ty)) for u, v, k, ty in self._keyed(raw)]
            return [(u, v, k) for u, v, k, _ in self._keyed(raw)]
        if data:
            return [(u, v, _data_of(ty)) for u, v, ty in raw]
        return [(u, v) for u, v, _ in raw]

    def __iter__(self) -> Iterator[tuple[int, int, int]]:
        return ((u, v, k) for u, v, k, _ in self._keyed(self._raw(None)))

    def __len__(self) -> int:
        return self._native.number_of_edges()

    def __contains__(self, e: object) -> bool:
        return e in self._networkx_view()

    def __getitem__(self, e: Any) -> Any:
        return self._networkx_view()[e]

    def __getattr__(self, name: str) -> Any:
        if name in _Edges.__slots__ or (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return getattr(self._networkx_view(), name)


class _Degree:
    """
    `MultiDiGraph.out_degree` (or `in_degree`) of a callgraph that is stored in Rust.
    """

    __slots__ = ("_cg", "_native", "_out")

    def __init__(self, cg: CallGraph, native: NativeCallGraph, out: bool):
        self._cg = cg
        self._native = native
        self._out = out

    def _networkx_view(self) -> Any:
        g = self._cg.to_networkx()
        return g.out_degree if self._out else g.in_degree

    def __getitem__(self, n: int) -> int:
        if n not in self._cg:
            raise KeyError(n)
        return self._native.out_degree(n) if self._out else self._native.in_degree(n)

    def __call__(self, nbunch: Any = None, weight: str | None = None) -> Any:
        if weight is None and nbunch is not None and nbunch in self._cg:
            return self[nbunch]
        return self._networkx_view()(nbunch, weight)

    def __iter__(self) -> Iterator[tuple[int, int]]:
        return iter(self._networkx_view())

    def __len__(self) -> int:
        return len(self._cg)

    def __getattr__(self, name: str) -> Any:
        if name in _Degree.__slots__ or (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return getattr(self._networkx_view(), name)
