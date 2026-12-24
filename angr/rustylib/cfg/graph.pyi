from typing import Any, Protocol, type_check_only

PRESENT_JUMPKIND: int
PRESENT_INS_ADDR: int
PRESENT_STMT_IDX: int
DEFAULT_WINDOW_SHIFT: int
BYTES_NONE: int
BYTES_LOADER: int
BYTES_MANUAL: int

# (func, ins_base, ins_sizes, thumb, is_syscall, no_ret, bytes_mode, manual_bytes, name, simprocedure_name,
# uses_x87_stack)
type NodeFieldsTuple = tuple[
    int | None, int, bytes, bool, bool, bool | None, int, bytes | None, str | None, str | None, bool | None
]

# This class only exists for type checking. It is the interface of the object that `CfgGraph.attach_backend` takes.
@type_check_only
class SegmentBackend(Protocol):
    """Where evicted segment blobs go; windows are ``addr >> window_shift``."""

    def get(self, window: int) -> bytes | None: ...
    def put(self, window: int, data: bytes) -> None: ...
    def put_many(self, items: list[tuple[int, bytes]]) -> None:
        """Several puts as one unit: all of them or, on error, none."""
    def delete(self, window: int) -> None: ...
    def delete_all(self) -> None: ...

class CfgGraph:
    """
    Packed, segmented storage for the whole-program CFG graph behind CFGModel.graph: nodes keyed by (addr, size),
    an address index, and edges with typed attributes (jumpkind, ins_addr, stmt_idx). A live node also carries the
    CFGNode fields (function address, instruction sizes, flags, names, manually supplied bytes).

    The graph is partitioned into address windows of 2**window_shift bytes; a node id packs (segment, local index)
    and is stable while the node lives (a removed node's local index may be reused). Node iteration order is
    insertion order and successors/predecessors are in insertion order, as with networkx.

    With a backend attached, resident segments are kept under a byte budget (LRU); dirty segments are written back
    on eviction and reloaded on demand.
    """

    def __init__(self, window_shift: int = ...) -> None: ...
    def copy(self) -> CfgGraph:
        """A fully resident copy without a backend."""

    def clear(self) -> None: ...
    @property
    def window_shift(self) -> int: ...

    # paging
    def attach_backend(self, backend: SegmentBackend, budget_bytes: int) -> None: ...
    def attach_memory_backend(self, budget_bytes: int) -> None: ...
    def detach_backend(self) -> None:
        """Load everything back and drop the backend (its blobs are deleted)."""

    @property
    def paged(self) -> bool: ...
    @property
    def budget_bytes(self) -> int | None: ...
    @budget_bytes.setter
    def budget_bytes(self, value: int) -> None: ...
    def flush(self) -> None:
        """Write every dirty resident segment back (segments stay resident)."""

    def evict_all(self) -> None: ...
    def compact(self) -> None:
        """Drop allocation slack in every resident segment (ids unchanged)."""

    def stats(self) -> dict[str, Any]:
        """loads, evictions, writebacks, segments, resident_segments, resident_bytes, paged, budget_bytes."""

    # nodes
    def number_of_nodes(self) -> int: ...
    def number_of_edges(self) -> int: ...
    def add_node(self, addr: int, size: int) -> tuple[int, bool]:
        """networkx add_node. Returns (id, created)."""

    def find_node(self, addr: int, size: int) -> int | None: ...
    def contains_node(self, idx: int) -> bool: ...
    def node_key(self, idx: int) -> tuple[int, int]: ...
    def node_addr(self, idx: int) -> int: ...
    def nodes(self) -> list[int]:
        """Live node ids in insertion order."""

    def node_keys(self) -> list[tuple[int, int]]: ...
    def remove_node(self, idx: int) -> bool: ...
    def nodes_at_addr(self, addr: int) -> list[int]: ...
    def first_node_at_addr(self, addr: int) -> int | None: ...
    def has_addr(self, addr: int) -> bool: ...
    def nodes_intersecting(self, addr: int, end: int) -> list[int] | None: ...
    def first_keys_containing(self, addr: int, min_start: int, arm: bool, anyaddr: bool) -> list[tuple[int, int]]: ...
    def funcs_with_last_ins_at(self, ins_addrs: list[int], max_span: int) -> list[int] | None:
        """
        Function addresses of the nodes whose last instruction is at one of ins_addrs. We only check the nodes at the
        addresses in [ins_addr - max_span, ins_addr] where a node contains ins_addr. None if nodes_intersecting()
        returns None for one of the addresses.
        """

    def addrs(self) -> list[int]: ...
    def floor_addr(self, addr: int) -> int | None: ...
    def ceil_addr(self, addr: int) -> int | None: ...
    def block_id_node(self, addr: int) -> int | None:
        """The node that owns the block ID addr: the one CFGModel.get_node(addr) returns."""

    def set_block_id_node(self, idx: int) -> None:
        """Make a node the only owner of the block ID of its address."""

    def clear_block_id(self, addr: int) -> None: ...

    # node fields
    def add_node_rec(
        self,
        addr: int,
        size: int,
        func: int | None,
        ins_base: int,
        ins_sizes: bytes,
        thumb: bool,
        is_syscall: bool,
        no_ret: bool | None,
        bytes_mode: int,
        manual_bytes: bytes | None,
        name: str | None,
        simprocedure_name: str | None,
        uses_x87_stack: bool | None = None,
    ) -> tuple[int, bool]:
        """Insert a node with its fields; an existing node's fields are overwritten (edges and the call-destination
        flag are kept). Returns (id, created)."""

    def set_node_fields(
        self,
        idx: int,
        func: int | None,
        ins_base: int,
        ins_sizes: bytes,
        thumb: bool,
        is_syscall: bool,
        no_ret: bool | None,
        bytes_mode: int,
        manual_bytes: bytes | None,
        name: str | None,
        simprocedure_name: str | None,
        uses_x87_stack: bool | None = None,
    ) -> None: ...
    def node_fields(self, idx: int) -> NodeFieldsTuple: ...
    def node_view(self, idx: int) -> tuple[int, int, str | None]:
        """(addr, size, simprocedure_name)."""

    def node_views(self) -> list[tuple[int, int, int, str | None]]:
        """(id, addr, size, simprocedure_name) of every live node in insertion order."""

    def node_records(self) -> list[tuple[int, int, int, NodeFieldsTuple]]:
        """(id, addr, size, fields) of every live node in insertion order."""

    def node_func(self, idx: int) -> int | None: ...
    def set_node_func(self, idx: int, value: int | None) -> None: ...
    def node_ins(self, idx: int) -> tuple[int, bytes]:
        """(ins_base, ins_sizes)."""

    def set_node_ins(self, idx: int, ins_base: int, ins_sizes: bytes) -> None: ...
    def node_thumb(self, idx: int) -> bool: ...
    def node_is_syscall(self, idx: int) -> bool: ...
    def node_no_ret(self, idx: int) -> bool | None: ...
    def set_node_no_ret(self, idx: int, value: bool | None) -> None: ...
    def node_uses_x87_stack(self, idx: int) -> bool | None: ...
    def set_node_uses_x87_stack(self, idx: int, value: bool | None) -> None: ...
    def node_name(self, idx: int) -> str | None: ...
    def set_node_name(self, idx: int, value: str | None) -> None: ...
    def node_simprocedure_name(self, idx: int) -> str | None: ...
    def node_bytes(self, idx: int) -> tuple[int, bytes | None]:
        """(bytes_mode, manual_bytes)."""

    def set_node_bytes(self, idx: int, mode: int, manual: bytes | None) -> None: ...

    # edges
    def add_edge(
        self,
        src: int,
        dst: int,
        present: int = 0,
        jumpkind: str | None = None,
        ins_addr: int | None = None,
        stmt_idx: int | None = None,
    ) -> bool:
        """networkx add_edge; attributes whose PRESENT_* bit is set overwrite, the others are kept. Returns True
        if the edge is new."""

    def remove_edge(self, src: int, dst: int) -> bool: ...
    def has_edge(self, src: int, dst: int) -> bool: ...
    def edge_data(self, src: int, dst: int) -> dict | None: ...
    def edge_tuple(self, src: int, dst: int) -> tuple[str | None, int | None, int | None] | None: ...
    def edge_jumpkind(self, src: int, dst: int) -> str | None: ...
    def edges(self) -> list[tuple[int, int]]: ...
    def edges_with_data(self) -> list[tuple[int, int, dict]]: ...
    def edges_with_tuples(self) -> list[tuple[int, int, str | None, int | None, int | None]]: ...
    def out_edges(self, idx: int) -> list[tuple[int, int]]: ...
    def in_edges(self, idx: int) -> list[tuple[int, int]]: ...
    def out_edges_with_data(self, idx: int) -> list[tuple[int, int, dict]]: ...
    def in_edges_with_data(self, idx: int) -> list[tuple[int, int, dict]]: ...
    def out_edges_jumpkinds(self, idx: int) -> list[tuple[int, str | None]]: ...
    def in_edges_jumpkinds(self, idx: int) -> list[tuple[int, str | None]]: ...
    def sole_boring_successors(self, addrs: list[int]) -> list[tuple[int, int | None]]: ...
    def successors(self, idx: int) -> list[int]: ...
    def predecessors(self, idx: int) -> list[int]: ...
    def out_degree(self, idx: int) -> int: ...
    def in_degree(self, idx: int) -> int: ...
    def is_call_destination(self, idx: int) -> bool: ...
    def call_destinations(self) -> list[int]: ...

    # serialization
    def to_bytes(self) -> bytes: ...
    @classmethod
    def from_bytes(cls, data: bytes) -> CfgGraph: ...
    def to_blobs(self) -> tuple[bytes, list[bytes]]:
        """(header, [segment blob, ...]); evicted segments are copied out of the backend without decoding."""

    def node_functions_complete(self) -> bool:
        """True if every node record has a function address. No segment is loaded."""

    @staticmethod
    def header_version(header: bytes) -> int:
        """The blob format version of a to_blobs header (2: graph only, 3: with node records)."""

    @classmethod
    def from_blobs(cls, header: bytes, blobs: list[bytes]) -> CfgGraph:
        """Inverse of to_blobs; version 2 blobs are upgraded (their node fields read as defaults)."""
