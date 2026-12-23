from collections.abc import Callable, Sequence
from typing import Any

from angr.rustylib.function_core import FunctionCore, FunctionIndex
from angr.rustylib.function_graph import FunctionGraph, NodeKind
from angr.rustylib.recovery_functions import CallGraph, RecoveryFunctions

from .graph import CfgGraph
from .scan import LoaderSnapshot

type BlockKey = tuple[int, int]
type NodeSpec = tuple[NodeKind, int, int, bool]

class FunctionsBuilder:
    """
    CFGBase.make_functions() in Rust: blockaddr_to_funcaddr, _addr_to_funcaddr, and the traversal of
    _graph_bfs_custom/_graph_traversal_handler with the FunctionManager._add_* calls it makes. The new functions are
    kept in a private RecoveryFunctions store until functions() hands them over. The builder is also the
    blockaddr_to_funcaddr mapping that the Python helpers of make_functions() read and write.
    """

    def __init__(
        self,
        graph: CfgGraph,
        known: RecoveryFunctions,
        hooks: dict[int, int],
        syscall_from: int | None,
        is_syscall_addr: Callable[[int], bool],
        new_function: Callable[[int], tuple[bool, bool, bool | None, str]],
        snippet: Callable[[int, int | None, bool, int], NodeSpec | None],
        snapshot: LoaderSnapshot | None,
        same_section: Callable[[int, int], bool],
        is_arm: bool,
        skip_unmapped_addrs: bool,
    ) -> None: ...
    def __contains__(self, addr: int) -> bool: ...
    def __getitem__(self, addr: int) -> int: ...
    def __setitem__(self, addr: int, func: int) -> None: ...
    def __delitem__(self, addr: int) -> None: ...
    def __len__(self) -> int: ...
    def get(self, addr: int, default: int | None = None) -> int | None: ...
    def addr_to_funcaddr(self, addr: int) -> int:
        """CFGBase._addr_to_funcaddr()"""

    def add_predetermined(self, addr: int) -> None:
        """One iteration of the loop over predetermined_function_addrs in make_functions()."""

    def add_predetermined_all(self, addrs: list[int]) -> None:
        """The loop over predetermined_function_addrs in make_functions()."""

    def call_destination_keys(self) -> list[tuple[int, int, str | None]]:
        """(addr, size, SimProcedure name) of the call destination nodes, in node order."""

    def map_thunk_targets(self, keys: list[BlockKey]) -> list[tuple[int, int, str | None]]:
        """
        The thunk loop of make_functions() over the function nodes with the given keys. A function node is a thunk
        as CFGBase._is_likely_function_thunk() decides. The jump target of each thunk is mapped to its known function
        when it is not mapped yet. Returns (addr, size, SimProcedure name) of the targets that were mapped.
        """

    def begin_irrational_starts(self, predetermined: set[int]) -> None:
        """Collect the function addresses that CFGBase._process_irrational_function_starts() walks in pairs."""

    def next_irrational_start(self, pos: int) -> tuple[int, int, int] | None:
        """
        The next pair of adjacent function addresses, at or after index ``pos``, that passes the checks of
        CFGBase._process_irrational_function_starts() before the first function is looked at as a Function: (index,
        first address, second address). The checks read the current CFG. None when no pair is left.
        """

    def traverse(
        self, starts: list[BlockKey], has_return: set[Any], progress: Callable[[int], Any] | None = None
    ) -> None:
        """_graph_bfs_custom() from each start in turn; progress(i) is called before each start."""

    def secondary_starts(self) -> tuple[list[BlockKey], bool]:
        """The secondary start nodes, sorted by address, and whether two of them share an address."""

    def function_node_keys(self, removed: set[int]) -> list[tuple[int, int, str | None]]:
        """
        (addr, size, SimProcedure name) of the CFG nodes, in node order, whose address is a known function or in
        removed.
        """

    def empty_functions(self) -> list[int]:
        """Addresses of the new functions without a startpoint."""

    def traversed_keys(self) -> list[BlockKey]: ...
    def updated_nonreturning(self) -> list[int]: ...
    def tail_calls(self) -> list[int]: ...
    def function_infos(self, start: int, count: int) -> list[tuple[int, dict[str, Any]]]:
        """Up to ``count`` of the info copies, in the order they were made and beginning with copy ``start``."""

    def take_functions(
        self, count: int
    ) -> list[tuple[int, FunctionGraph, bool, bool, bool | None, bool | None, dict[str, Any] | None]]:
        """
        Move the next ``count`` new functions out of the builder, in creation order: (addr, graph, is_syscall,
        is_simprocedure, is_plt or None, returning, last info copy or None). The list is empty when all are taken.
        The builder cannot traverse or map blocks after the first call.
        """

    def take_records(
        self,
        count: int,
        index: FunctionIndex,
        labels: dict[int, str],
        x87_funcs: dict[int, bool],
        prenormalize: bool,
        binary_name_of: Callable[[int], str | None],
        is_plt_of: Callable[[int], bool],
    ) -> (
        tuple[
            list[tuple[bytes, bytes]],
            list[int],
            list[tuple[int, FunctionGraph, bool, bool, bool | None, bool | None, dict[str, Any] | None]],
            list[int],
            list[int],
        ]
        | None
    ):
        """
        Like take_functions(), but the functions that are not hooked, not syscalls, and only have bool, int and str
        info values are returned as serialized records: (records as (LMDB key, serialized function), their addresses,
        the other functions as take_functions() returns them, the addresses of the records that are normalized, the
        addresses of the records that are PLT stubs). None when all are taken.

        The first call indexes the key functions of all info copies in ``index``. ``labels`` is ``dict(kb.labels)``
        and ``x87_funcs`` the dict of update_node_functions(). With ``prenormalize``, a record without blocks sharing
        an end address is stored as normalized. ``binary_name_of`` and ``is_plt_of`` are
        FunctionManager.get_binary_name_cached and FunctionManager.is_plt_cached.

        register_records() must be called before the next call.
        """

    def register_records(self, index: FunctionIndex, others: Sequence[FunctionCore]) -> None:
        """
        Register the functions of the last take_records() call in ``index``, in creation order, as
        FunctionManager._function_added() does. The addresses of the records are also added to the index.
        ``others`` are the Function objects of the functions that were not returned as records.
        """

    def take_callgraph(self) -> CallGraph:
        """Give up the callgraph of the new functions."""

    def update_node_functions(self, tracks_x87: bool = False) -> list[tuple[int, bool]]:
        """Set the function address of every CFG node whose address is mapped. With tracks_x87, return
        (function address, uses_x87_stack) of every function that has a node."""
