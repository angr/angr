from collections.abc import Callable
from typing import Any

from .cfg.scan import LoaderSnapshot
from .vexlift import VexLifter

class ResolverChain:
    """
    CFGFast's two resolver lists, each entry either a Rust resolver (with its Python instance as the twin it declines
    to) or the Python resolver itself, dispatched in list order with the Python loops' semantics.
    """

    def __init__(
        self,
        lifter: VexLifter,
        snapshot: LoaderSnapshot,
        ctx: dict[str, Any],
        rust_precheck: bool,
        timeless: list[tuple[str | None, Any]],
        deferred: list[tuple[str | None, Any]],
    ) -> None:
        """``ctx`` is built by ``angr.analyses.cfg.indirect_jump_resolvers.rust.build_chain``."""

    def rust_kinds(self) -> tuple[list[str], list[str]]: ...
    def write_back_resolved(self, cfg: Any, jump: Any, by: Any, targets: Any) -> bool:
        """
        Record the resolved targets of an indirect jump as `CFGFast._indirect_jump_resolved` does, and queue the jobs
        of the targets in Rust.

        :return: True if the targets were recorded. False if this run cannot queue the jobs in Rust, in which case
                 nothing is changed.
        """

    def resolve_timeless(
        self,
        cfg: Any,
        addr: int,
        func_addr: int,
        block: Any,
        jumpkind: str,
        block_addr: int,
        block_size: int,
        block_nstmts: int,
    ) -> tuple[bool, Any]:
        """``_resolve_indirect_jump_timelessly``: the pre-check, then the timeless resolvers."""

    def resolve_deferred(self, cfg: Any, jump: Any, func_graph_complete: bool = True) -> tuple[bool, Any, Any, bool]:
        """``_process_one_indirect_jump``'s resolver loop: ``(resolved, resolved_by, targets, deferred)``."""

    def resolve_pending(self, cfg: Any, release_gil: Callable[[int, int, float], None] | None = None) -> set[int]:
        """
        ``_process_unresolved_indirect_jumps``: resolve and write back every pending jump in address order;
        ``release_gil(idx, 50, 1e-6)`` is called before each one when given.
        """

    def publish(self, cfg: Any) -> None:
        """Publish Rust-owned resolver state (``kb.propagations`` FCP models). For tests."""

    def functions_completed(self, func_addrs: list[int]) -> None:
        """The resolvers drop what they cached for these functions."""

    def cached_functions(self) -> list[int]:
        """The functions that a resolver holds a cached result for. For tests."""

    def stats(self) -> dict[str, int]: ...

class FcpTableView:
    """A published Rust FCP table; ``rows()`` gives ``((block_addr, stmt_idx, ins_addr), [(var, value)])``."""

    def rows(self) -> list[tuple[tuple[int, int, int], list[tuple[tuple[str, int, int], int]]]]: ...
    def __len__(self) -> int: ...

class CvmMapping:
    """``ConstantValueManager.mapping`` as a Rust FCP table."""

    def reg(self, block_addr: int, stmt_idx: int, ins_addr: int, offset: int, size: int) -> int | None:
        """``mapping[CodeLocation(block_addr, stmt_idx, ins_addr=ins_addr)][VEXReg(offset, size)]``, or None."""

    def rows(self) -> list[tuple[tuple[int, int, int], list[tuple[tuple[str, int, int], int]]]]: ...

class FcpService:
    """The Rust FCP that ConstantValueManager uses during a CFGFast run (separate from the resolver chain)."""

    def __init__(self, lifter: VexLifter, snapshot: LoaderSnapshot, ctx: dict[str, Any]) -> None: ...
    def cvm_mapping(self, cfg: Any, func_addr: int, ij_addr: int) -> CvmMapping | str:
        """``ConstantValueManager._build_mapping`` in Rust, or the reason the Python implementation must run."""

    def stats(self) -> dict[str, int]: ...

def jt_trace_addr(*addrs: int) -> None:
    """Trace every resolution of the jumps at `addrs` during a run. Call it without an address to stop the trace."""

def jt_trace_take() -> list[str]:
    """Get the lines that the trace has collected so far."""
