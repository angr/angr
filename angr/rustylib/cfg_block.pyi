from collections.abc import Callable
from typing import Any

from .cfg_graph import CfgGraph
from .cfg_jobs import ScanState
from .cfg_scan import LinearSweepState, LoaderSnapshot
from .recovery_functions import RecoveryFunctions
from .vexlift import VexLifter

class BlockScanner:
    """CFGFast's per-block scan in Rust; Python handles the jobs and successors it hands back."""

    def __init__(
        self,
        cfg: Any,
        scan: ScanState,
        graph: CfgGraph,
        store: RecoveryFunctions,
        lifter: VexLifter,
        snapshot: LoaderSnapshot,
        sweep: LinearSweepState,
        resolver: Callable[[int], Any],
        syscall: tuple,
        exc_by_end: list[tuple[int, int | None]],
        memory_data_sorts: list[str],
        arch_registers: dict[str, tuple[int, int]],
        arm_options: tuple[bool, bool, bool] | None,
    ) -> None: ...
    def set_cfb(self, enabled: bool) -> None:
        """
        Hand each new node to the CFBlanket at every flush: into the store that `cfg._cfb_scan_args()` returns, then
        `cfg._cfb_deliver_events()`.
        """
    def set_extern_jobs(self, enabled: bool) -> None:
        """
        Process the jobs at hooked addresses whose node exists and is traced here instead of in
        ``CFGFast._scan_procedure``.
        """
    def run(self, cfg: Any, budget_ns: int | None = None) -> bool:
        """
        Process queued jobs until the queue is empty or ``budget_ns`` has elapsed (False), or the front job needs
        Python (True; it is still queued and untouched).
        """
    def set_ijr(self, chain: Any, plt_all: bool, reverse_plt: list[int], indirect_jumps: dict[int, Any]) -> None:
        """
        Resolve indirect exits through the Rust resolver chain without escaping to ``_create_jobs`` where possible;
        ``plt_all``/``reverse_plt`` say where ``_resolve_plt`` would run.
        """

    def take_new_memory_data_addrs(self) -> list[int]:
        """The addresses of the memory data that the scan recorded since the last call, in order."""

    def stats(self) -> dict[str, int]:
        """Counters of Rust-processed jobs and of escapes and callbacks by reason."""
