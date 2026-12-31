from collections.abc import Callable
from typing import Any

from angr.rustylib.recovery_functions import RecoveryFunctions
from angr.rustylib.vexlift import VexLifter

from .graph import CfgGraph
from .jobs import ScanState
from .returning import ReturningAnalyzer
from .scan import LinearSweepState, LoaderSnapshot

RUN_SLICE_END: int
RUN_FRONT_JOB: int
RUN_QUEUE_EMPTY: int
RUN_IJR_STAGE: int
RUN_SEED_STAGE: int
RUN_EH_PARSE_STAGE: int
RUN_DEFERRED_IJR_STAGE: int
RUN_NO_JOB: int

class AbortFlag:
    """``CFGFast._should_abort``, which the block scan reads before every job."""

    def __init__(self, value: bool = False) -> None: ...
    def get(self) -> bool: ...
    def set(self, value: bool) -> None: ...
    def __bool__(self) -> bool: ...
    def __eq__(self, other: object) -> bool: ...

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
        abort: AbortFlag,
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
    def set_queue_empty(
        self,
        analyzer: ReturningAnalyzer,
        completed_filter: int,
        seed_stage: tuple[bool, bool, bool, bool] | None = None,
        discard_overridden: bool = True,
    ) -> None:
        """
        Run the queue-empty stages here when ``run`` is told so. ``completed_filter`` is the
        ``ScanState.take_completed`` filter. ``seed_stage`` is ``(_use_eh_frame, _use_function_prologues,
        _force_complete_scan, _force_smart_scan)``, or None when CFGFast runs ``_queue_empty_seed_stage``.
        ``discard_overridden`` tells whether a subclass of CFGFast overrides ``_discard_constant_propagations``.
        """
    def run(self, cfg: Any, budget_ns: int | None = None, queue_empty: bool = False, resume: int = 0) -> int:
        """
        Process queued jobs until ``budget_ns`` has elapsed, the analysis is aborted or Python has to continue.

        :param queue_empty: Run the queue-empty stages here instead of returning ``RUN_QUEUE_EMPTY``.
        :param resume:      ``RUN_IJR_STAGE`` or ``RUN_EH_PARSE_STAGE`` to continue the queue-empty stages after
                            CFGFast ran this stage and the stage queued no job.
        :return:            One of the ``RUN_*`` codes.
        """
    def set_ijr(self, chain: Any, plt_all: bool, reverse_plt: list[int], indirect_jumps: dict[int, Any]) -> None:
        """
        Resolve indirect exits through the Rust resolver chain without escaping to ``_create_jobs`` where possible;
        ``plt_all``/``reverse_plt`` say where ``_resolve_plt`` would run.
        """

    @property
    def new_memory_data_addrs(self) -> list[int]:
        """The list that receives the addresses of the memory data that the scan records, in order."""

    def stats(self) -> dict[str, int]:
        """Counters of Rust-processed jobs and of escapes and callbacks by reason."""
