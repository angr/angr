from __future__ import annotations

import contextlib
import hashlib
import logging
import signal
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

import networkx

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.cfg import CFGBase, CFGFast
from angr.analyses.complete_calling_conventions import CompleteCallingConventionsAnalysis
from angr.enums import Flavors
from angr.knowledge_plugins.cfg import CFGModel
from angr.knowledge_plugins.functions.function import Function

from .decompiler import DecompilationStage, Decompiler

if TYPE_CHECKING:
    from .decompilation_cache import DecompilationCache
    from .presets import DecompilationPreset

_l = logging.getLogger(name=__name__)


class SecondPassOrder(Enum):
    """
    The order of the second decompilation pass of BinaryDecompiler.

    - `ROOT_TO_LEAF`: We decompile each caller before its callees.
    - `LEAF_TO_ROOT`: We decompile each callee before its callers, which is the order of the first pass.
    - `NONE`: We do not run the second pass.
    """

    ROOT_TO_LEAF = "root_to_leaf"
    LEAF_TO_ROOT = "leaf_to_root"
    NONE = "none"


class DecompilationStatus(Enum):
    """The decompilation status of a function in one pass."""

    OK = "ok"  # the decompiler produced code, or an AIL graph if the pass stops after Clinic
    NO_CODE = "no_code"  # the decompiler did not produce code or an AIL graph
    FAILED = "failed"  # the decompiler raised an exception
    TIMEOUT = "timeout"  # the decompiler exceeded the timeout
    NOT_RUN = "not_run"  # the function was not decompiled in this pass


@dataclass
class FunctionDecompilationRecord:
    """
    The decompilation record of a function in both passes.

    :ivar text:         The text of the final decompilation. It is the text of the second pass if the second pass
                        produced code.
    :ivar first_digest: The digest of the text of the first pass. None if the first pass did not generate code.
    :ivar changed_in_second_pass: True if both passes generated code and the text differs. False otherwise.
    """

    addr: int
    name: str
    first_status: DecompilationStatus = DecompilationStatus.NOT_RUN
    second_status: DecompilationStatus = DecompilationStatus.NOT_RUN
    first_time: float = 0.0
    second_time: float = 0.0
    errors: list[str] = field(default_factory=list)
    text: str | None = None
    first_digest: str | None = None
    changed_in_second_pass: bool = False
    has_code: bool = False


class _DecompilationTimeout(BaseException):
    """
    The exception that we raise when a decompilation exceeds the timeout.

    This exception derives from BaseException so that the `except Exception` handlers in the decompiler do not catch it.
    """


def _digest(text: str | None) -> str | None:
    return None if text is None else hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


class BinaryDecompiler(Analysis):
    """
    Decompile all functions in a binary in an order that propagates type information across functions.

    The decompiler infers types for each function separately. A function only sees the struct fields that it accesses,
    and it only sees a part of each global variable. The decompiler records what each function learned in the knowledge
    base and uses the recorded information when it decompiles the next function. BinaryDecompiler works in the following
    steps.

    1. We build the call tree. We collapse each recursion cycle in the call graph into one node and sort the resulting
       graph topologically. The roots of the call tree are the functions that no function calls. The leaves of the call
       tree are the functions that do not call any function.
    2. In the first pass, we decompile each callee before its callers. Each caller merges the struct layouts that its
       callees recovered for their arguments, and updates the prototypes of its callees with the merged types. The
       first pass stops after Clinic unless `first_pass_codegen` is set or there is no second pass.
    3. In the second pass, we decompile each caller before its callees. The merged types of arguments and global
       variables reach each callee before we decompile the callee again.

    The final decompilation of each function is in `kb.decompilations`.

    :ivar records:           The decompilation record of each function.
    :ivar call_tree:         The call graph of the functions that we decompile.
    :ivar first_pass_order:  The addresses of functions in the order of the first pass.
    :ivar second_pass_order: The addresses of functions in the order of the second pass.
    """

    def __init__(
        self,
        cfg: CFGBase | CFGModel | None = None,
        functions: Iterable[int | str | Function] | None = None,
        second_pass: SecondPassOrder | str = SecondPassOrder.ROOT_TO_LEAF,
        flavor: str = Flavors.DEFAULT_FLAVOR,
        preset: str | DecompilationPreset | None = None,
        timeout: float | None = None,
        complete_calling_conventions: bool = True,
        keep_text: bool = True,
        function_callback: Callable[[int, FunctionDecompilationRecord, Decompiler | None], None] | None = None,
        decompiler_kwargs: dict[str, Any] | None = None,
        clear_func_graphs: bool = True,
        first_pass_codegen: bool = False,
    ):
        """
        :param cfg:               The CFG to use. By default we use the most accurate CFG in the knowledge base, and we
                                  run CFGFast if the knowledge base has no CFG.
        :param functions:         The functions to decompile, as addresses, names, or Function objects. By default we
                                  decompile every function in the main object that has code.
        :param second_pass:       The order of the second pass.
        :param flavor:            The decompilation flavor.
        :param preset:            The decompilation preset.
        :param timeout:           The timeout of each Decompiler run in seconds. The timeout only works on the main
                                  thread and on platforms that have SIGALRM.
        :param complete_calling_conventions: Run CompleteCallingConventions before the first pass.
        :param keep_text:         Keep the final decompilation text of each function in its record.
        :param function_callback: A callback that we call after each Decompiler run with the function address, the
                                  record, and the Decompiler. The Decompiler is None if the run raised an exception.
        :param decompiler_kwargs: Additional keyword arguments for each Decompiler run.
        :param clear_func_graphs: Clear the function graphs after calling convention analysis and after each Decompiler
                                  run to reduce memory usage.
        :param first_pass_codegen: Generate code in the first pass. `changed_in_second_pass` of each record requires
                                  the code of the first pass, and a function keeps the code of the first pass if the
                                  second pass fails.
        """
        self._flavor = flavor
        self._preset = preset
        self._timeout = timeout
        self._keep_text = keep_text
        self._function_callback = function_callback
        self._decompiler_kwargs = dict(decompiler_kwargs) if decompiler_kwargs else {}
        self._clear_func_graphs = clear_func_graphs
        for reserved in ("func", "cfg", "flavor", "preset", "regen_clinic", "end_stage"):
            if reserved in self._decompiler_kwargs:
                raise TypeError(f"BinaryDecompiler sets the Decompiler argument {reserved!r} itself.")
        self.second_pass = SecondPassOrder(second_pass)
        self._first_pass_codegen = first_pass_codegen or self.second_pass is SecondPassOrder.NONE

        self._cfg: CFGModel = self._get_cfg(cfg)
        if complete_calling_conventions:
            self.project.analyses[CompleteCallingConventionsAnalysis].prep(kb=self.kb, fail_fast=self._fail_fast)(
                cfg=self._cfg, flavor=flavor, clear_func_graphs=clear_func_graphs
            )

        self.records: dict[int, FunctionDecompilationRecord] = {}
        self.call_tree: networkx.DiGraph = networkx.DiGraph()
        self.first_pass_order: list[int] = []
        self.second_pass_order: list[int] = []
        self._warned_timeout = False

        self._analyze(functions)

    #
    # Public methods
    #

    @property
    def roots(self) -> list[int]:
        """
        The addresses of the root functions of the call tree.

        Every function in a recursion cycle that no other function calls is a root function.
        """
        return sorted(n for n in self.call_tree if not any(p not in self._scc_of(n) for p in self.call_tree.pred[n]))

    @property
    def leaves(self) -> list[int]:
        """
        The addresses of the leaf functions of the call tree.

        A function that only calls functions in its own recursion cycle is a leaf function.
        """
        return sorted(n for n in self.call_tree if not any(s not in self._scc_of(n) for s in self.call_tree.succ[n]))

    @property
    def changed_in_second_pass(self) -> list[int]:
        """The addresses of the functions whose decompilation text changed in the second pass."""
        return sorted(addr for addr, rec in self.records.items() if rec.changed_in_second_pass)

    @property
    def failed(self) -> list[int]:
        """The addresses of the functions for which no pass produced code."""
        return sorted(addr for addr, rec in self.records.items() if not rec.has_code)

    def decompilation(self, func: int | str | Function) -> DecompilationCache | None:
        """Return the final decompilation of a function from the knowledge base."""
        addr = self._resolve_function(func).addr
        return self.kb.decompilations.get((addr, self._flavor), None)

    #
    # Analysis
    #

    def _get_cfg(self, cfg: CFGBase | CFGModel | None) -> CFGModel:
        if isinstance(cfg, CFGBase):
            return cfg.model
        if cfg is not None:
            return cfg
        model = self.kb.cfgs.get_most_accurate()
        if model is not None:
            return model
        _l.info("No CFG in the knowledge base; running CFGFast.")
        return (
            self.project.analyses[CFGFast]
            .prep(kb=self.kb, fail_fast=self._fail_fast)(normalize=True, data_references=True)
            .model
        )

    def _resolve_function(self, func: int | str | Function) -> Function:
        if isinstance(func, Function):
            return func
        resolved = (
            self.kb.functions.function(addr=func) if isinstance(func, int) else self.kb.functions.function(name=func)
        )
        if resolved is None:
            raise KeyError(f"No function {func!r} in the knowledge base.")
        return resolved

    def _is_decompilable(self, func: Function) -> bool:
        return (
            not func.is_plt
            and not func.is_simprocedure
            and not func.is_syscall
            and not func.is_alignment
            and self.project.loader.main_object.contains_addr(func.addr)
            and bool(func.block_addrs_set)
        )

    def _select_functions(self, functions: Iterable[int | str | Function] | None) -> list[int]:
        if functions is None:
            return sorted(addr for addr, func in self.kb.functions.items() if self._is_decompilable(func))
        selected = set()
        for f in functions:
            func = self._resolve_function(f)
            if func.is_plt or func.is_simprocedure or func.is_syscall:
                _l.warning("Skipping %r: it has no code to decompile.", func)
                continue
            selected.add(func.addr)
        return sorted(selected)

    def _build_call_tree(self, func_addrs: list[int]) -> None:
        wanted = set(func_addrs)
        tree = networkx.DiGraph()
        tree.add_nodes_from(func_addrs)
        for src, dst in self.kb.functions.callgraph.edges():
            if src in wanted and dst in wanted and src != dst:
                tree.add_edge(src, dst)
        self.call_tree = tree

        # we collapse recursion cycles and sort callees before callers. We break ties by the lowest address in each
        # recursion cycle to make the order deterministic.
        condensed = networkx.condensation(tree)
        members = {n: self._cycle_order(tree, condensed.nodes[n]["members"]) for n in condensed}
        self._scc = {addr: frozenset(ms) for n, ms in members.items() for addr in ms}
        callees_first = networkx.lexicographical_topological_sort(
            condensed.reverse(copy=False), key=lambda n: min(members[n])
        )

        # `members` lists the functions of each recursion cycle with callers first, so the first pass visits them in the
        # reversed order
        self.first_pass_order = [addr for n in callees_first for addr in reversed(members[n])]
        if self.second_pass is SecondPassOrder.ROOT_TO_LEAF:
            self.second_pass_order = list(reversed(self.first_pass_order))
        elif self.second_pass is SecondPassOrder.LEAF_TO_ROOT:
            self.second_pass_order = list(self.first_pass_order)
        else:
            self.second_pass_order = []

    @staticmethod
    def _cycle_order(tree: networkx.DiGraph, cycle: set[int]) -> list[int]:
        """
        Order the functions in a recursion cycle with callers first.

        We walk the recursion cycle depth-first, and we start from the functions that are called from outside the
        recursion cycle.
        """
        if len(cycle) == 1:
            return list(cycle)
        entries = sorted(m for m in cycle if any(p not in cycle for p in tree.pred[m])) or [min(cycle)]
        order: list[int] = []
        seen: set[int] = set()
        for entry in entries:
            stack = [entry]
            while stack:
                node = stack.pop()
                if node in seen:
                    continue
                seen.add(node)
                order.append(node)
                stack.extend(sorted((s for s in tree.succ[node] if s in cycle and s not in seen), reverse=True))
        order.extend(sorted(cycle - seen))
        return order

    def _scc_of(self, addr: int) -> frozenset[int]:
        return self._scc.get(addr, frozenset((addr,)))

    def _analyze(self, functions: Iterable[int | str | Function] | None) -> None:
        func_addrs = self._select_functions(functions)
        self._build_call_tree(func_addrs)
        for addr in func_addrs:
            self.records[addr] = FunctionDecompilationRecord(addr=addr, name=self.kb.functions[addr].name)

        total = len(self.first_pass_order) + len(self.second_pass_order)
        done = 0
        for pass_idx, order in ((1, self.first_pass_order), (2, self.second_pass_order)):
            for addr in order:
                self._update_progress(
                    100.0 * done / total if total else 100.0,
                    text=f"Pass {pass_idx}/{1 if not self.second_pass_order else 2}: {self.records[addr].name}",
                )
                self._decompile(addr, pass_idx)
                done += 1
        self._finish_progress()

    def _decompile(self, addr: int, pass_idx: int) -> None:
        rec = self.records[addr]
        func = self.kb.functions[addr]
        dec: Decompiler | None = None
        gen_code = pass_idx > 1 or self._first_pass_codegen
        kwargs = dict(self._decompiler_kwargs)
        if not gen_code:
            # the second pass does not use the Clinic of the first pass
            kwargs["update_cache"] = False
        t0 = time.perf_counter()
        try:
            with self._time_budget():
                dec = self.project.analyses[Decompiler].prep(kb=self.kb, fail_fast=self._fail_fast)(
                    func,
                    cfg=self._cfg,
                    flavor=self._flavor,
                    preset=self._preset,
                    # the second pass must not reuse the cached Clinic of the first pass
                    regen_clinic=pass_idx > 1,
                    end_stage=DecompilationStage.CODEGEN if gen_code else DecompilationStage.CLINIC,
                    **kwargs,
                )
            text = dec.codegen.text if dec.codegen is not None else None
            ok = text is not None if gen_code else (dec.clinic is not None and dec.clinic.graph is not None)
            status = DecompilationStatus.OK if ok else DecompilationStatus.NO_CODE
            rec.errors.extend(f"pass {pass_idx}: {err.format()}" for err in dec.errors)
        except _DecompilationTimeout:
            text, status = None, DecompilationStatus.TIMEOUT
            rec.errors.append(f"pass {pass_idx}: timed out after {self._timeout} seconds")
            _l.warning("Decompiling %r timed out in pass %d.", func, pass_idx)
        except Exception as ex:  # pylint:disable=broad-exception-caught
            if self._fail_fast:
                raise
            text, status = None, DecompilationStatus.FAILED
            rec.errors.append(f"pass {pass_idx}: {type(ex).__name__}: {ex}")
            _l.warning("Decompiling %r failed in pass %d.", func, pass_idx, exc_info=True)
        elapsed = time.perf_counter() - t0
        rec.has_code |= text is not None

        if pass_idx == 1:
            rec.first_status, rec.first_time = status, elapsed
            rec.first_digest = _digest(text)
            if text is not None and self._keep_text:
                rec.text = text
        else:
            rec.second_status, rec.second_time = status, elapsed
            if text is not None:
                rec.changed_in_second_pass = rec.first_digest is not None and _digest(text) != rec.first_digest
                if self._keep_text:
                    rec.text = text

        if self._function_callback is not None:
            self._function_callback(addr, rec, dec)

        if self._clear_func_graphs:
            self._clear_function_graphs(addr)

    def _clear_function_graphs(self, addr: int) -> None:
        """
        Clear the graphs of a function and the graphs of its callers. Each Decompiler run builds the graphs of the
        function and may build the graphs of its callers. We do not load spilled functions.
        """
        functions = self.kb.functions
        callgraph = functions.callgraph
        addrs = {addr}
        if addr in callgraph:
            addrs.update(callgraph.predecessors(addr))
        for func_addr in addrs:
            func = functions.cached_function(func_addr)
            if func is not None and func.has_cached_transition_graphs:
                func.clear_cache()

    @contextlib.contextmanager
    def _time_budget(self):
        if not self._timeout:
            yield
            return
        if not hasattr(signal, "SIGALRM") or threading.current_thread() is not threading.main_thread():
            if not self._warned_timeout:
                _l.warning("The per-function timeout needs SIGALRM on the main thread; decompiling without it.")
                self._warned_timeout = True
            yield
            return

        started = time.perf_counter()
        old_delay, old_interval = signal.getitimer(signal.ITIMER_REAL)
        old_deadline = started + old_delay if old_delay else None
        deadline = started + self._timeout

        def arm(now):
            next_deadline = min(deadline, old_deadline) if old_deadline is not None else deadline
            signal.setitimer(signal.ITIMER_REAL, max(next_deadline - now, 1e-6))

        def dispatch(signum, frame):
            nonlocal old_deadline
            now = time.perf_counter()
            if old_deadline is not None and old_deadline <= deadline and now >= old_deadline:
                # we must update `old_deadline` before we call the previous handler, because the previous handler may
                # raise an exception
                if old_interval:
                    old_deadline += (int((now - old_deadline) / old_interval) + 1) * old_interval
                else:
                    old_deadline = None
                if callable(old_handler):
                    old_handler(signum, frame)
                elif old_handler == signal.SIG_DFL:
                    signal.signal(signal.SIGALRM, signal.SIG_DFL)
                    signal.raise_signal(signal.SIGALRM)
                now = time.perf_counter()
            if now >= deadline:
                raise _DecompilationTimeout
            arm(now)

        old_handler = signal.signal(signal.SIGALRM, dispatch)
        try:
            arm(started)
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
            if old_deadline is not None:
                signal.setitimer(signal.ITIMER_REAL, max(old_deadline - time.perf_counter(), 1e-6), old_interval)


AnalysesHub.register_default("BinaryDecompiler", BinaryDecompiler)
