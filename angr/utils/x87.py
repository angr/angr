from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary

from pyvex import IRSB
from pyvex.expr import Binop, Const, Get, GetI, RdTmp, Unop
from pyvex.stmt import Dirty, Put, WrTmp

from angr.calling_conventions import SimLyingRegArg, SimRegArg
from angr.engines.vex.lifter import VEXLifter
from angr.rustylib.function_graph import EdgeKind
from angr.rustylib.x87 import X87BlockTracker
from angr.sim_type import SimTypeFloat

if TYPE_CHECKING:
    from angr.codenode import CodeNode
    from angr.knowledge_base import KnowledgeBase
    from angr.knowledge_plugins.functions import Function
    from angr.project import Project


# functions larger than this are not scanned for their net x87 stack effect
MAX_FUNCTION_BLOCKS = 256
# nested function scans beyond this depth conservatively produce an unknown result
MAX_INTERPROCEDURAL_DEPTH = 64
# A model whose block limit of callees is smaller than this always checks the callee facts of a stored scan result
MIN_CALLEE_BLOCKS_FOR_UNCHECKED_REUSE = 32
# the number of scan results that we store for each function and each setting
MAX_STORED_RESULTS = 8

# Dirty helpers after which ftop is unknown. Each name follows "dirtyhelper_" in the name of the callee.
# Remember to update `UNKNOWN_HELPERS` in native/angr/src/x87.rs and `x87_state_helpers` in pyvex.
X87_UNKNOWN_HELPERS = frozenset({"FLDENV", "FRSTOR", "FRSTORS", "FXRSTOR", "XRSTOR_COMPONENT_0"})
# Dirty helpers that empty the x87 register stack.
# Remember to update `RESET_HELPERS` in native/angr/src/x87.rs and `x87_state_helpers` in pyvex.
X87_RESET_HELPERS = frozenset({"FINIT", "FSAVE", "FNSAVE", "FNSAVES"})

_BLOCK_TRACKERS: WeakKeyDictionary[Project, X87BlockTracker | None] = WeakKeyDictionary()


def _get_block_tracker(project: Project) -> X87BlockTracker | None:
    """
    :return: The block tracker of the project, or None if the project does not have an x87 register stack or does
             not lift blocks with libVEX.
    """
    if project in _BLOCK_TRACKERS:
        return _BLOCK_TRACKERS[project]
    tracker = None
    registers = project.arch.registers
    engine = project.factory.default_engine
    if "ftop" in registers and isinstance(engine, VEXLifter):
        ftop_offset, ftop_size = registers["ftop"]
        tracker = X87BlockTracker(
            project.arch,
            ftop_offset=ftop_offset,
            ftop_size=ftop_size,
            array_bases=[registers[name][0] for name in ("fpreg", "fptag") if name in registers],
            opt_level=engine._default_opt_level,
            strict_block_end=engine.default_strict_block_end,
        )
    _BLOCK_TRACKERS[project] = tracker
    return tracker


class X87Tracker:
    """
    Forward-tracks the x87 stack pointer ``ftop`` through the statements of one VEX block, together with the tmps
    derived from it. Values are 32-bit masked; ``ftop`` becomes None once it cannot be determined.
    """

    def __init__(self, irsb: IRSB, ftop: int, ftop_off: int, ftop_size: int, array_bases: tuple[int, ...] = ()):
        self.irsb = irsb
        self.ftop: int | None = ftop
        self._ftop_off = ftop_off
        self._ftop_size = ftop_size
        self._array_bases = array_bases
        self._tmps: dict[int, int] = {}
        # tmps holding an unknown 1Uto32(cond)
        self._flag_tmps: set[int] = set()
        # number of caller-pushed x87 slots read (st(0)..st(n-1) at the function entry)
        self.incoming_depth = 0

    def eval(self, expr) -> int | None:
        if isinstance(expr, RdTmp):
            return self._tmps.get(expr.tmp)
        if isinstance(expr, Const):
            return expr.con.value
        if isinstance(expr, Get):
            return self.ftop if expr.offset == self._ftop_off else None
        if isinstance(expr, Binop) and expr.op in ("Iop_Add32", "Iop_Sub32"):
            a, b = self.eval(expr.args[0]), self.eval(expr.args[1])
            if (
                a is not None
                and b is None
                and expr.op == "Iop_Sub32"
                and isinstance(expr.args[1], RdTmp)
                and expr.args[1].tmp in self._flag_tmps
            ):
                # VEX fptan: ftop - 1Uto32(in_range). Assume the push happened; the out-of-range case only sets
                # C2 and leaves the stack alone, which compiled code never relies on without testing C2.
                b = 1
            if a is None or b is None:
                return None
            return (a + b if expr.op == "Iop_Add32" else a - b) & 0xFFFFFFFF
        return None

    def step(self, stmt) -> bool:
        """Process one statement; False once ftop is unknown."""
        if isinstance(stmt, WrTmp):
            if isinstance(stmt.data, GetI) and stmt.data.descr.base in self._array_bases:
                self._check_incoming(stmt.data)
            v = self.eval(stmt.data)
            if v is None:
                self._tmps.pop(stmt.tmp, None)
            else:
                self._tmps[stmt.tmp] = v
            if isinstance(stmt.data, Unop) and stmt.data.op == "Iop_1Uto32":
                self._flag_tmps.add(stmt.tmp)
        elif isinstance(stmt, Put):
            if (
                stmt.offset < self._ftop_off + self._ftop_size
                and self._ftop_off < stmt.offset + stmt.data.result_size(self.irsb.tyenv) // 8
            ):
                self.ftop = self.eval(stmt.data)
                return self.ftop is not None
        elif isinstance(stmt, Dirty):
            helper = stmt.cee.name.partition("dirtyhelper_")[2]
            if helper in X87_UNKNOWN_HELPERS:
                self.ftop = None
                return False
            if helper in X87_RESET_HELPERS:
                self.ftop = 0
        return True

    def _check_incoming(self, get: GetI) -> None:
        # ftop is 0 at the function entry: slots 0-3 hold the caller's values, the function pushes into 7, 6, ...
        ix = self.eval(get.ix)
        if ix is None or self.ftop is None:
            return
        slot = (ix + get.bias) % 8
        if slot < 4:
            self.incoming_depth = max(self.incoming_depth, slot + 1)


class X87StackModel:
    """
    Net effects of functions and calls on the x87 stack pointer ``ftop`` (0 at a function entry), obtained by
    forward-tracking ``ftop`` through VEX blocks. A callee's effect comes from its prototype (an x87 FP return
    pushes one value) or, failing that, from its own code.

    :ivar assume_balanced:  Treat a callee whose effect cannot be determined as leaving the stack balanced.
    """

    def __init__(
        self,
        project: Project,
        kb: KnowledgeBase,
        callee_deltas: dict[int, int | None] | None = None,
        max_blocks: int = MAX_FUNCTION_BLOCKS,
        max_callee_blocks: int = MAX_FUNCTION_BLOCKS,
        assume_balanced: bool = False,
    ):
        self.project = project
        self.kb = kb
        self.assume_balanced = assume_balanced
        self._ftop: tuple[int, int] | None = project.arch.registers.get("ftop")
        self._max_blocks = max_blocks
        self._max_callee_blocks = max_callee_blocks
        self._callee_deltas: dict[int, int | None] = callee_deltas if callee_deltas is not None else {}
        self._callee_x87_args_cache: dict[int, int] = {}
        self._scan_depth = 0
        # the callee facts that each running scan has read
        self._callee_facts: list[dict[tuple[str, int], int | None]] = []
        # The callees whose cached facts only depend on the code and the prototypes of functions. Each callee maps to
        # the number of nested scans that computing the fact took. A callee whose own scan has not finished is in
        # neither dict, so reading its fact counts in `_unclean_reads`.
        self._clean_deltas: dict[int, int] = {}
        self._clean_x87_args: dict[int, int] = {}
        # the number of times that a scan read a fact that is not in `_clean_deltas` or `_clean_x87_args`, or gave
        # up at the depth limit
        self._unclean_reads = 0
        # the deepest nested scan that the running scans have reached or reused
        self._deepest_scan = 0

        self._block_tracker = _get_block_tracker(project)
        engine = project.factory.default_engine
        self._lifts_directly = (
            self._block_tracker is not None
            and isinstance(engine, VEXLifter)
            and not engine.selfmodifying_code
            and not project.kb.patches.has_patches()
        )
        self._backer: tuple[int, bytes | bytearray] | None = None
        self._result_key = "balanced" if assume_balanced else "unbalanced"

    @staticmethod
    def prototype_returns_x87(func: Function) -> bool:
        if func.prototype is None or not isinstance(func.prototype.returnty, SimTypeFloat):
            return False
        cc = func.calling_convention
        # a concrete (non-lying) FP return register means the value is not returned on the x87 stack
        return cc is None or not isinstance(cc.FP_RETURN_VAL, SimRegArg) or isinstance(cc.FP_RETURN_VAL, SimLyingRegArg)

    @staticmethod
    def prototype_delta(func: Function) -> int | None:
        """The net effect on ftop declared by the function's prototype (x87 arguments popped, x87 return pushed)."""
        cc = func.calling_convention
        x87_args = cc.x87_args if cc is not None else 0
        returns_x87 = X87StackModel.prototype_returns_x87(func)
        if not x87_args and not returns_x87:
            return None
        return x87_args - (1 if returns_x87 else 0)

    def callee_delta(self, callee_addr: int) -> int | None:
        """
        The callee's net effect on ftop (-1: returns a value on the x87 stack; +1: pops its x87 argument), or None
        when it cannot be determined.
        """
        if callee_addr in self._callee_deltas:
            if callee_addr in self._clean_deltas:
                self._deepest_scan = max(self._deepest_scan, self._scan_depth + self._clean_deltas[callee_addr])
            else:
                self._unclean_reads += 1
            return self._callee_deltas[callee_addr]
        self._callee_deltas[callee_addr] = None  # recursion guard
        unclean_reads, deepest_scan = self._unclean_reads, self._deepest_scan
        self._deepest_scan = self._scan_depth
        try:
            result: int | None = None
            callee = self.kb.functions.function(addr=callee_addr)
            if callee is not None:
                result = self.prototype_delta(callee)
                if result is None and not callee.is_simprocedure and not callee.is_plt and callee.block_addrs_set:
                    result = self.function_delta(callee, self._max_callee_blocks)
        finally:
            depth = self._deepest_scan - self._scan_depth
            self._deepest_scan = max(deepest_scan, self._deepest_scan)
        self._callee_deltas[callee_addr] = result
        if self._unclean_reads == unclean_reads:
            self._clean_deltas[callee_addr] = depth
        return result

    def function_delta(self, func: Function, max_blocks: int | None = None) -> int | None:
        """The function's net effect on ftop, or None if unknown or path-dependent."""
        return self._delta_of(self.ret_ftops(func, max_blocks))

    @staticmethod
    def _delta_of(ret_ftops: dict[int, int | None] | None) -> int | None:
        if ret_ftops is None or len(set(ret_ftops.values())) != 1:
            return None
        value = next(iter(ret_ftops.values()))
        if value is None:
            return None
        return value - 8 if value > 4 else value

    @staticmethod
    def callee_facts_by_setting(func: Function) -> list[tuple[frozenset[int | None], frozenset[int]]]:
        """
        The net effects on ftop and the numbers of x87 arguments that callers of `func` may see, for models that
        assume balanced callees and for models that do not. The prototype of `func` decides each fact when it
        declares the fact. Otherwise a caller may have seen any stored scan result of `func`, and a model with a
        smaller block limit of callees sees an unknown effect and no x87 arguments.
        """
        declared_delta = X87StackModel.prototype_delta(func)
        cc = func.calling_convention
        declared_x87_args = cc.x87_args if cc is not None and func.prototype is not None else None
        results = func.info.get("x87_ret_ftops") or {}
        over_limit = len(func.block_addrs_set) > MIN_CALLEE_BLOCKS_FOR_UNCHECKED_REUSE
        facts = []
        for key in ("balanced", "unbalanced"):
            deltas: set[int | None] = set()
            x87_arg_counts: set[int] = set()
            for result in results.get(key, ()):
                ret_ftops = dict(map(tuple, result["ret_ftops"]))
                deltas.add(X87StackModel._delta_of(ret_ftops))
                classified = X87StackModel.classify_x87_args(ret_ftops, result["incoming_depth"])
                x87_arg_counts.add(classified[0] if classified is not None else 0)
            if over_limit or not deltas:
                deltas.add(None)
                x87_arg_counts.add(0)
            facts.append(
                (
                    frozenset(deltas if declared_delta is None else {declared_delta}),
                    frozenset(x87_arg_counts if declared_x87_args is None else {declared_x87_args}),
                )
            )
        return facts

    @staticmethod
    def classify_x87_args(ret_ftops: dict[int, int | None] | None, depth: int) -> tuple[int, bool] | None:
        """
        Values the function takes on the x87 stack (MSVC _CI* helpers take st(0); _ftol takes and pops st(0)), under
        the convention that the callee pops all of them, from the result of scan.

        :return: The number of x87 arguments and whether the function returns a value in st(0) (in place of its
                 popped arguments), or None when it takes no x87 arguments or its stack effect is inconsistent.
        """
        if not depth or not ret_ftops:
            return None
        values = set(ret_ftops.values())
        if len(values) != 1:
            return None
        ftop = next(iter(values))
        if ftop == depth % 8:
            return depth, False
        if ftop == (depth - 1) % 8:
            return depth, True
        return None

    def ret_ftops(self, func: Function, max_blocks: int | None = None) -> dict[int, int | None] | None:
        """
        ftop at each return site of the function (keyed by block address; None where unknown), or None when the
        function is too large to scan.
        """
        return self.scan(func, max_blocks)[0]

    def _callee_fact(self, kind: str, target: int) -> int | None:
        """
        Read the net effect on ftop or the number of x87 arguments of a callee for the running scan.
        """
        value = self.callee_delta(target) if kind == "delta" else self._callee_x87_args(target)
        if self._callee_facts:
            self._callee_facts[-1].setdefault((kind, target), value)
        return value

    def _apply_callee(self, target: int | None, ftop: int) -> int | None:
        delta = self._callee_fact("delta", target) if isinstance(target, int) else None
        if delta is None and self.assume_balanced:
            delta = 0
        return None if delta is None else (ftop + delta) % 8

    def _callee_x87_args(self, target: int) -> int:
        if target in self._callee_x87_args_cache:
            if target in self._clean_x87_args:
                self._deepest_scan = max(self._deepest_scan, self._scan_depth + self._clean_x87_args[target])
            else:
                self._unclean_reads += 1
            return self._callee_x87_args_cache[target]
        self._callee_x87_args_cache[target] = 0  # recursion guard
        unclean_reads, deepest_scan = self._unclean_reads, self._deepest_scan
        self._deepest_scan = self._scan_depth
        try:
            n = 0
            callee = self.kb.functions.function(addr=target)
            if callee is not None:
                if callee.calling_convention is not None and callee.prototype is not None:
                    n = callee.calling_convention.x87_args
                elif not callee.is_simprocedure and not callee.is_plt and callee.block_addrs_set:
                    r = self.classify_x87_args(*self.scan(callee, self._max_callee_blocks))
                    n = r[0] if r is not None else 0
        finally:
            depth = self._deepest_scan - self._scan_depth
            self._deepest_scan = max(deepest_scan, self._deepest_scan)
        self._callee_x87_args_cache[target] = n
        if self._unclean_reads == unclean_reads:
            self._clean_x87_args[target] = depth
        return n

    def _passed_incoming_depth(self, target: int, ftop: int) -> int:
        """How many of our own incoming x87 slots a callee takes as its x87 arguments."""
        depth = 0
        x87_args = self._callee_fact("x87_args", target)
        assert x87_args is not None
        for i in range(x87_args):
            slot = (ftop + i) % 8
            if slot < 4:
                depth = max(depth, slot + 1)
        return depth

    def _tail_call_target(self, func: Function, node) -> int | None:
        for dst, data in func.transition_out_edges(node):
            if (
                data.get("type") == "transition"
                and data.get("outside", False)
                and dst.addr != func.addr
                and self.kb.functions.contains_addr(dst.addr)
            ):
                return dst.addr
        return None

    def scan(self, func: Function, max_blocks: int | None = None) -> tuple[dict[int, int | None] | None, int]:
        """
        :return: ftop at each return site (see ret_ftops), and how many x87 slots the function reads that it did not
                 push (values passed on the x87 stack, as by MSVC's _CI* and _ftol helpers).
        """
        if self._scan_depth >= MAX_INTERPROCEDURAL_DEPTH:
            self._unclean_reads += 1
            return None, 0
        self._scan_depth += 1
        self._deepest_scan = max(self._deepest_scan, self._scan_depth)
        try:
            return self._scan(func, max_blocks)
        finally:
            self._scan_depth -= 1

    def _scan(self, func: Function, max_blocks: int | None = None) -> tuple[dict[int, int | None] | None, int]:
        if self._ftop is None:
            return None, 0
        if len(func.block_addrs_set) > (self._max_blocks if max_blocks is None else max_blocks):
            return None, 0
        stored = self._stored_result(func)
        if stored is not None:
            return stored

        self._callee_facts.append({})
        unclean_reads, deepest_scan = self._unclean_reads, self._deepest_scan
        self._deepest_scan = self._scan_depth
        try:
            ret_vals, incoming_depth = self._scan_blocks(func)
        finally:
            callee_facts = self._callee_facts.pop()
            depth = self._deepest_scan - self._scan_depth
            self._deepest_scan = max(deepest_scan, self._deepest_scan)
        if ret_vals is not None:
            clean = self._unclean_reads == unclean_reads
            self._store_result(func, ret_vals, incoming_depth, callee_facts, clean, depth)
        return ret_vals, incoming_depth

    @staticmethod
    def _graph_fingerprint(func: Function) -> list[int]:
        graph = func._graph
        return [graph.number_of_edges(), graph.local_count(), graph.local_size()]

    def _stored_result(self, func: Function) -> tuple[dict[int, int | None], int] | None:
        """
        :return: A scan result in `func.info` that still holds, or None if there is no such result.
        """
        results = func.info.get("x87_ret_ftops")
        if results is None:
            return None
        fingerprint = self._graph_fingerprint(func)
        # we never update a list of results in place
        candidates = results.get(self._result_key, ())

        # A clean result only depends on the code and the prototypes of functions. It still holds if no x87 fact of
        # a prototype has changed since we checked it, and if the scan would not reach the depth limit from here.
        version = self.kb.functions.x87_facts_version
        if self._max_callee_blocks >= MIN_CALLEE_BLOCKS_FOR_UNCHECKED_REUSE:
            for result in candidates:
                if (
                    result["clean"]
                    and result["checked_at"] == version
                    and result["max_callee_blocks"] == self._max_callee_blocks
                    and result["graph"] == fingerprint
                    and self._scan_depth + result["depth"] <= MAX_INTERPROCEDURAL_DEPTH
                ):
                    self._deepest_scan = max(self._deepest_scan, self._scan_depth + result["depth"])
                    return dict(map(tuple, result["ret_ftops"])), result["incoming_depth"]

        # A scan reads the same callee facts as the scan of a stored result until an answer differs. We read the
        # callee facts of each result in the order in which its scan read them and stop at the first answer that
        # differs, so we only read facts that a scan of the function would read now.
        deepest_scan = self._deepest_scan
        for result in candidates:
            if result["graph"] != fingerprint:
                continue
            unclean_reads = self._unclean_reads
            self._deepest_scan = self._scan_depth
            holds = True
            for kind, target, value in result["callees"]:
                current = self.callee_delta(target) if kind == "delta" else self._callee_x87_args(target)
                if current != value:
                    holds = False
                    break
            depth = self._deepest_scan - self._scan_depth
            deepest_scan = self._deepest_scan = max(deepest_scan, self._deepest_scan)
            if holds:
                if self._unclean_reads == unclean_reads:
                    self._mark_clean(func, result, depth)
                return dict(map(tuple, result["ret_ftops"])), result["incoming_depth"]
        return None

    def _mark_clean(self, func: Function, result: dict[str, Any], depth: int) -> None:
        results: dict[str, Any] = dict(func.info["x87_ret_ftops"])
        entries = list(results.get(self._result_key, ()))
        # reading the callee facts may have replaced the result
        for i, entry in enumerate(entries):
            if entry is result:
                entries[i] = {
                    **result,
                    "checked_at": self.kb.functions.x87_facts_version,
                    "clean": True,
                    "depth": depth,
                    "max_callee_blocks": self._max_callee_blocks,
                }
                results[self._result_key] = entries
                func.info["x87_ret_ftops"] = results
                return

    def _store_result(
        self,
        func: Function,
        ret_vals: dict[int, int | None],
        incoming_depth: int,
        callee_facts: dict[tuple[str, int], int | None],
        clean: bool,
        depth: int,
    ) -> None:
        fingerprint = self._graph_fingerprint(func)
        results: dict[str, Any] = dict(func.info.get("x87_ret_ftops", {}))
        entries = [entry for entry in results.get(self._result_key, ()) if entry["graph"] == fingerprint]
        if len(entries) >= MAX_STORED_RESULTS:
            # callers that reuse results without checking callee facts rely on the clean results
            del entries[next((i for i, entry in enumerate(entries) if not entry["clean"]), 0)]
        entries.append(
            {
                "graph": fingerprint,
                "ret_ftops": [[addr, ftop] for addr, ftop in ret_vals.items()],
                "incoming_depth": incoming_depth,
                "callees": [[kind, target, value] for (kind, target), value in callee_facts.items()],
                "checked_at": self.kb.functions.x87_facts_version,
                "clean": clean,
                "depth": depth,
                "max_callee_blocks": self._max_callee_blocks,
            }
        )
        results[self._result_key] = entries
        func.info["x87_ret_ftops"] = results

    def _get_backer(self, addr: int) -> tuple[int, bytes | bytearray] | None:
        backer = self._backer
        if backer is not None and backer[0] <= addr < backer[0] + len(backer[1]):
            return backer
        loader = self.project.loader
        clemory = loader.memory_ro_view if loader.memory_ro_view is not None else loader.memory
        try:
            start, data = next(clemory.backers(addr))
        except StopIteration:
            return None
        if start > addr or not isinstance(data, (bytes, bytearray)):
            return None
        self._backer = start, data
        return self._backer

    def _track_block(self, node: CodeNode, ftop: int | None) -> tuple[str, int | None, int] | None:
        """
        Track ftop through a block.

        :return: The jumpkind of the block, ftop at the end of the block, and the number of x87 slots of the caller
                 that the block reads. None if we cannot lift the block.
        """
        if self._lifts_directly and self._block_tracker is not None and node.size:
            backer = self._get_backer(node.addr)
            if backer is not None:
                tracked = self._block_tracker.track(node.addr, node.size, backer[1], backer[0], ftop)
                if tracked is not None:
                    return tracked

        try:
            irsb = self.project.factory.block(node.addr, size=node.size).vex
        except Exception:  # pylint:disable=broad-exception-caught
            irsb = None
        if irsb is None:
            return None
        incoming_depth = 0
        if ftop is not None:
            assert self._ftop is not None
            ftop_off, ftop_size = self._ftop
            registers = self.project.arch.registers
            array_bases = tuple(registers[name][0] for name in ("fpreg", "fptag") if name in registers)
            tracker = X87Tracker(irsb, ftop, ftop_off, ftop_size, array_bases)
            for stmt in irsb.statements:
                if not tracker.step(stmt):
                    break
            incoming_depth = tracker.incoming_depth
            ftop = None if tracker.ftop is None else tracker.ftop % 8
        return irsb.jumpkind, ftop, incoming_depth

    @staticmethod
    def _jumpkinds_from_graph(func: Function) -> Callable[[CodeNode], str | None]:
        """
        :return: A function that maps a block of `func` to the jumpkind of the block without lifting the block. It
                 returns None when the graph of `func` does not tell the jumpkind.
        """
        graph = func._graph
        ret_addrs = {node.addr for node in func.ret_sites}
        call_addrs = set(func.get_call_sites())
        syscall_addrs = {graph.node_addr(src) for src, _ in graph.edges_of_kind(EdgeKind.SYSCALL)}

        def jumpkind(node: CodeNode) -> str | None:
            addr = node.addr
            if addr in ret_addrs:
                return "Ijk_Ret"
            if addr in call_addrs:
                return "Ijk_Sys_syscall" if addr in syscall_addrs else "Ijk_Call"
            # CFG recovery does not record the return site of a function with a single block
            if not func.transition_out_edges(node):
                return None
            return "Ijk_Boring"

        return jumpkind

    def _scan_blocks(self, func: Function) -> tuple[dict[int, int | None] | None, int]:
        successors = func.all_local_successors()
        entry_node = func.get_node(func.addr)
        if entry_node is None:
            return None, 0
        incoming_depth = 0
        # a function that does not use the x87 register stack only changes ftop through its callees, so we do not
        # lift its blocks
        graph_jumpkind = self._jumpkinds_from_graph(func) if func.info.get("uses_x87_stack") is False else None

        # entry/exit ftop per block address; a block absent from `entry` is unvisited, None means unknown
        entry: dict[int, int | None] = {entry_node.addr: 0}
        exit_vals: dict[int, int | None] = {}
        ret_vals: dict[int, int | None] = {}
        worklist: list[CodeNode] = [entry_node]
        while worklist:
            node = worklist.pop(0)
            ftop = entry[node.addr]
            jumpkind = graph_jumpkind(node) if graph_jumpkind is not None else None
            if jumpkind is None:
                tracked = self._track_block(node, ftop)
                if tracked is None:
                    ftop = None
                else:
                    jumpkind, ftop, block_depth = tracked
                    incoming_depth = max(incoming_depth, block_depth)
            if jumpkind == "Ijk_Ret":
                ret_vals[node.addr] = ftop
            elif jumpkind == "Ijk_Call" and ftop is not None:
                target = func.get_call_target(node.addr)
                if isinstance(target, int):
                    incoming_depth = max(incoming_depth, self._passed_incoming_depth(target, ftop))
                ftop = self._apply_callee(target, ftop)
            elif jumpkind == "Ijk_Boring":
                tail_target = self._tail_call_target(func, node)
                if tail_target is not None:
                    # a (possibly conditional) tail call returns to our caller
                    tail_ftop = None
                    if ftop is not None:
                        incoming_depth = max(incoming_depth, self._passed_incoming_depth(tail_target, ftop))
                        tail_ftop = self._apply_callee(tail_target, ftop)
                    ret_vals[node.addr] = tail_ftop
            if node.addr in exit_vals and exit_vals[node.addr] == ftop:
                continue
            exit_vals[node.addr] = ftop
            for succ in successors.get(node, ()):
                if succ.addr not in entry:
                    entry[succ.addr] = ftop
                    worklist.append(succ)
                elif entry[succ.addr] is not None and entry[succ.addr] != ftop:
                    entry[succ.addr] = None
                    worklist.append(succ)
        return ret_vals, incoming_depth
