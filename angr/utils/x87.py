from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING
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


# ftop and the pending call sites at a block of a walk
_WalkState = tuple[int | None, frozenset[int]]


class X87StackModel:
    """
    Net effects of functions and calls on the x87 stack pointer `ftop`, which is 0 at a function entry. We track
    `ftop` forward through the blocks of one function and never scan the callees of the function.

    The effect of a call comes from the prototype of the callee when the prototype declares an x87 return value or
    x87 arguments. Otherwise the code after the call decides. A callee left a value on the x87 stack when the function
    reads a slot that it did not push after the call. A call without such evidence does not change `ftop`.

    A call or a jump whose effect reaches a return site unchanged is in a tail position. We scan the callee of a call
    in a tail position once, without following the tail positions of the callee.

    We store the result of each scan in `Function.info["x87_ret_ftops"]` together with the callee facts that the scan
    read. A stored result holds while the graph of the function and these callee facts stay the same.
    """

    def __init__(self, project: Project, kb: KnowledgeBase, max_blocks: int = MAX_FUNCTION_BLOCKS):
        self.project = project
        self.kb = kb
        self._ftop: tuple[int, int] | None = project.arch.registers.get("ftop")
        self._max_blocks = max_blocks
        # callees in tail positions -> their net effects on ftop and their numbers of x87 arguments
        self._tail_callees: dict[int, tuple[int | None, int]] = {}
        self._scanning_tail_callee = False
        # the callee facts that the running scan has read, as a dict of (kind, callee) -> facts
        self._callee_facts: dict[tuple[str, int], tuple[int | None, int]] | None = None

        self._block_tracker = _get_block_tracker(project)
        engine = project.factory.default_engine
        self._lifts_directly = (
            self._block_tracker is not None
            and isinstance(engine, VEXLifter)
            and not engine.selfmodifying_code
            and not project.kb.patches.has_patches()
        )
        self._backer: tuple[int, bytes | bytearray] | None = None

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
        The net effect on ftop that the prototype of a callee declares (-1: returns a value on the x87 stack; +1: pops
        its x87 argument), or None when the prototype does not declare one.
        """
        return self._declared_callee_facts(callee_addr)[0]

    def _declared_callee_facts(self, target: int) -> tuple[int | None, int]:
        """
        :return: The net effect on ftop and the number of x87 arguments that the prototype of a callee declares.
        """
        facts: tuple[int | None, int] = (None, 0)
        callee = self.kb.functions.function(addr=target)
        if callee is not None:
            cc = callee.calling_convention
            x87_args = cc.x87_args if cc is not None and callee.prototype is not None else 0
            facts = self.prototype_delta(callee), x87_args
        if self._callee_facts is not None:
            self._callee_facts.setdefault(("declared", target), facts)
        return facts

    def _tail_callee_facts(self, func: Function, target: int | None) -> tuple[int | None, int]:
        """
        Scan the callee of a call in a tail position of `func`.

        :return: The net effect of the callee on ftop and the number of x87 arguments of the callee.
        """
        if self._scanning_tail_callee or target is None or target == func.addr:
            return None, 0
        if target not in self._tail_callees:
            facts: tuple[int | None, int] = (None, 0)
            callee = self.kb.functions.function(addr=target)
            if callee is not None and not callee.is_simprocedure and not callee.is_plt and callee.block_addrs_set:
                self._scanning_tail_callee = True
                try:
                    ret_ftops, depth = self.scan(callee)
                finally:
                    self._scanning_tail_callee = False
                x87_args = self.classify_x87_args(ret_ftops, depth)
                facts = self._delta_of(ret_ftops), x87_args[0] if x87_args is not None else 0
            self._tail_callees[target] = facts
        facts = self._tail_callees[target]
        if self._callee_facts is not None:
            self._callee_facts.setdefault(("tail", target), facts)
        return facts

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

    @staticmethod
    def _passed_incoming_depth(x87_args: int, ftop: int) -> int:
        """How many of our own incoming x87 slots a callee takes as its x87 arguments."""
        depth = 0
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
        if self._ftop is None:
            return None, 0
        if len(func.block_addrs_set) > (self._max_blocks if max_blocks is None else max_blocks):
            return None, 0

        outer_callee_facts = self._callee_facts
        self._callee_facts = None
        try:
            stored = self._stored_result(func)
            if stored is not None:
                return stored
            self._callee_facts = {}
            ret_ftops, incoming_depth = self._scan_blocks(func)
            if ret_ftops is not None:
                self._store_result(func, ret_ftops, incoming_depth, self._callee_facts)
        finally:
            self._callee_facts = outer_callee_facts
        return ret_ftops, incoming_depth

    @property
    def _result_key(self) -> str:
        # the scan of a callee in a tail position does not scan the callees in the tail positions of the callee
        return "tail_callee" if self._scanning_tail_callee else "function"

    @staticmethod
    def _graph_fingerprint(func: Function) -> list[int]:
        graph = func._graph
        return [graph.number_of_edges(), graph.local_count(), graph.local_size()]

    def _stored_result(self, func: Function) -> tuple[dict[int, int | None], int] | None:
        """
        :return: The scan result in `func.info`, or None if there is no result or the result no longer holds.
        """
        result = func.info.get("x87_ret_ftops", {}).get(self._result_key)
        if result is None or result["graph"] != self._graph_fingerprint(func):
            return None
        # we read the callee facts in the order in which the scan read them
        for kind, target, delta, x87_args in result["callees"]:
            declared = kind == "declared"
            facts = self._declared_callee_facts(target) if declared else self._tail_callee_facts(func, target)
            if facts != (delta, x87_args):
                return None
        return dict(map(tuple, result["ret_ftops"])), result["incoming_depth"]

    def _store_result(
        self,
        func: Function,
        ret_ftops: dict[int, int | None],
        incoming_depth: int,
        callee_facts: dict[tuple[str, int], tuple[int | None, int]],
    ) -> None:
        results = dict(func.info.get("x87_ret_ftops", {}))
        results[self._result_key] = {
            "graph": self._graph_fingerprint(func),
            "ret_ftops": [[addr, ftop] for addr, ftop in ret_ftops.items()],
            "incoming_depth": incoming_depth,
            "callees": [[kind, target, delta, x87_args] for (kind, target), (delta, x87_args) in callee_facts.items()],
        }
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
        # a function that does not use the x87 register stack only changes ftop through its callees, so we do not
        # lift its blocks
        graph_jumpkind = self._jumpkinds_from_graph(func) if func.info.get("uses_x87_stack") is False else None
        tracked_blocks: dict[tuple[int, int | None], tuple[str, int | None, int] | None] = {}
        # call sites -> the effects and the x87 arguments of their callees that we found in the code of `func`
        found: dict[int, tuple[int, int]] = {}
        while True:
            result = self._walk_blocks(func, entry_node, successors, graph_jumpkind, tracked_blocks, found)
            if isinstance(result, tuple):
                return result
            found.update(result)

    def _walk_blocks(
        self,
        func: Function,
        entry_node: CodeNode,
        successors: dict[CodeNode, list[CodeNode]],
        graph_jumpkind: Callable[[CodeNode], str | None] | None,
        tracked_blocks: dict[tuple[int, int | None], tuple[str, int | None, int] | None],
        found: dict[int, tuple[int, int]],
    ) -> tuple[dict[int, int | None], int] | dict[int, tuple[int, int]]:
        """
        Walk the blocks of `func` once.

        :return: ftop at each return site and the number of incoming x87 slots that `func` reads. When the walk finds
                 the effects of call sites that are not in `found`, it returns a dict of these call sites -> their
                 effects and x87 arguments instead, and the caller walks the blocks again.
        """
        incoming_depth = 0
        # Block addresses -> ftop at the entry of the block and the pending call sites. A pending call site is the
        # last call on a path to the block, when we assumed that the call does not change ftop. An ftop of None means
        # unknown.
        no_calls: frozenset[int] = frozenset()
        entry: dict[int, _WalkState] = {entry_node.addr: (0, no_calls)}
        exit_states: dict[int, _WalkState] = {}
        ret_vals: dict[int, int | None] = {}
        # pending call sites -> ftop after the call and the callee
        calls: dict[int, tuple[int, int | None]] = {}
        worklist: list[CodeNode] = [entry_node]
        while worklist:
            node = worklist.pop(0)
            ftop, pending = entry[node.addr]
            jumpkind = graph_jumpkind(node) if graph_jumpkind is not None else None
            if jumpkind is None:
                key = node.addr, ftop
                if key not in tracked_blocks:
                    tracked_blocks[key] = self._track_block(node, ftop)
                tracked = tracked_blocks[key]
                if tracked is None:
                    ftop = None
                else:
                    jumpkind, ftop, block_depth = tracked
                    if block_depth and pending:
                        # the block reads a slot that `func` did not push, so the pending callees pushed it
                        return dict.fromkeys(pending, (-1, 0))
                    incoming_depth = max(incoming_depth, block_depth)
            if ftop is None:
                pending = no_calls

            if jumpkind == "Ijk_Ret":
                for site in pending:
                    call_ftop, target = calls[site]
                    if call_ftop == ftop:
                        delta, x87_args = self._tail_callee_facts(func, target)
                        if delta:
                            return {site: (delta, x87_args)}
                ret_vals[node.addr] = ftop
            elif jumpkind == "Ijk_Call" and ftop is not None:
                target = func.get_call_target(node.addr)
                if not isinstance(target, int):
                    target = None
                delta, x87_args = self._declared_callee_facts(target) if target is not None else (None, 0)
                pending = no_calls
                if node.addr in found:
                    delta, x87_args = found[node.addr]
                elif delta is None:
                    delta = 0
                    pending = frozenset((node.addr,))
                    calls[node.addr] = ftop, target
                incoming_depth = max(incoming_depth, self._passed_incoming_depth(x87_args, ftop))
                ftop = (ftop + delta) % 8
            elif jumpkind == "Ijk_Boring":
                tail_target = self._tail_call_target(func, node)
                if tail_target is not None:
                    # a (possibly conditional) tail call returns to our caller
                    tail_ftop = None
                    if ftop is not None:
                        delta, x87_args = self._declared_callee_facts(tail_target)
                        if delta is None:
                            delta, x87_args = self._tail_callee_facts(func, tail_target)
                        incoming_depth = max(incoming_depth, self._passed_incoming_depth(x87_args, ftop))
                        tail_ftop = (ftop + (delta or 0)) % 8
                    ret_vals[node.addr] = tail_ftop

            state = ftop, pending
            if exit_states.get(node.addr) == state:
                continue
            exit_states[node.addr] = state
            for succ in successors.get(node, ()):
                if succ.addr not in entry:
                    entry[succ.addr] = state
                    worklist.append(succ)
                    continue
                other_ftop, other_pending = entry[succ.addr]
                if other_ftop is None or (other_ftop == ftop and pending <= other_pending):
                    continue
                if ftop is None:
                    merged: _WalkState = (None, no_calls)
                elif other_ftop == ftop:
                    merged = ftop, pending | other_pending
                elif pending and (ftop - 1) % 8 == other_ftop:
                    # the stack levels of two paths agree only if the pending callees pushed a value
                    return dict.fromkeys(pending, (-1, 0))
                elif other_pending and (other_ftop - 1) % 8 == ftop:
                    return dict.fromkeys(other_pending, (-1, 0))
                else:
                    merged = None, no_calls
                entry[succ.addr] = merged
                worklist.append(succ)
        return ret_vals, incoming_depth
