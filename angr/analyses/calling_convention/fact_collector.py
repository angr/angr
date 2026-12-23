# pylint:disable=too-many-boolean-expressions
from __future__ import annotations

import logging
from collections import defaultdict
from weakref import WeakKeyDictionary

import archinfo
import pyvex
from archinfo.types import RegisterOffset

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.calling_conventions import SimCC, SimRegArg, SimStackArg, default_cc_for_project, is_x87_stack_arg
from angr.codenode import BlockNode, CodeNode
from angr.engines.vex.lifter import VEXLifter
from angr.knowledge_plugins.cfg.cfg_node import CFGNode
from angr.knowledge_plugins.functions import Function, FunctionManager
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.project import Project
from angr.rustylib.fact_collector import FactCollectorConfig, FactCollectorCore
from angr.rustylib.function_graph import EndpointKind
from angr.sim_type import SimTypeBottom, SimTypeFloat, SimTypeFunction
from angr.utils.bits import u2s
from angr.utils.types import dereference_simtype_by_lib

from .utils import (
    fold_fp_lane_reads,
    is_sane_register_variable,
    merge_overlapping_register_spans,
    reg_arg_from_span,
)

# (kind, subkind, offset)
KIND_SP = 0
KIND_REG = 1
KIND_STACKVAL = 2
KIND_CONST = 3

# for KIND_SP
SUBKIND_SP = 0
SUBKIND_BP = 1

# for KIND_REG, subkind is reg offset
# for KIND_STACKVAL subkind is source stack offset
# offset is const offset from original value, or value for KIND_CONST

type FactData = tuple[int, int, int] | None


l = logging.getLogger(__name__)

# The queries that FactCollectorCore sends to FactCollector._callee_query
_QUERY_INFO = 0
_QUERY_ARGS = 1
_QUERY_RET_BITS = 2
_QUERY_RET_BITS_DEREF = 3

_RET_NO_PROTO = 0
_RET_VOID = 1
_RET_BOTTOM = 2
_RET_FLOAT = 3
_RET_OTHER = 4

# project -> (the default calling convention class, FactCollectorConfig)
CACHED_CONFIGS: WeakKeyDictionary[Project, tuple[type[SimCC] | None, FactCollectorConfig]] = WeakKeyDictionary()


def _clobbered_reg_spans(arch: archinfo.Arch, cc: SimCC) -> list[tuple[int, int]]:
    """
    The (offset, size) of the registers that a call with the calling convention clobbers.
    """
    spans = [arch.registers[reg_name] for reg_name in cc.CALLER_SAVED_REGS]
    fp_regs = list(cc.FP_ARG_REGS)
    if isinstance(cc.FP_RETURN_VAL, SimRegArg):
        fp_regs.append(cc.FP_RETURN_VAL.reg_name)
    spans += [arch.registers[r] for r in fp_regs if r in arch.registers]
    return spans


def _caller_saved_offsets(arch: archinfo.Arch, cc: SimCC) -> set[int]:
    """
    The offsets of the registers that are caller-saved, which include return value registers and argument registers.
    """
    offsets = set()
    if isinstance(cc.RETURN_VAL, SimRegArg):
        offsets.add(cc.RETURN_VAL.check_offset(arch))
    if isinstance(cc.OVERFLOW_RETURN_VAL, SimRegArg):
        offsets.add(cc.OVERFLOW_RETURN_VAL.check_offset(arch))
    if isinstance(cc.FP_RETURN_VAL, SimRegArg) and cc.FP_RETURN_VAL.reg_name in arch.registers:
        offsets.add(cc.FP_RETURN_VAL.check_offset(arch))
    for reg_name in cc.CALLER_SAVED_REGS:
        if reg_name in arch.registers:
            offsets.add(arch.registers[reg_name][0])
    return offsets


def get_fact_collector_config(project: Project) -> FactCollectorConfig:
    cc_cls = default_cc_for_project(project)
    entry = CACHED_CONFIGS.get(project)
    if entry is not None and entry[0] is cc_cls:
        return entry[1]

    arch = project.arch
    cc = cc_cls(arch) if cc_cls is not None else None
    engine = project.factory.default_engine
    vex_engine = isinstance(engine, VEXLifter)

    retreg_offset = fp_retreg_offset = overflow_retreg_offset = first_arg_offset = None
    if cc is not None and isinstance(cc.RETURN_VAL, SimRegArg):
        retreg_offset = cc.RETURN_VAL.check_offset(arch)
        if isinstance(cc.FP_RETURN_VAL, SimRegArg) and cc.FP_RETURN_VAL.reg_name in arch.registers:
            fp_retreg_offset = cc.FP_RETURN_VAL.check_offset(arch)
        # The overflow return register is only used to detect 128-bit return values on Rust and Go binaries, whose
        # ABIs return a second word there. Elsewhere the overflow register is typically a scratch register, and
        # counting writes to it inflates retval_size.
        if (project.is_rust_binary or project.is_go_binary) and isinstance(cc.OVERFLOW_RETURN_VAL, SimRegArg):
            overflow_retreg_offset = cc.OVERFLOW_RETURN_VAL.check_offset(arch)
        if cc.ARG_REGS and cc.ARG_REGS[0] in arch.registers:
            first_arg_offset = arch.registers[cc.ARG_REGS[0]][0]

    canary_tls = None
    if arch.name == "AMD64":
        canary_tls = arch.registers["fs"][0], 0x28
    elif arch.name == "X86":
        canary_tls = arch.registers["gs"][0], 0x14

    config = FactCollectorConfig(
        arch,
        vex_engine=vex_engine,
        opt_level=engine._default_opt_level if isinstance(engine, VEXLifter) else 1,
        strict_block_end=engine.default_strict_block_end if isinstance(engine, VEXLifter) else False,
        fp_arg_reg_offsets=[arch.registers[r][0] for r in cc.FP_ARG_REGS if r in arch.registers] if cc else [],
        default_cc_clobbers=_clobbered_reg_spans(arch, cc) if cc is not None else None,
        caller_saved_offsets=list(_caller_saved_offsets(arch, cc)) if cc is not None else [],
        retreg_offset=retreg_offset,
        fp_retreg_offset=fp_retreg_offset,
        overflow_retreg_offset=overflow_retreg_offset,
        first_arg_offset=first_arg_offset,
        canary_tls=canary_tls,
    )
    CACHED_CONFIGS[project] = cc_cls, config
    return config


def _callee_proto(func: Function, flavor: str | None) -> SimTypeFunction | None:
    return func.get_prototype(flavor)


def _callee_proto_deref(func: Function, flavor: str | None) -> SimTypeFunction | None:
    proto = func.get_prototype(flavor)
    if proto is None or func.prototype_libname is None or not func.uses_default_prototype_for(flavor):
        # a non-default flavor's own prototype is not from a C library
        return proto
    return dereference_simtype_by_lib(proto, func.prototype_libname)


class FactCollectorCallbacks:
    """
    The callbacks that FactCollectorCore calls to lift blocks and to query callees.

    We move them to a separate class so that FactCollectorCore does not have a reference to FactCollector, which would
    create a reference cycle and impacts GC performance.
    """

    def __init__(self, project: Project, functions: FunctionManager, flavor: str | None):
        self._project = project
        self._functions = functions
        self._flavor = flavor

    def get_backer(self, addr: int) -> tuple[int, bytes | bytearray] | None:
        loader = self._project.loader
        clemory = loader.memory_ro_view if loader.memory_ro_view is not None else loader.memory
        try:
            start, backer = next(clemory.backers(addr))
        except StopIteration:
            return None
        if start > addr or not isinstance(backer, (bytes, bytearray)):
            return None
        return start, backer

    def lift_with_pyvex(self, addr: int, size: int, unoptimized: bool) -> pyvex.IRSB:
        if unoptimized:
            return self._project.factory.block(addr, size=size, opt_level=0).vex
        return self._project.factory.block(addr, size=size).vex

    def is_hooked(self, addr: int) -> bool:
        return self._project.is_hooked(addr)

    def callee_query(self, addr: int, query: int):
        """
        Answer a query of FactCollectorCore about the function at an address. Returns None if no function exists at
        the address.
        """
        if not self._functions.contains_addr(addr):
            return None
        func = self._functions.get_by_addr(addr)
        if query == _QUERY_INFO:
            proto = _callee_proto(func, self._flavor)
            if proto is None:
                ret_kind = _RET_NO_PROTO
            elif proto.returnty is None:
                ret_kind = _RET_VOID
            elif isinstance(proto.returnty, SimTypeBottom):
                ret_kind = _RET_BOTTOM
            elif isinstance(proto.returnty, SimTypeFloat):
                ret_kind = _RET_FLOAT
            else:
                ret_kind = _RET_OTHER
            return (
                func.calling_convention is not None,
                # A PLT stub does not have a body that tells its arguments, so its prototype is all we have. Declared
                # arguments are as good.
                func.get_prototype_source(self._flavor) >= PrototypeSource.SIMPROC
                or func.is_plt
                or func.is_prototype_args_groundtruth_for(self._flavor),
                func.is_syscall,
                func.returning is False,
                ret_kind,
                func.is_prototype_guessed_for(self._flavor),
                func.name == "_security_check_cookie",
                # A guessed void is known only when it comes from the body of the function. A PLT stub or an external
                # function has no body, and the void of its prototype may be a placeholder.
                ret_kind in (_RET_VOID, _RET_BOTTOM)
                and (
                    not func.is_prototype_guessed_for(self._flavor)
                    or not (func.is_plt or func.is_simprocedure or func.is_syscall)
                ),
            )
        if query == _QUERY_ARGS:
            return self._callee_arg_locs(func)
        proto = (
            _callee_proto_deref(func, self._flavor)
            if query == _QUERY_RET_BITS_DEREF
            else _callee_proto(func, self._flavor)
        )
        assert isinstance(proto, SimTypeFunction) and proto.returnty is not None
        return proto.returnty.with_arch(self._project.arch).size

    def _callee_arg_locs(
        self, func: Function
    ) -> tuple[list[list[tuple[int, int, int, int]]], list[tuple[int, int]]] | None:
        """
        The footprint of each argument of a callee and the register spans that a call to the callee clobbers.
        A footprint is a list of (0, register offset, offset in the register, size) or (1, stack offset, 0, size).
        Returns None if we cannot determine the argument locations.
        """
        cc = func.calling_convention
        assert cc is not None
        try:
            arg_locs = cc.arg_locs(_callee_proto_deref(func, self._flavor))
        except (TypeError, ValueError):
            return None
        if None in arg_locs:
            return None

        registers = self._project.arch.registers
        footprints = []
        for arg_loc in arg_locs:
            footprint = []
            for loc in arg_loc.get_footprint():
                if is_x87_stack_arg(loc):
                    continue
                if isinstance(loc, SimRegArg):
                    footprint.append((0, registers[loc.reg_name][0], loc.reg_offset, loc.size))
                elif isinstance(loc, SimStackArg):
                    footprint.append((1, loc.stack_offset, 0, loc.size))
            footprints.append(footprint)
        return footprints, _clobbered_reg_spans(self._project.arch, cc)


def _foreign_nodes(func: Function) -> dict[int, tuple[bool, int]]:
    """
    The nodes of a function whose objects are not CodeNodes. The graph of a devirtualized function holds CFGNodes
    and callee Functions.

    :return: A dict of node IDs -> (is a CFGNode, size).
    """
    node_objs = func._node_objs
    if node_objs is None:
        return {}
    return {
        idx: (isinstance(obj, CFGNode), obj.size or 0)
        for idx, obj in node_objs.items()
        if not isinstance(obj, CodeNode)
    }


class FactCollector(Analysis):
    """
    An extremely fast analysis that extracts necessary facts of a function for CallingConventionAnalysis to make
    decision on the calling convention and prototype of a function.
    """

    def __init__(
        self,
        func: Function,
        max_depth: int = 100,
        track_arg_uses: bool = False,
        track_arg_passthru: bool = False,
        flavor: str | None = None,
        *,
        vm_deobfuscation: bool = False,
    ):
        """
        :param vm_deobfuscation:    The function is a devirtualized VM body, which has hooked and synthesized nodes.
        """
        self.function = func
        self._vm_deobfuscation = vm_deobfuscation
        # the decompilation flavor whose callee prototypes are consulted
        self._flavor = flavor
        self._max_depth = max_depth
        self._track_arg_uses = track_arg_uses
        self._track_arg_passthru = track_arg_passthru
        #: callsite -> (callee, values passed to each argument of the callee's prototype, in prototype order)
        self.callsites: dict[int, tuple[Function, list[FactData]]] = {}
        #: callsite -> (callee without a usable prototype, values pushed to the outgoing stack). positions are not
        #: prototype indices.
        self.pushed_arg_callsites: dict[int, tuple[Function, list[FactData]]] = {}

        self.input_args: list[SimRegArg | SimStackArg] | None = None
        self.unused_args: list[SimRegArg] = []
        self.retval_size: int | None = None
        #: True when every endpoint's write to the return register looks like a leftover rather than a return value:
        #: the value written is consumed again in the same block (stored, tested, passed on) after the write. A void
        #: function whose last instruction happens to load into rax looks exactly like a getter from the outside;
        #: this is the one local hint that it is not, and CallingConventionAnalysis only lets call-site evidence
        #: demote a prototype to void when it is set.
        self.retval_incidental: bool = False
        #: True when a path to a return ends in a call to a known void callee and does not write the return register
        #: after the call, and no path to a return ends in a call to another callee. Whatever the register holds on such
        #: a path is a leftover of the callee.
        self.retval_after_void_call: bool = False
        self.pointer_arg_derefs: defaultdict[FactData, int] = defaultdict(int)
        self.pointer_arg_deref_sizes: dict[FactData, int] = {}
        # the input argument register whose value is stored in the return register at every return site (e.g., a hidden
        # result pointer). None if there is no such argument register.
        self.retval_arg: SimRegArg | None = None
        #: whether the overflow return register is written on every path to every return site; only determined for a
        #: return value wider than a word in the return register of ``retval_arg``
        self.retval_overflow_at_all_rets: bool = False
        #: the value of the return register at each return site
        self._ret_values: list[FactData] = []
        #: Number of bytes the callee pops after the return address on the stack, or None if we cannot determine.
        self.extra_pop: int | None = None
        # Number of bytes popped by code that the function jumps to (e.g., tail calls and split-off continuations)
        self._tailcall_pops: set[int] = set()
        self._seen_reg_uses: defaultdict[int, int] = defaultdict(int)
        self._seen_reg_pushes: defaultdict[int, int] = defaultdict(int)

        self._core: FactCollectorCore

        self._analyze()

    def _can_lift_directly(self) -> bool:
        """
        :return: True if FactCollectorCore can lift blocks from the loader memory without pyvex. False otherwise.
        """
        engine = self.project.factory.default_engine
        return (
            isinstance(engine, VEXLifter)
            and not engine.selfmodifying_code
            and not self.project.kb.patches.has_patches()
        )

    def _analyze(self):
        callbacks = FactCollectorCallbacks(self.project, self.kb.functions, self._flavor)
        self._core = FactCollectorCore(
            self.function._graph,
            get_fact_collector_config(self.project),
            callbacks.callee_query,
            callbacks.get_backer,
            callbacks.lift_with_pyvex,
            max_depth=self._max_depth,
            track_arg_uses=self._track_arg_uses,
            track_arg_passthru=self._track_arg_passthru,
            bp_as_gpr=self.function.info.get("bp_as_gpr", False),
            direct_lift=self._can_lift_directly(),
            vm_deobfuscation=self._vm_deobfuscation,
            is_hooked=callbacks.is_hooked,
            vex_provider=self.project.factory.block_vex_provider,
            foreign_nodes=_foreign_nodes(self.function),
        )
        self._core.run()

        get_func = self.kb.functions.get_by_addr
        self.callsites = {ins_addr: (get_func(callee), vals) for ins_addr, callee, vals in self._core.callsites}
        self.pushed_arg_callsites = {
            ins_addr: (get_func(callee), vals) for ins_addr, callee, vals in self._core.pushed_arg_callsites
        }
        for sp_value, callee in self._core.tail_calls:
            self._tailcall_pops |= self._tailcall_callee_pops(sp_value, get_func(callee))
        self._ret_values = self._core.ret_values

        self._determine_retval_size()
        self._determine_input_args()
        self._determine_retval_arg()
        self._determine_retval_overflow_at_all_rets()
        self.extra_pop = self._analyze_endpoints_for_extrapop()

    MAX_CONTINUATION_DEPTH = 3

    def _tailcall_callee_pops(self, sp_value: int, func: Function) -> set[int]:
        """
        The numbers of bytes that are popped after the return address on the stack by code that this function jumps
        to. Returns an empty set if we cannot determine.
        """
        if not self.project.arch.call_pushes_ret:
            return set()
        cc = func.calling_convention
        if sp_value == self.project.arch.bytes and cc is not None and _callee_proto(func, self._flavor) is not None:
            if not cc.CALLEE_CLEANUP:
                return {0}
            proto = _callee_proto_deref(func, self._flavor)
            try:
                arg_locs = cc.arg_locs(proto)
            except (TypeError, ValueError):
                return set()
            return {self.project.arch.bytes * sum(1 for arg_loc in arg_locs if isinstance(arg_loc, SimStackArg))}
        return self._continuation_pops(func, self.MAX_CONTINUATION_DEPTH, {self.function.addr})

    def _continuation_pops(self, func: Function, depth: int, visited: set[int]) -> set[int]:
        """
        Bytes popped by the ret instructions of func or the code that func jumps to.
        """
        if func.addr in visited or func.is_simprocedure:
            return set()
        visited.add(func.addr)
        pops = self._ret_pops(func)
        if pops or depth <= 0:
            return pops
        for _, dst, data in func.transition_graph.out_edges(data=True):
            if (
                data.get("type") == "transition"
                and data.get("outside", False)
                and self.kb.functions.contains_addr(dst.addr)
            ):
                pops |= self._continuation_pops(self.kb.functions.get_by_addr(dst.addr), depth - 1, visited)
        return pops

    def _ret_pops(self, func: Function) -> set[int]:
        """
        The numbers of bytes that the ret instructions of func pop after popping the return addr on the stack.
        """
        sp_offset = self.project.arch.sp_offset
        pops = set()
        skip = []
        node_objs = func._node_objs or {}
        for idx in func._graph.endpoints(EndpointKind.RETURN):
            endpoint = node_objs.get(idx)
            irsb = getattr(endpoint, "irsb", None) if isinstance(endpoint, CFGNode) else None
            if irsb is None or endpoint.size == 0:
                continue
            # a devirtualized block only exists as this IRSB, so we cannot lift its instructions separately
            skip.append(idx)
            if irsb.jumpkind == "Ijk_Ret":
                sp_diff = self._last_insn_sp_delta(irsb)
                if sp_diff is not None:
                    pops.add(sp_diff - self.project.arch.bytes)
        resolved, unresolved = self._core.ret_pops(func._graph, skip)
        pops.update(resolved)
        for last_ins_addr, size in unresolved:
            last_ins_block = self.project.factory.block(last_ins_addr, size=size)
            spt = self.project.analyses.StackPointerTracker(
                None, reg_offsets={sp_offset}, block=last_ins_block, track_memory=False
            )
            sp_off_after = spt.offset_after(last_ins_addr, sp_offset)
            sp_off_before = spt.offset_before(last_ins_addr, sp_offset)
            if sp_off_after is None or sp_off_before is None:
                continue
            pops.add(sp_off_after - sp_off_before - self.project.arch.bytes)
        return pops

    def _last_insn_sp_delta(self, irsb) -> int | None:
        """
        Get the stack pointer change over the last instruction of an IRSB.

        Return None when the stack pointer is not the stack pointer at the entry plus a constant.
        """
        sp_offset = self.project.arch.sp_offset
        add_op, sub_op = f"Iop_Add{self.project.arch.bits}", f"Iop_Sub{self.project.arch.bits}"
        sp_tmps: dict[int, int] = {}
        cur, before = 0, None
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.IMark):
                before = cur
            elif isinstance(stmt, pyvex.IRStmt.WrTmp):
                data = stmt.data
                if isinstance(data, pyvex.IRExpr.Get) and data.offset == sp_offset:
                    sp_tmps[stmt.tmp] = cur
                elif (
                    isinstance(data, pyvex.IRExpr.Binop)
                    and data.op in (add_op, sub_op)
                    and isinstance(data.args[0], pyvex.IRExpr.RdTmp)
                    and data.args[0].tmp in sp_tmps
                    and isinstance(data.args[1], pyvex.IRExpr.Const)
                ):
                    c = data.args[1].con.value
                    sp_tmps[stmt.tmp] = sp_tmps[data.args[0].tmp] + (c if data.op == add_op else -c)
            elif isinstance(stmt, pyvex.IRStmt.Put) and stmt.offset == sp_offset:
                if not isinstance(stmt.data, pyvex.IRExpr.RdTmp) or stmt.data.tmp not in sp_tmps:
                    return None
                cur = sp_tmps[stmt.data.tmp]
        return None if before is None else cur - before

    def _determine_retval_size(self) -> None:
        cc_cls = default_cc_for_project(self.project)
        if cc_cls is None or not isinstance(cc_cls.RETURN_VAL, SimRegArg):
            # don't know what the calling convention may be... give up
            return

        retval_size, propagated_retval_size, overflow_retval_size = self._core.retval_sizes
        if (
            retval_size is not None
            and not (self.project.is_rust_binary or self.project.is_go_binary)
            and isinstance(self.project.arch, archinfo.ArchX86)
            and isinstance(cc_cls.OVERFLOW_RETURN_VAL, SimRegArg)
        ):
            # 64-bit integers are returned in edx:eax. edx is scratch, so require both sides to agree: the callee
            # defines edx on every path to ret, and a caller reads it after the call
            edx_offset = cc_cls.OVERFLOW_RETURN_VAL.check_offset(self.project.arch)
            if self._callers_read_reg_after_call(edx_offset) and self._reg_defined_at_all_rets(edx_offset):
                overflow_retval_size = self.project.arch.bytes

        self.retval_incidental = self._core.retval_incidental
        self.retval_after_void_call = self._core.retval_after_void_call
        retval_sizes = []
        if retval_size is not None:
            retval_sizes.append(retval_size + overflow_retval_size)
        if propagated_retval_size is not None:
            retval_sizes.append(propagated_retval_size)
        self.retval_size = max(retval_sizes) if retval_sizes else None

    def _reg_defined_at_all_rets(self, reg_offset: int) -> bool:
        """Must-define analysis: is the register fully written on every path from the entry to every ret?"""
        return self._core.reg_defined_at_all_rets(reg_offset)

    MAX_CALLER_SITES = 16

    def _callers_read_reg_after_call(self, reg_offset: int) -> bool:
        """Does any caller read the register after a call to this function before redefining it? Callers of stubs
        that tail-jump here count."""
        funcs = self.kb.functions
        seen_targets: set[int] = set()
        worklist: list[tuple[int, int]] = [(self.function.addr, 0)]
        sites = 0
        while worklist:
            target, depth = worklist.pop(0)
            if target in seen_targets:
                continue
            seen_targets.add(target)
            for caller_addr in list(funcs.callgraph.predecessors(target)):
                if not funcs.contains_addr(caller_addr):
                    continue
                caller = funcs.get_by_addr(caller_addr)
                if caller_addr != target:
                    for callsite in caller.get_call_sites():
                        if caller.get_call_target(callsite) != target:
                            continue
                        ret_addr = caller.get_call_return(callsite)
                        if ret_addr is None:
                            continue
                        sites += 1
                        if self._reg_read_after(caller, ret_addr, reg_offset):
                            return True
                        if sites >= self.MAX_CALLER_SITES:
                            return False
                if depth == 0:
                    tg = caller.transition_graph
                    for site in caller.jumpout_sites:
                        # an actual jump; falling through (e.g., past a call to a noreturn function) does not count
                        if not isinstance(site, BlockNode) or site.size == 0:
                            continue
                        site_insns = self.project.factory.block(site.addr, size=site.size).capstone.insns
                        if not site_insns or not site_insns[-1].mnemonic.startswith("j"):
                            continue
                        if any(
                            succ.addr == target and data.get("outside", False)
                            for _, succ, data in tg.out_edges(site, data=True)
                        ):
                            worklist.append((caller_addr, depth + 1))
                            break
        return False

    def _reg_read_after(self, func: Function, addr: int, reg_offset: int, max_blocks: int = 4) -> bool:
        """Is the register read after the call returning to ``addr`` before being written? A caller that also reads
        another clobbered register (ecx) is capturing the register state, not consuming a return value."""
        arch = self.project.arch
        reg_size = arch.bytes
        lo_offset = arch.ret_offset
        assert lo_offset is not None
        lo_name = arch.register_names[lo_offset]
        cc_cls = default_cc_for_project(self.project)
        scratch_names = (
            [r for r in cc_cls.CALLER_SAVED_REGS if r in arch.registers and arch.registers[r][0] != lo_offset]
            if cc_cls is not None
            else []
        )
        # offset -> name; reg_offset is among them
        tracked: dict[int, str] = {arch.registers[r][0]: r for r in scratch_names}
        tracked[reg_offset] = arch.register_names[RegisterOffset(reg_offset)]
        start = func.get_node(addr)
        if start is None:
            return False
        graph = func.transition_graph
        # (node, registers written so far on this path)
        queue: list[tuple[BlockNode, frozenset[int]]] = [(start, frozenset())]
        visited: set[BlockNode] = set()
        while queue and len(visited) < max_blocks:
            node, written = queue.pop(0)
            if node in visited or node.size == 0:
                continue
            visited.add(node)
            block = self.project.factory.block(node.addr, size=node.size)
            # reads that do not consume a value: `sbb edx, edx` and friends, bit scans that VEX models as keeping the
            # destination, and pushes used to pad the stack (unless pushing the high half of a register pair, as in
            # `push edx; push eax`)
            insns = block.capstone.insns
            ignored = set()
            for i, insn in enumerate(insns):
                for name in tracked.values():
                    if (insn.mnemonic in {"sbb", "sub", "xor"} and insn.op_str == f"{name}, {name}") or (
                        insn.mnemonic in {"bsf", "bsr", "tzcnt", "lzcnt"} and insn.op_str.startswith(f"{name},")
                    ):
                        ignored.add(insn.address)
                    elif insn.mnemonic == "push" and insn.op_str == name:
                        nxt = insns[i + 1] if i + 1 < len(insns) else None
                        if (
                            name != tracked[reg_offset]
                            or nxt is None
                            or nxt.mnemonic != "push"
                            or nxt.op_str != lo_name
                        ):
                            ignored.add(insn.address)
            assert block.vex.tyenv is not None
            written_now = set(written)
            reg_read = scratch_read = False
            ins_addr = None
            for stmt in block.vex.statements:
                if isinstance(stmt, pyvex.IRStmt.IMark):
                    ins_addr = stmt.addr
                    continue
                if ins_addr not in ignored:
                    for expr in stmt.expressions:
                        if not isinstance(expr, pyvex.IRExpr.Get):
                            continue
                        for off in tracked:
                            if (
                                off not in written_now
                                and expr.offset < off + reg_size
                                and off < expr.offset + (expr.result_size(block.vex.tyenv) // arch.byte_width)
                            ):
                                if off == reg_offset:
                                    reg_read = True
                                else:
                                    scratch_read = True
                # any write, partial ones included (`sete dl; or eax, edx`), ends tracking of that register
                if isinstance(stmt, pyvex.IRStmt.Put):
                    for off in tracked:
                        if off <= stmt.offset < off + reg_size:
                            written_now.add(off)
            if scratch_read:
                return False
            if reg_read:
                return True
            if reg_offset in written_now or func.get_call_target(node.addr) is not None or node not in graph:
                continue
            for _, succ, data in graph.out_edges(node, data=True):
                if (
                    isinstance(succ, BlockNode)
                    and succ not in visited
                    and data.get("type") == "transition"
                    and not data.get("outside", False)
                ):
                    queue.append((succ, frozenset(written_now)))
        return False

    def _analyze_endpoints_for_restored_regs(self) -> set[int]:
        """
        Analyze all endpoints to determine the restored registers.
        """
        return set(self._core.restored_regs())

    def _analyze_endpoints_for_extrapop(self) -> int | None:
        """
        Analyze all endpoints to determine the number of bytes that are popped after popping the return address at the
        end of the function. This information is useful for determining if the function cleans up stack arguments
        before returning.

        Only use popped bytes by the following:
        - ret instructions (including those of split-off continuations)
        - tail calls to functions with known caller/callee cleanup configuration.
        Returns None if we cannot determine the number of popped bytes.
        """

        if not self.project.arch.call_pushes_ret:
            return 0
        sp_diffs = self._ret_pops(self.function) | self._tailcall_pops  # should all be positive
        return max(sp_diffs) if sp_diffs else None

    def _determine_input_args(self) -> None:
        self.input_args = []
        core = self._core

        if self._track_arg_uses:
            derefs, deref_sizes = core.pointer_arg_derefs
            self.pointer_arg_derefs.update(derefs)
            self.pointer_arg_deref_sizes = deref_sizes

        callee_saved_regs, callee_saved_reg_stack_offsets, unused_hint_offsets = map(set, core.callee_saved_regs())

        arg_reg_cc = default_cc_for_project(self.project)
        reg_reads: dict[int, int] = {}
        for offset, size in core.reg_reads:
            if (
                offset == self.project.arch.bp_offset
                or not is_sane_register_variable(self.project.arch, offset, size, def_cc=arg_reg_cc)
                or offset in callee_saved_regs
            ):
                continue
            reg_reads[offset] = max(reg_reads.get(offset, 0), size)
        reg_lane_reads = core.reg_lane_reads
        reg_reads = fold_fp_lane_reads(self.project.arch, reg_reads, arg_reg_cc)
        # reads of overlapping sub-registers (e.g., ch and cx) describe one argument
        for offset, size in merge_overlapping_register_spans(self.project.arch, reg_reads.items()):
            arg = reg_arg_from_span(self.project.arch, offset, size)
            if size > 8 and offset in reg_lane_reads:
                # vector-wide read of an FP argument register; the scalar lane width is the argument width
                arg = SimRegArg(arg.reg_name, reg_lane_reads[offset])
            self.input_args.append(arg)
            if offset in unused_hint_offsets:
                self.unused_args.append(arg)

        stack_offset_created = set()
        ret_addr_offset = 0 if not self.project.arch.call_pushes_ret else self.project.arch.bytes
        # handle shadow stack args
        cc_cls = default_cc_for_project(self.project)
        # the first stack argument sits right after the return address and the reserved area (160(%r15) on s390x)
        first_stackarg = (cc_cls.STACKARG_SP_DIFF + cc_cls.STACKARG_SP_BUFF) if cc_cls is not None else 0
        first_stackarg = max(first_stackarg, 1)
        for offset, size, is_fp in core.stack_reads:
            offset = u2s(offset & ((1 << self.project.arch.bits) - 1), self.project.arch.bits)
            if offset - ret_addr_offset >= first_stackarg:
                if offset in stack_offset_created or offset in callee_saved_reg_stack_offsets:
                    continue
                stack_offset_created.add(offset)
                self.input_args.append(SimStackArg(offset - ret_addr_offset, size, is_fp))

    def _determine_retval_arg(self) -> None:
        """A function that leaves the entry value of one argument register in the return register at every return
        site returns that argument (when the write is not a leftover; see ``retval_incidental``)."""
        if not self._ret_values or self.input_args is None:
            return
        first = self._ret_values[0]
        if first is None or first[0] != KIND_REG or first[2] != 0 or any(v != first for v in self._ret_values):
            return
        for arg in self.input_args:
            if (
                isinstance(arg, SimRegArg)
                and arg.size == self.project.arch.bytes
                and self.project.arch.registers[arg.reg_name][0] == first[1]
            ):
                self.retval_arg = arg
                return

    def _determine_retval_overflow_at_all_rets(self) -> None:
        """Determine if the return-value overflow register is set at all return sites."""
        if self.retval_arg is None or self.retval_size is None or self.retval_size <= self.project.arch.bytes:
            return
        cc_cls = default_cc_for_project(self.project)
        if cc_cls is None or not isinstance(cc_cls.OVERFLOW_RETURN_VAL, SimRegArg):
            return
        self.retval_overflow_at_all_rets = self._reg_defined_at_all_rets(
            cc_cls.OVERFLOW_RETURN_VAL.check_offset(self.project.arch)
        )


AnalysesHub.register_default("FunctionFactCollector", FactCollector)
