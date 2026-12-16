# pylint:disable=too-many-boolean-expressions
from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable
from weakref import WeakKeyDictionary

import archinfo
import pyvex
from archinfo.types import RegisterOffset
from cle.address_translator import AT
from cle.backends.gopclntab import GO_FUNC_FLAG_ASM

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.calling_conventions import (
    SimCC,
    SimCCGoAMD64,
    SimCCGoStackABI0,
    SimRegArg,
    SimStackArg,
    default_cc_for_project,
    is_x87_stack_arg,
)
from angr.codenode import BlockNode
from angr.engines.vex.lifter import VEXLifter
from angr.go.sim_type import GoSimTypeTuple
from angr.knowledge_plugins.functions import Function, FunctionManager
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.procedures import SIM_PROCEDURES
from angr.project import Project
from angr.rustylib.fact_collector import FactCollectorConfig, FactCollectorCore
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

    def _definitely_never_returns(self, func: Function) -> bool:
        """Whether a call or jump to ``func`` definitely never comes back.

        ``Function.returning`` is also false for unresolved jumps, which may still reach a returning function. Exclude
        those from the stronger fact consumed by the endpoint result analysis.
        """
        if func.returning is not False:
            return False
        if self._project.is_hooked(func.addr):
            return not isinstance(self._project.hooked_by(func.addr), SIM_PROCEDURES["stubs"]["UnresolvableJumpTarget"])
        for block_addr in func.block_addrs_set:
            node = func.get_node(block_addr)
            if node is None or node.size == 0 or func.transition_out_edges(node):
                continue
            irsb = self._project.factory.block(node.addr, size=node.size).vex
            if irsb.jumpkind == "Ijk_Boring" and not isinstance(irsb.next, pyvex.IRExpr.Const):
                return False
        return True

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
                self._definitely_never_returns(func),
                ret_kind,
                func.is_prototype_guessed_for(self._flavor),
                func.name == "_security_check_cookie",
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
    ):
        self.function = func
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
        resolved, unresolved = self._core.ret_pops(func._graph)
        pops = set(resolved)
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

    def _determine_retval_size(self) -> None:
        cc_cls = default_cc_for_project(self.project)
        if cc_cls is None or not isinstance(cc_cls.RETURN_VAL, SimRegArg):
            # don't know what the calling convention may be... give up
            return
        retreg_offset = cc_cls.RETURN_VAL.check_offset(self.project.arch)
        cc = cc_cls(self.project.arch)

        retval_size, propagated_retval_size, overflow_retval_size = self._core.retval_sizes
        overflow_retreg_offset = (
            cc.OVERFLOW_RETURN_VAL.check_offset(self.project.arch)
            if isinstance(cc.OVERFLOW_RETURN_VAL, SimRegArg)
            else None
        )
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
        if (
            retval_size is not None
            and not overflow_retval_size
            and overflow_retreg_offset is not None
            and self.project.is_go_binary
            and self._is_compiled_go(self.function)
        ):
            if self._callers_read_reg_after_call(
                overflow_retreg_offset,
                other_results=frozenset(cc.ARG_REGS),
                skip_caller=lambda caller: not self._is_compiled_go(caller),
            ):
                # Go returns its results in its argument registers, and a call clobbers all of them. When the core
                # finds no second word, a compiled-Go caller that reads it immediately after the call shows it is a
                # result. Cgo and Go assembly do not necessarily follow this convention.
                overflow_retval_size = self.project.arch.bytes
        elif (
            retval_size is None
            and propagated_retval_size is None
            and overflow_retreg_offset is not None
            and self.project.is_go_binary
            and self.function.ret_sites
            and self._is_compiled_go(self.function)
        ):
            # A Go result may be the unchanged first argument, or be written too far from the return for the endpoint
            # scan. A compiled-Go caller that reads a result register immediately after the call proves the result:
            # the second register means two words, while the first alone means one. When the function writes the
            # second register on its way to a return, a caller that reads a later result register proves the same two
            # words (`k, v, ok := f(s)` with k unused and the first result left in place).
            go_callers = {
                "other_results": frozenset(cc.ARG_REGS),
                "skip_caller": lambda caller: not self._is_compiled_go(caller),
            }
            if self._callers_read_reg_after_call(overflow_retreg_offset, **go_callers) or (
                overflow_retval_size
                and any(
                    self._callers_read_reg_after_call(self.project.arch.registers[reg][0], **go_callers)
                    for reg in cc.ARG_REGS[2:]
                    if reg in self.project.arch.registers
                )
            ):
                retval_size = self.project.arch.bytes
                overflow_retval_size = self.project.arch.bytes
            elif self._callers_read_reg_after_call(retreg_offset, **go_callers):
                retval_size = self.project.arch.bytes
                overflow_retval_size = 0

        self.retval_incidental = self._core.retval_incidental
        if (
            self.retval_incidental
            and overflow_retreg_offset is not None
            and self.project.is_go_binary
            and self._is_compiled_go(self.function)
        ):
            # An incidental result, such as one left by `call f; ret`, is settled by call-site facts. A compiled-Go
            # caller that reads either result register immediately after the call is consuming a result.
            go_callers = {
                "other_results": frozenset(cc.ARG_REGS),
                "skip_caller": lambda caller: not self._is_compiled_go(caller),
            }
            if (
                self._callers_read_reg_after_call(retreg_offset, **go_callers)
                or self._callers_read_reg_after_call(overflow_retreg_offset, **go_callers)
                # A method wrapper is often reached only through a method table, with no caller to ask.
                or self._wraps_go_value_method()
                or self._go_declares_int_result(cc)
            ):
                self.retval_incidental = False
        if (
            self.project.is_go_binary
            and isinstance(cc, SimCCGoAMD64)
            and not isinstance(cc, SimCCGoStackABI0)
            and (
                overflow_retval_size
                or (
                    (retval_size is not None or propagated_retval_size is not None)
                    and self.function.ret_sites
                    and self._is_compiled_go(self.function)
                )
            )
            and (self._go_int_result_regs(cc) or 0) >= 2
        ):
            # Go gives each result a register of its own, so with a second result in the overflow register the first
            # fills its register: even when only its low half was written (`mov eax, 0xfffd; mov ebx, 1; ret`), and
            # when it is a call's result that the function returns as it is, with the second written after the call.
            # A write to the overflow register alone is no proof of a second result, since the register is also
            # scratch (`lea rbx, [...]; or rax, rbx; sete al; ret`), so Go's own record must declare two.
            # The record is also enough without that write when a compiled-Go function returns a first result. The
            # endpoint scan sees the overflow register only in the blocks it walks back through, and it stops at the
            # first write to the first result register, so it misses a second result set in an earlier block (`mov
            # x1, x2` before a check that branches to the `ret`) or left by a call the function returns after (`blr
            # x3; ret`).
            overflow_retval_size = overflow_retval_size or self.project.arch.bytes
            if retval_size is not None:
                retval_size = max(retval_size, self.project.arch.bytes)
            elif propagated_retval_size is not None:
                propagated_retval_size = max(propagated_retval_size, self.project.arch.bytes + overflow_retval_size)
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

    def _callers_read_reg_after_call(
        self,
        reg_offset: int,
        other_results: frozenset[str] = frozenset(),
        skip_caller: Callable[[Function], bool] | None = None,
    ) -> bool:
        """Does any caller read the register after a call to this function before redefining it? Callers of stubs
        that tail-jump here count, as do callers of a caller that returns right after the call without touching the
        result registers, and callers for which ``skip_caller`` is true do not. ``other_results`` names the registers
        that may hold further results, as in :meth:`_reg_read_after`."""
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
                if skip_caller is not None and skip_caller(caller):
                    continue
                if caller_addr != target:
                    for callsite in caller.get_call_sites():
                        if caller.get_call_target(callsite) != target:
                            continue
                        ret_addr = caller.get_call_return(callsite)
                        if ret_addr is None:
                            continue
                        sites += 1
                        if self._reg_read_after(caller, ret_addr, reg_offset, other_results=other_results):
                            return True
                        if sites >= self.MAX_CALLER_SITES:
                            return False
                        if (
                            depth == 0
                            and self.function.returning is not False
                            and caller.returning is not False
                            and self._returns_without_touching_results(caller, ret_addr)
                        ):
                            # the caller hands the result on to its own callers. Code after a call to a function that
                            # never returns is not a return site
                            worklist.append((caller_addr, depth + 1))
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

    def _returns_without_touching_results(self, func: Function, addr: int) -> bool:
        """Whether the block of ``func`` at ``addr`` returns without reading or writing the first two result
        registers."""
        cc_cls = default_cc_for_project(self.project)
        if cc_cls is None:
            return False
        node = func.get_node(addr)
        if node is None or node.size == 0 or node not in func.ret_sites:
            return False
        result_regs = []
        for reg in (cc_cls.RETURN_VAL, cc_cls.OVERFLOW_RETURN_VAL):
            if isinstance(reg, SimRegArg) and reg.reg_name in self.project.arch.registers:
                result_regs.append(self.project.arch.registers[reg.reg_name])
        block = self.project.factory.block(node.addr, size=node.size)
        if block.vex.jumpkind != "Ijk_Ret" or block.vex.tyenv is None:
            return False
        for stmt in block.vex.statements:
            if isinstance(stmt, pyvex.IRStmt.PutI):
                return False
            # (offset, bits) of each register the statement reads or writes
            spans = [
                (expr.offset, expr.result_size(block.vex.tyenv))
                for expr in stmt.expressions
                if isinstance(expr, pyvex.IRExpr.Get)
            ]
            if isinstance(stmt, pyvex.IRStmt.Put):
                spans.append((stmt.offset, stmt.data.result_size(block.vex.tyenv)))
            for offset, bits in spans:
                size = bits // self.project.arch.byte_width
                if any(offset < off + rsize and off < offset + size for off, rsize in result_regs):
                    return False
        return True

    def _wraps_go_value_method(self) -> bool:
        """Whether the function is ``pkg.(*T).M`` and calls ``pkg.T.M``. A type cannot have both methods, so this is
        the wrapper the compiler generates for a value method, and it returns what the method returns."""
        head, sep, method = self.function.name.rpartition(").")
        if not sep or not method or "." in method or "(" in method:
            return False
        pkg, sep, recv = head.rpartition(".(*")
        if not sep or not pkg or not recv:
            return False
        value_method = f"{pkg}.{recv}.{method}"
        for site in self.function.get_call_sites():
            target = self.function.get_call_target(site)
            if (
                target is not None
                and self.kb.functions.contains_addr(target)
                and self.kb.functions.get_by_addr(target).name == value_method
            ):
                return True
        return False

    def _go_declares_int_result(self, cc: SimCC) -> bool:
        """Whether Go's own record of the function declares a result passed in integer registers."""
        return bool(self._go_int_result_regs(cc))

    def _go_int_result_regs(self, cc: SimCC) -> int | None:
        """How many integer registers the results take in Go's own record of the function, or None without a record.
        The record is the binary's DWARF, angr's standard-library signature database for the closest Go release, or the
        method table of a runtime type descriptor, so a function reached only through an interface or a function value
        still has one. Results are assigned to registers in order; one that does not fit in the registers left goes on
        the stack."""
        if not isinstance(cc, SimCCGoAMD64):
            return None
        arch = self.project.arch
        sigs = self.kb.go_signatures
        try:
            sigs.load_sources()
            proto = sigs.prototype(self.function.name) or sigs.prototype_at(self.function.addr)
            if proto is None or proto.returnty is None:
                return None
            returnty = proto.returnty.with_arch(arch)
            results = list(returnty.elems) if isinstance(returnty, GoSimTypeTuple) else [returnty]
            # Use the convention's own classifier; it returns None for a value passed on the stack.
            classes = [cc._go_classify(result.with_arch(arch)) for result in results]  # pylint:disable=protected-access
        except Exception:  # pylint:disable=broad-exception-caught
            l.debug("No Go signature for %r", self.function, exc_info=True)
            return None
        used_int = used_fp = 0
        for result_classes in classes:
            if result_classes is None:
                continue
            ints, fps = result_classes.count("INTEGER"), result_classes.count("SSE")
            if used_int + ints > len(cc.ARG_REGS) or used_fp + fps > len(cc.FP_ARG_REGS):
                continue
            used_int += ints
            used_fp += fps
        return used_int

    def _is_compiled_go(self, func: Function) -> bool:
        """Whether the Go pclntab lists ``func`` and does not mark it as written in assembly."""
        obj = self.project.loader.main_object
        tab = getattr(obj, "gopclntab", None)
        if tab is None or not obj.contains_addr(func.addr):
            return False
        record = tab.function_at(AT.from_mva(func.addr, obj).to_lva())
        return record is not None and not record.flag & GO_FUNC_FLAG_ASM

    def _reg_read_after(
        self,
        func: Function,
        addr: int,
        reg_offset: int,
        max_blocks: int = 4,
        other_results: frozenset[str] = frozenset(),
    ) -> bool:
        """Is the register read after the call returning to ``addr`` before being written? A caller that also reads
        another clobbered register (ecx) is capturing the register state, not consuming a return value, unless that
        register is in ``other_results``, the registers a convention returns further results in."""
        arch = self.project.arch
        reg_size = arch.bytes
        lo_offset = arch.ret_offset
        assert lo_offset is not None
        lo_name = arch.register_names[lo_offset]
        cc_cls = default_cc_for_project(self.project)
        scratch_names = (
            [
                r
                for r in cc_cls.CALLER_SAVED_REGS
                if r in arch.registers and arch.registers[r][0] != lo_offset and r not in other_results
            ]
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
            # destination, pushes used to pad the stack (unless pushing the high half of a register pair, as in
            # `push edx; push eax`), and the al of Go's nil check `test byte ptr [reg], al`, which loads only to fault
            # on nil (VEX reads all of rax for it, so it is skipped only when rax is not in the address)
            insns = block.capstone.insns
            ignored = set()
            nil_checks = (
                {
                    insn.address
                    for insn in insns
                    if insn.mnemonic == "test"
                    and insn.op_str.startswith("byte ptr [")
                    and insn.op_str.endswith("], al")
                    and "ax" not in insn.op_str.split("]", 1)[0]
                }
                if self.project.is_go_binary
                else set()
            )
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
                        if ins_addr in nil_checks and expr.offset == lo_offset:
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
