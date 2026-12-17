# pylint:disable=superfluous-parens,too-many-boolean-expressions,line-too-long
from __future__ import annotations

import bisect
import heapq
import itertools
import json
import logging
import math
import re
import time
from collections import OrderedDict, defaultdict
from typing import TYPE_CHECKING, Any, NamedTuple

import capstone
import cle
import networkx
import pyvex
from archinfo import Endness
from archinfo.arch_arm import ArchARM, get_real_address_if_arm, is_arm_arch
from archinfo.arch_soot import SootAddressDescriptor
from pyvex.lifting.libvex import LibVEXLifter, _libvex_lock
from pyvex.lifting.lift_function import lifters as pyvex_lifters
from pyvex.lifting.lift_function import postprocessors as pyvex_postprocessors
from sortedcontainers import SortedDict

import angr
from angr import claripy
from angr import sim_options as o
from angr.analyses.analysis import GIL_RELEASE_INTERVAL, AnalysesHub
from angr.analyses.forward_analysis import ForwardAnalysis
from angr.codenode import FuncNode, HookNode
from angr.engines.vex.lifter import VEXLifter
from angr.errors import (
    AngrCFGError,
    AngrDelayJobNotice,
    AngrSkipJobNotice,
    AngrUnsupportedSyscallError,
    SimEngineError,
    SimIRSBNoDecodeError,
    SimMemoryError,
    SimTranslationError,
    SimValueError,
)
from angr.knowledge_plugins.cfg import (
    MEMORY_DATA_SORTS,
    CFGNode,
    IndirectJump,
    IndirectJumpType,
    MemoryData,
    MemoryDataSort,
)
from angr.knowledge_plugins.cfg.spilling_cfg import block_key_to_addr, block_key_to_size, get_block_key
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.functions.recovery import RecoveryFunctionManager, node_spec
from angr.knowledge_plugins.xrefs import XRef, XRefType
from angr.misc.ux import once
from angr.procedures.stubs.UnresolvableJumpTarget import UnresolvableJumpTarget
from angr.rustylib import SegmentList
from angr.rustylib.cfb import CfbStore
from angr.rustylib.cfg_block import BlockScanner
from angr.rustylib.cfg_funcs import FunctionsBuilder
from angr.rustylib.cfg_jobs import (
    CFGJob,
    CFGJobType,
    FunctionCallEdge,
    FunctionFakeRetEdge,
    FunctionReturnEdge,
    FunctionTransitionEdge,
    ScanState,
)
from angr.rustylib.cfg_normalize import normalize_cfg_graph
from angr.rustylib.cfg_post import OverlapScan, release_freed_heap, x86_alignment_verdicts
from angr.rustylib.cfg_returning import ReturningAnalyzer
from angr.rustylib.cfg_scan import LinearSweep, func_addrs_from_prologues
from angr.rustylib.function_graph import NodeKind
from angr.rustylib.vexlift import LiftSummary, VexLifter, deregister_all_readonly_regions, register_readonly_region
from angr.simos import SimOS, SimUserland, SimWindows
from angr.utils.constants import DEFAULT_STATEMENT
from angr.utils.funcid import (
    is_function_likely_security_init_cookie,
    is_function_security_check_cookie,
    is_function_security_check_cookie_strict,
    is_function_security_init_cookie,
    is_function_security_init_cookie_win8,
)
from angr.utils.go_runtime import find_go_runtime_functions, has_go_hint
from angr.utils.ins_addr_list import InsAddrList
from angr.utils.vex import block_branch_ins_addr, block_is_single_instruction, exit_branch_ins_addr

from .cfg_arch_options import CFGArchOptions
from .cfg_base import CFGBase
from .indirect_jump_resolvers.jumptable import JumpTableResolver
from .indirect_jump_resolvers.rust import ALL_KINDS as RUST_IJR_KINDS
from .indirect_jump_resolvers.rust import build_chain as build_ijr_chain
from .indirect_jump_resolvers.rust import build_fcp_service as build_ijr_fcp_service
from .loader_snapshot import build_loader_snapshot, object_index
from .meta_structs import get_data_regions_from_meta_regions, get_pointer_array_hints
from .pe_msvc_eh_structs import (
    FUNCINFO_SIZE,
    HANDLERTYPE_SIZE,
    TRYBLOCKMAPENTRY_SIZE,
    UNWINDMAPENTRY_SIZE,
    parse_eh4_scopetable,
    parse_funcinfo,
    parse_try_block_map,
    parse_unwind_map,
)

if TYPE_CHECKING:
    from angr.block import Block
    from angr.engines.pcode.lifter import IRSB as PcodeIRSB
    from angr.knowledge_plugins.cfg.spilling_cfg import SpillingCFG
    from angr.knowledge_plugins.cfg.types import CFGNODE_K


VEX_IRSB_MAX_SIZE = 400
# the minimum interval (in seconds) between two consecutive progress notifications
PROGRESS_NOTIFY_INTERVAL = 0.05
# under low_priority, how long one call into the Rust per-block scan may hold the GIL
RUST_SCAN_BUDGET_NS = int(GIL_RELEASE_INTERVAL * 1e9)

# block bytes of known variants of MSVC's AMD64 __alloca_probe (__chkstk)
AMD64_ALLOCA_PROBE_BLOCK_BYTES = [
    # touches each page with `mov byte ptr [r11], 0`
    {
        b"H\x83\xec\x10L\x89\x14$L\x89\\$\x08M3\xdbL\x8dT$\x18L+\xd0M\x0fB\xd3eL\x8b\x1c%\x10\x00\x00\x00M;\xd3s\x16",
        b"fA\x81\xe2\x00\xf0M\x8d\x9b\x00\xf0\xff\xffA\xc6\x03\x00M;\xd3u\xf0",
        b"M\x8d\x9b\x00\xf0\xff\xffA\xc6\x03\x00M;\xd3u\xf0",
        b"L\x8b\x14$L\x8b\\$\x08H\x83\xc4\x10\xc3",
    },
    # touches each page with `test byte ptr [r11], r11b`
    {
        b"H\x83\xec\x10L\x89\x14$L\x89\\$\x08M3\xdbL\x8dT$\x18L+\xd0M\x0fB\xd3eL\x8b\x1c%\x10\x00\x00\x00M;\xd3s\x15",
        b"fA\x81\xe2\x00\xf0M\x8d\x9b\x00\xf0\xff\xffE\x84\x1bM;\xd3u\xf1",
        b"M\x8d\x9b\x00\xf0\xff\xffE\x84\x1bM;\xd3u\xf1",
        b"L\x8b\x14$L\x8b\\$\x08H\x83\xc4\x10\xc3",
    },
]


l = logging.getLogger(name=__name__)


class ARMDecodingMode:
    """
    Enums indicating decoding mode for ARM code.
    """

    ARM = 0
    THUMB = 1


class DecodingAssumption:
    """
    Describes the decoding mode (ARM/THUMB) for a given basic block identified by its address.
    """

    def __init__(self, addr: int, size: int, mode: int):
        self.addr = addr
        self.size = size
        self.mode = mode
        self.attempted_arm = mode == ARMDecodingMode.ARM
        self.attempted_thumb = mode == ARMDecodingMode.THUMB
        self.data_segs = None

    def add_data_seg(self, addr: int, size: int) -> None:
        if self.data_segs is None:
            self.data_segs = set()
        self.data_segs.add((addr, size))


class FunctionReturn:
    """
    FunctionReturn describes a function call in a specific location and its return location. Hashable and equatable
    """

    __slots__ = (
        "call_site_addr",
        "callee_func_addr",
        "caller_func_addr",
        "return_to",
    )

    def __init__(self, callee_func_addr, caller_func_addr, call_site_addr, return_to):
        self.callee_func_addr = callee_func_addr
        self.caller_func_addr = caller_func_addr
        self.call_site_addr = call_site_addr
        self.return_to = return_to

    def __eq__(self, other):
        """
        Comparison

        :param FunctionReturn other: The other object
        :return: True if equal, False otherwise
        """
        return (
            self.callee_func_addr == other.callee_func_addr
            and self.caller_func_addr == other.caller_func_addr
            and self.call_site_addr == other.call_site_addr
            and self.return_to == other.return_to
        )

    def __hash__(self):
        return hash((self.callee_func_addr, self.caller_func_addr, self.call_site_addr, self.return_to))


class PyFunctionReturns:
    """
    FunctionReturn records per callee, the Python counterpart of the ScanState FunctionReturn API (CFGFastSoot).
    """

    __slots__ = ("_frs",)

    def __init__(self):
        self._frs: defaultdict[Any, set[FunctionReturn]] = defaultdict(set)

    def add_function_return(self, callee_func_addr, caller_func_addr, call_site_addr, return_to) -> None:
        fr = FunctionReturn(callee_func_addr, caller_func_addr, call_site_addr, return_to)
        frs = self._frs[callee_func_addr]
        if fr not in frs:
            frs.add(fr)

    def has_function_returns(self, callee_func_addr) -> bool:
        return callee_func_addr in self._frs

    def take_function_returns(self, callee_func_addr) -> list[tuple] | None:
        frs = self._frs.pop(callee_func_addr, None)
        if frs is None:
            return None
        return [(fr.callee_func_addr, fr.caller_func_addr, fr.call_site_addr, fr.return_to) for fr in frs]


class PyPendingJobs:
    """
    A collection of pending jobs during CFG recovery. The Python implementation, used by CFGFastSoot; CFGFast keeps
    pending jobs in its Rust ScanState.
    """

    def __init__(self, kb, deregister_job_callback):
        self._jobs = OrderedDict()  # A mapping between function addresses and lists of pending jobs
        self._job_order: dict = {}  # The order in which the function addresses were added to `self._jobs`
        # A heap of returning functions with pending jobs. The function that was added last comes first.
        self._returning_function_queue: list[tuple] = []
        self._next_order = 0
        self._kb = kb
        self._deregister_job_callback = deregister_job_callback

        self._returning_functions = set()
        self._updated_functions = set()  # Addresses of functions whose returning status have changed between two
        # consecutive calls to cleanup().
        self._job_count = 0

    @property
    def _functions(self):
        return self._kb.functions

    def __len__(self):
        return self._job_count

    def __bool__(self):
        return self._job_count > 0

    __nonzero__ = __bool__

    def _pop_job(self, func_addr: int | None):
        jobs = self._jobs[func_addr]
        j = jobs.pop(-1)
        if not jobs:
            del self._jobs[func_addr]
        self._job_count -= 1
        return j

    def add_job(self, job):
        func_addr = job.returning_source
        if func_addr not in self._jobs:
            self._jobs[func_addr] = []
            self._job_order[func_addr] = self._next_order
            self._next_order += 1
            if func_addr in self._returning_functions:
                self._enqueue_returning_function(func_addr)
        self._jobs[func_addr].append(job)
        self._job_count += 1

    def _enqueue_returning_function(self, func_addr):
        heapq.heappush(self._returning_function_queue, (-self._job_order[func_addr], func_addr))

    def all_jobs(self):
        """
        Iterate over all pending jobs.

        :return: An iterator over all pending CFGJob instances.
        """
        for jobs in self._jobs.values():
            yield from jobs

    def pop_job(self, returning=True):
        """
        Pop a job from the pending jobs list.

        When returning == True, we only pop the jobs whose functions are known to be returning (function.returning is
        True).

        :param bool returning: Only pop a pending job if the corresponding function returns.
        :return: A pending job if we can find one, or None if we cannot find any that satisfies the requirement.
        :rtype: angr.analyses.cfg.cfg_fast.CFGJob
        """

        if not self:
            return None

        if not returning:
            if None in self._jobs:
                # return sites for indirect calls are all put under the None key. in the majority of cases, indirect
                # calls are returning.
                return self._pop_job(None)
            return self._pop_job(next(reversed(self._jobs.keys())))

        while self._returning_function_queue:
            order, func_addr = self._returning_function_queue[0]
            if func_addr in self._jobs and self._job_order[func_addr] == -order:
                return self._pop_job(func_addr)
            # All pending jobs of this function have been popped or removed
            heapq.heappop(self._returning_function_queue)

        return None

    def cleanup(self):
        """
        Remove those pending exits if:
        a) they are the return exits of non-returning SimProcedures
        b) they are the return exits of non-returning syscalls
        b) they are the return exits of non-returning functions

        :return: None
        """

        pending_exits_to_remove = defaultdict(list)

        for func_addr in self._updated_functions:
            if func_addr not in self._jobs:
                continue
            jobs = self._jobs[func_addr]
            for i, pe in enumerate(jobs):
                if pe.returning_source is None:
                    # The original call failed. This pending exit must be followed.
                    continue

                func = self._functions.function(pe.returning_source)
                if func is None:
                    # Why does it happen?
                    l.warning(
                        "An expected function at %s is not found. Please report it to Fish.",
                        pe.returning_source if pe.returning_source is not None else "None",
                    )
                    continue

                if func.returning is False:
                    # Oops, it's not returning
                    # Remove this pending exit
                    pending_exits_to_remove[pe.returning_source].append(i)

        for func_addr, indices in pending_exits_to_remove.items():
            jobs = self._jobs[func_addr]
            for index in reversed(indices):
                job = jobs[index]
                self._deregister_job_callback(job.func_addr, job)
                del jobs[index]
                self._job_count -= 1
            if not jobs:
                del self._jobs[func_addr]

        self.clear_updated_functions()

    def add_returning_function(self, func_addr):
        """
        Mark a function as returning.

        :param int func_addr: Address of the function that returns.
        :return:              None
        """

        if func_addr not in self._returning_functions:
            self._returning_functions.add(func_addr)
            if func_addr in self._jobs:
                self._enqueue_returning_function(func_addr)
        self._updated_functions.add(func_addr)

    def add_nonreturning_function(self, func_addr):
        """
        Mark a function as not returning.

        :param int func_addr:   Address of the function that does not return.
        :return:                None
        """

        self._updated_functions.add(func_addr)

    def clear_updated_functions(self):
        """
        Clear the updated_functions set.

        :return:    None
        """

        self._updated_functions.clear()


#
# Descriptors of edges in individual function graphs
#


class ResumeJob(NamedTuple):
    """
    Describes an unprocessed CFGJob captured when a CFG recovery is aborted, with enough context to faithfully
    re-create the job when the recovery is resumed: func_addr preserves the function that the job belongs to (so
    that resuming does not promote mid-function block addresses, e.g. call return sites, to function heads), and the
    source block and function edges are stored as addresses (so that no CFGNode references survive across analyses)
    and are re-resolved against the model when the job is re-created.
    """

    addr: int
    func_addr: int
    jumpkind: str
    returning_source: int | None = None
    syscall: bool = False
    gp: int | None = None
    last_addr: int | None = None
    src_node_addr: int | None = None
    src_ins_addr: int | None = None
    src_stmt_idx: int | None = None
    # function-edge descriptors: tagged tuples mirroring the FunctionEdge subclasses, with the source node stored
    # implicitly (it is the job's source block)
    func_edges: tuple[tuple, ...] = ()


class CFGResumeState:
    """
    Captured state of an aborted CFG recovery. Pass it to a new CFGFast instance (via the resume_state parameter,
    together with model=) to resume the recovery where it left off.
    """

    __slots__ = ("indirect_jumps", "jobs")

    def __init__(self, jobs: list[ResumeJob] | None = None, indirect_jumps: list[IndirectJump] | None = None):
        self.jobs: list[ResumeJob] = jobs if jobs is not None else []
        self.indirect_jumps: list[IndirectJump] = indirect_jumps if indirect_jumps is not None else []


class FunctionEdge:
    """
    Describes an edge in functions' transition graphs. Base class for all types of edges.
    """

    __slots__ = (
        "ins_addr",
        "src_func_addr",
        "stmt_idx",
    )

    def apply(self, cfg):
        raise NotImplementedError


class PyFunctionTransitionEdge(FunctionEdge):
    """
    Describes a transition edge in functions' transition graphs.
    """

    __slots__ = (
        "dst_addr",
        "dst_func_addr",
        "is_exception",
        "src_node",
        "to_outside",
    )

    def __init__(
        self,
        src_node,
        dst_addr,
        src_func_addr,
        to_outside=False,
        dst_func_addr=None,
        stmt_idx=None,
        ins_addr=None,
        is_exception=False,
    ):
        self.src_node = src_node
        self.dst_addr = dst_addr
        self.src_func_addr = src_func_addr
        self.to_outside = to_outside
        self.dst_func_addr = dst_func_addr
        self.stmt_idx = stmt_idx
        self.ins_addr = ins_addr
        self.is_exception = is_exception

    def apply(self, cfg):
        to_outside = self.to_outside
        if not to_outside:
            # is it jumping to outside? Maybe we are seeing more functions now.
            dst_node = cfg.model.get_any_node(self.dst_addr, force_fastpath=True)
            if dst_node is not None and dst_node.function_address != self.src_func_addr:
                to_outside = True
        return cfg._function_add_transition_edge(
            self.dst_addr,
            self.src_node,
            self.src_func_addr,
            to_outside=to_outside,
            dst_func_addr=self.dst_func_addr,
            stmt_idx=self.stmt_idx,
            ins_addr=self.ins_addr,
            is_exception=self.is_exception,
        )


class PyFunctionCallEdge(FunctionEdge):
    """
    Describes a call edge in functions' transition graphs.
    """

    __slots__ = ("dst_addr", "ret_addr", "src_node", "syscall")

    def __init__(self, src_node, dst_addr, ret_addr, src_func_addr, syscall=False, stmt_idx=None, ins_addr=None):
        self.src_node = src_node
        self.dst_addr = dst_addr
        self.ret_addr = ret_addr
        self.src_func_addr = src_func_addr
        self.syscall = syscall
        self.stmt_idx = stmt_idx
        self.ins_addr = ins_addr

    def apply(self, cfg):
        return cfg._function_add_call_edge(
            self.dst_addr,
            self.src_node,
            self.src_func_addr,
            syscall=self.syscall,
            stmt_idx=self.stmt_idx,
            ins_addr=self.ins_addr,
        )


class PyFunctionFakeRetEdge(FunctionEdge):
    """
    Describes a FakeReturn (also called fall-through) edge in functions' transition graphs.
    """

    __slots__ = ("confirmed", "dst_addr", "src_node")

    def __init__(self, src_node, dst_addr, src_func_addr, confirmed=None):
        self.src_node = src_node
        self.dst_addr = dst_addr
        self.src_func_addr = src_func_addr
        self.confirmed = confirmed

    def apply(self, cfg):
        return cfg._function_add_fakeret_edge(
            self.dst_addr,
            self.src_node,
            self.src_func_addr,
            confirmed=self.confirmed,
        )


class PyFunctionReturnEdge(FunctionEdge):
    """
    Describes a return (from a function call or a syscall) edge in functions' transition graphs.
    """

    __slots__ = ("dst_func_addr", "ret_from_addr", "ret_to_addr")

    def __init__(self, ret_from_addr, ret_to_addr, dst_func_addr):
        self.ret_from_addr = ret_from_addr
        self.ret_to_addr = ret_to_addr
        self.dst_func_addr = dst_func_addr

    def apply(self, cfg):
        return cfg._function_add_return_edge(self.ret_from_addr, self.ret_to_addr, self.dst_func_addr)


#
# CFGJob
#


class PyCFGJob:
    """
    Defines a job to work on during the CFG recovery. The Python implementation, used by CFGFastSoot; CFGFast uses
    angr.rustylib.cfg_jobs.CFGJob.
    """

    __slots__ = (
        "_func_edges",
        "addr",
        "func_addr",
        "gp",
        "job_type",
        "jumpkind",
        "last_addr",
        "ret_target",
        "returning_source",
        "src_ins_addr",
        "src_node",
        "src_stmt_idx",
        "syscall",
    )

    def __init__(
        self,
        addr: int,
        func_addr: int,
        jumpkind: str,
        ret_target: int | None = None,
        last_addr: int | None = None,
        src_node: CFGNode | None = None,
        src_ins_addr: int | None = None,
        src_stmt_idx: int | None = None,
        returning_source=None,
        syscall: bool = False,
        func_edges: list | None = None,
        job_type: CFGJobType = CFGJobType.NORMAL,
        gp: int | None = None,
    ):
        self.addr = addr
        self.func_addr = func_addr
        self.jumpkind = jumpkind
        self.ret_target = ret_target
        self.last_addr = last_addr
        self.src_node = src_node
        self.src_ins_addr = src_ins_addr
        self.src_stmt_idx = src_stmt_idx
        self.returning_source = returning_source
        self.syscall = syscall
        self.job_type = job_type
        self.gp = gp  # Used in MIPS32/MIPS64. Value of the gp register in the caller function. Only set at call sites.

        self._func_edges = func_edges

    def add_function_edge(self, edge):
        if self._func_edges is None:
            self._func_edges = []
        self._func_edges.append(edge)

    def apply_function_edges(self, cfg, clear=False):
        if not self._func_edges:
            return
        for edge in self._func_edges:
            edge.apply(cfg)
        if clear:
            self._func_edges = None

    def __repr__(self):
        if isinstance(self.addr, SootAddressDescriptor):
            return f"<CFGJob {self.addr}>"
        return "<CFGJob{} {:#08x} @ func {:#08x}>".format(" syscall" if self.syscall else "", self.addr, self.func_addr)

    def __eq__(self, other):
        return (
            self.addr == other.addr
            and self.func_addr == other.func_addr
            and self.jumpkind == other.jumpkind
            and self.ret_target == other.ret_target
            and self.last_addr == other.last_addr
            and self.src_node == other.src_node
            and self.src_stmt_idx == other.src_stmt_idx
            and self.src_ins_addr == other.src_ins_addr
            and self.returning_source == other.returning_source
            and self.syscall == other.syscall
            and self.job_type == other.job_type
            and self.gp == other.gp
        )

    def __hash__(self):
        return hash(
            (
                self.addr,
                self.func_addr,
                self.jumpkind,
                self.ret_target,
                self.last_addr,
                self.src_node,
                self.src_stmt_idx,
                self.src_ins_addr,
                self.returning_source,
                self.syscall,
                self.job_type,
                self.gp,
            )
        )


class CFGFast(ForwardAnalysis[CFGNode, CFGNode, CFGJob, int, object], CFGBase):  # pylint: disable=abstract-method
    """
    We find functions inside the given binary, and build a control-flow graph in very fast manners: instead of
    simulating program executions, keeping track of states, and performing expensive data-flow analysis, CFGFast will
    only perform light-weight analyses combined with some heuristics, and with some strong assumptions.

    In order to identify as many functions as possible, and as accurate as possible, the following operation sequence
    is followed:

    # Active scanning

        - If the binary has "function symbols" (TODO: this term is not accurate enough), they are starting points of
          the code scanning
        - If the binary does not have any "function symbol", we will first perform a function prologue scanning on the
          entire binary, and start from those places that look like function beginnings
        - Otherwise, the binary's entry point will be the starting point for scanning

    # Passive scanning

        - After all active scans are done, we will go through the whole image and scan all code pieces

    Due to the nature of those techniques that are used here, a base address is often not required to use this analysis
    routine. However, with a correct base address, CFG recovery will almost always yield a much better result. A custom
    analysis, called GirlScout, is specifically made to recover the base address of a binary blob. After the base
    address is determined, you may want to reload the binary with the new base address by creating a new Project object,
    and then re-recover the CFG.
    """

    # TODO: Move arch_options to CFGBase, and add those logic to CFGEmulated as well.

    SPECIAL_THUNKS = {
        "AMD64": {
            bytes.fromhex("E807000000F3900FAEE8EBF9488D642408C3"): ("ret",),
            bytes.fromhex("E807000000F3900FAEE8EBF948890424C3"): ("jmp", "rax"),
        }
    }

    tag = "CFGFast"
    addr_type = "int"

    # keep the scan state (job queue, pending jobs, job accounting, traced addresses) in a Rust ScanState; False
    # selects the Python containers that CFGFastSoot uses
    _rust_scan_state = True
    # process the common-case jobs with the Rust per-block scan (angr.rustylib.cfg_block)
    _rust_block_scan = True
    # rebuild the functions in make_functions() with the Rust FunctionsBuilder (angr.rustylib.cfg_funcs)
    _rust_make_functions = True
    # normalize the graph in Rust (angr.rustylib.cfg_normalize)
    _rust_normalize = True
    # decide most function alignments of x86 binaries from the bytes (angr.rustylib.cfg_post)
    _rust_alignments = True
    # return freed heap memory to the operating system when the analysis ends (glibc only)
    _trim_heap_after_analysis = True
    # skip the _function_completed calls that cannot have an effect (ScanState.take_completed)
    _rust_completed_filter = True
    # run the scan-time returning fixpoint in Rust (angr.rustylib.cfg_returning)
    _rust_returning = True
    # dispatch indirect-jump resolution through the Rust resolver chain (angr.rustylib.ijr); the kinds listed in
    # _rust_ijr_kinds run in Rust, everything else in Python
    _rust_ijr = True
    _rust_ijr_kinds: frozenset[str] = RUST_IJR_KINDS
    # let the Rust block scan resolve indirect exits through the chain instead of escaping to _create_jobs
    _rust_ijr_scan = True
    # shadow mode: the Python resolvers stay authoritative and every Rust answer is compared against them
    _rust_ijr_shadow = False
    # append shadow-mode mismatches to this JSONL file
    _rust_ijr_shadow_log: str | None = None
    # the Rust block scan asks capstone about bp_as_gpr for every block it decides, and counts disagreements
    _rust_bp_as_gpr_shadow = False
    # the architectures the Rust JumpTableResolver handles; other jumps decline to the Python resolver
    _rust_jt_arches: frozenset[str] = frozenset({"AMD64", "X86", "ARMEL", "ARMHF", "ARMCortexM", "AARCH64", "MIPS32"})
    # on every architecture, answer jumps whose target is not table-shaped (a register, a field load, a word load
    # with an unbounded base, a table with a non-constant base) as unresolved without the Python resolver
    _rust_jt_skip = True
    # also answer table jumps whose index no path bounds as unresolved (K1; loses tables Python resolves)
    _rust_jt_skip_unbounded = False
    # Rust-first runs: also run the Python JumpTableResolver (its writes undone) and record both answers
    _rust_jt_py_shadow = False
    # if not None, overrides JumpTableResolver.deeper_lower_bound (the Python resolver's deeper slices for a table's
    # lower bound). A resolver left at None gets it off when the Rust JumpTableResolver runs in front of it (the Rust
    # resolver always looks deeper) and on otherwise
    _jt_deeper_lower_bound: bool | None = None
    # if not None, overrides JumpTableResolver.check_tables (reject the Python resolver's tables that the Rust
    # resolver's acceptance checks reject). A resolver left at None gets it on behind the Rust JumpTableResolver and
    # off otherwise, so Python-only runs keep Python's answers
    _jt_check_tables: bool | None = None
    # write resolved indirect jumps back (their jobs and job accounting) in the Rust resolver chain
    _rust_ijr_write_back = True
    _job_cls: type = CFGJob
    _transition_edge_cls: type = FunctionTransitionEdge
    _call_edge_cls: type = FunctionCallEdge
    _fakeret_edge_cls: type = FunctionFakeRetEdge
    _return_edge_cls: type = FunctionReturnEdge

    def __init__(
        self,
        binary=None,
        objects=None,
        regions=None,
        pickle_intermediate_results=False,
        symbols=True,
        function_prologues: bool | None = None,
        resolve_indirect_jumps=True,
        force_segment=False,
        force_smart_scan: bool | None = None,
        force_complete_scan=False,
        indirect_jump_target_limit=100000,
        data_references=True,
        cross_references=False,
        normalize=False,
        start_at_entry=True,
        function_starts=None,
        extra_memory_regions=None,
        data_type_guessing_handlers=None,
        arch_options=None,
        indirect_jump_resolvers=None,
        base_state=None,
        exclude_sparse_regions=True,
        skip_specific_regions=True,
        heuristic_plt_resolving=None,
        detect_tail_calls=False,
        low_priority=False,
        cfb=None,
        model=None,
        resume_state: CFGResumeState | None = None,
        eh_frame=True,
        eh_frame_boundaries=True,
        exceptions=True,
        skip_unmapped_addrs=True,
        nodecode_window_size=2048,
        nodecode_threshold=0.6,
        nodecode_step=16483,
        repeating_byte_run_threshold=64,
        indirect_calls_always_return: bool | None = None,
        jumptable_resolver_resolves_calls: bool | None = None,
        retedges: bool = False,
        drop_bad_funcs: bool = True,
        treat_functions_as_complete: bool = True,
        start=None,  # deprecated
        end=None,  # deprecated
        collect_data_references=None,  # deprecated
        extra_cross_references=None,  # deprecated
        elf_eh_frame=None,  # deprecated
        **extra_arch_options,
    ):
        """
        :param binary:                  The binary to recover CFG on. By default the main binary is used.
        :param objects:                 A list of objects to recover the CFG on. By default it will recover the CFG of
                                        all loaded objects.
        :param iterable regions:        A list of tuples in the form of (start address, end address) describing memory
                                        regions that the CFG should cover.
        :param bool pickle_intermediate_results: If we want to store the intermediate results or not.
        :param bool symbols:            Get function beginnings from symbols in the binary.
        :param bool function_prologues: Scan the binary for function prologues, and use those positions as function
                                        beginnings
        :param bool resolve_indirect_jumps: Try to resolve indirect jumps. This is necessary to resolve jump targets
                                            from jump tables, etc.
        :param bool force_segment:      Force CFGFast to rely on binary segments instead of sections.
        :param bool force_complete_scan:    Perform a complete scan on the binary and maximize the number of identified
                                            code blocks.
        :param bool data_references:    Enables the collection of references to data used by individual instructions.
                                        This does not collect 'cross-references', particularly those that involve
                                        multiple instructions.  For that, see `cross_references`
        :param bool cross_references:   Whether CFGFast should collect "cross-references" from the entire program or
                                        not. This will populate the knowledge base with references to and from each
                                        recognizable address constant found in the code. Note that, because this
                                        performs constant propagation on the entire program, it may be much slower and
                                        consume more memory.
                                        This option implies `data_references=True`.
        :param bool normalize:          Normalize the CFG as well as all function graphs after CFG recovery.
        :param bool start_at_entry:     Begin CFG recovery at the entry point of this project. Setting it to False
                                        prevents CFGFast from viewing the entry point as one of the starting points of
                                        code scanning.
        :param list function_starts:    A list of extra function starting points. CFGFast will try to resume scanning
                                        from each address in the list.
        :param list extra_memory_regions: A list of 2-tuple (start-address, end-address) that shows extra memory
                                          regions. Integers falling inside will be considered as pointers.
        :param list indirect_jump_resolvers: A custom list of indirect jump resolvers. If this list is None or empty,
                                             default indirect jump resolvers specific to this architecture and binary
                                             types will be loaded.
        :param base_state:              A state to use as a backer for all memory loads
        :param bool detect_tail_calls:  Enable aggressive tail-call optimization detection.
        :param bool eh_frame:           Retrieve function starts (and maybe sizes later) from the .eh_frame of ELF
                                        binaries or exception records of PE binaries.
        :param bool eh_frame_boundaries: Treat function starts recorded in the .eh_frame of ELF binaries as hard
                                        function boundaries while tracing, the same way symbol addresses are treated.
                                        Without it, a tail-called function that is reached through a jump before it
                                        is reached through a call is absorbed into the caller. Only used if eh_frame
                                        is enabled.
        :param skip_unmapped_addrs:     Ignore all branches into unmapped regions. True by default. You may want to set
                                        it to False if you are analyzing manually patched binaries or malware samples.
        :param indirect_calls_always_return:    Should CFG assume indirect calls must return or not. Assuming indirect
                                        calls must return will significantly reduce the number of constant propagation
                                        runs, but may reduce the overall CFG recovery precision when facing
                                        non-returning indirect calls. By default, we only assume indirect calls always
                                        return for large binaries (region > 50KB).
        :param jumptable_resolver_resolves_calls: Whether JumpTableResolver should resolve indirect calls or not. Most
                                        indirect calls in C++ binaries or UEFI binaries cannot be resolved using jump
                                        table resolver and must be resolved using their specific resolvers. By default,
                                        we will only disable JumpTableResolver from resolving indirect calls for large
                                        binaries (region > 50 KB).
        :param repeating_byte_run_threshold: The minimum length of a run of one repeated byte that CFGFast refuses to
                                        decode as code. Such runs are filler, but many of them decode cleanly (e.g.,
                                        0x91 is `xchg ecx, eax` on x86), so linear disassembly would otherwise walk
                                        through them forever. Runs of the architecture's nop byte are exempt because
                                        execution really does flow through them. Set it to 0 to disable the check.
        :param int start:               (Deprecated) The beginning address of CFG recovery.
        :param int end:                 (Deprecated) The end address of CFG recovery.
        :param CFGArchOptions arch_options: Architecture-specific options.
        :param extra_arch_options:      Any key-value pair in kwargs will be seen as an arch-specific option and will
                                        be used to set the option value in self._arch_options.
        :param retedges:                Whether to add return edges (from function endpoints to their return sites) in
                                        the CFG. Return edges are not added by default because they are often not
                                        useful during analysis; You can set retedges to True or call
                                        make_return_edges() after CFG recovery to create return edges. Note that this
                                        option does not impact function graphs.
        :param model:                   An existing CFGModel to write into. When a partial model from a previously
                                        aborted CFG recovery is passed in, recovery resumes on top of it: bytes covered
                                        by existing nodes and memory data are treated as already scanned and will not
                                        be re-lifted.
        :param treat_functions_as_complete: Whether post-analysis may treat the recovered functions as complete
                                        (drop bad functions, conclude returning=False for functions without
                                        return paths). Set to False for incremental runs that extend a partial
                                        model without completing it (see the resume recipes below).
        :param resume_state:            The resume_state captured by a previously aborted CFGFast instance. Its
                                        unprocessed jobs and unresolved indirect jumps are re-created (with their
                                        original function context) so that the recovery continues where it left off.
                                        Pass it together with model=.
        :param progress_callback:       (Inherited from angr.Analysis.) Callback for CFG recovery progress. The
                                        callback receives (percentage, text=..., cfg=...) where cfg is this CFGFast
                                        instance; calling cfg.abort() from the callback gracefully aborts the analysis:
                                        the core recovery loop stops at the next job boundary, post-analysis still runs
                                        and finalizes the partially recovered model, and cfg.should_abort remains True
                                        so callers can tell the model is partial.
        :param bool show_progressbar:   (Inherited from angr.Analysis.) Show a progressbar during CFG recovery.

        Aborting and resuming CFG recovery:

        After a graceful abort (see progress_callback above), self.resume_state captures the jobs that were still
        unprocessed (with their function context) and the unresolved indirect jumps; self.unprocessed_job_addrs holds
        the corresponding addresses for informational purposes. To resume recovery, create a new CFGFast instance
        reusing the partial model. To resume global scanning and finish the entire binary, re-inject the captured
        state while keeping the seeding options (symbols, function_prologues, eh_frame, force_smart_scan) at their
        original values::

            proj.analyses.CFGFast(model=partial_cfg.model, start_at_entry=False,
                                  resume_state=partial_cfg.resume_state)

        Do not pass unprocessed_job_addrs as function_starts instead: function_starts seeds are treated as function
        heads, which would promote unprocessed call return sites and intra-function jump targets to functions.

        To only resume from specific addresses (they must not be part of the partial model already; seeding an
        already-scanned address is a no-op)::

            proj.analyses.CFGFast(model=partial_cfg.model, function_starts=[addr], start_at_entry=False,
                                  symbols=False, function_prologues=False, eh_frame=False,
                                  force_smart_scan=False, force_complete_scan=False,
                                  treat_functions_as_complete=False)

        treat_functions_as_complete=False tells post-analysis that the resulting model is still partial: functions
        must not be dropped as bad, and returning=False must not be concluded for (possibly truncated) functions -
        such conclusions would poison a later full resume the same way an abort would without them being reset.

        :return: None
        """

        ForwardAnalysis.__init__(self, allow_merging=False)

        if start is not None or end is not None:
            l.warning(
                '"start" and "end" are deprecated and will be removed soon. Please use "regions" to specify one '
                "or more memory regions instead."
            )
            if regions is None:
                regions = [(start, end)]
            else:
                l.warning('"regions", "start", and "end" are all specified. Ignoring "start" and "end".')

        if binary is not None and not objects:
            objects = [binary]

        is_dotnet = (
            isinstance(self.project.loader.main_object, cle.backends.pe.PE)
            and self.project.loader.main_object.is_dotnet
        )

        if function_prologues is None:
            function_prologues = not is_dotnet
            if is_dotnet and once("dotnet_native"):
                l.warning("You're trying to analyze a .NET binary as native code. Are you sure?")
        if force_smart_scan is None:
            force_smart_scan = not is_dotnet
            if is_dotnet and once("dotnet_native"):
                l.warning("You're trying to analyze a .NET binary as native code. Are you sure?")

        CFGBase.__init__(
            self,
            "fast",
            0,
            normalize=normalize,
            binary=binary,
            objects=objects,
            regions=regions,
            exclude_sparse_regions=exclude_sparse_regions,
            skip_specific_regions=skip_specific_regions,
            force_segment=force_segment,
            base_state=base_state,
            resolve_indirect_jumps=resolve_indirect_jumps,
            indirect_jump_resolvers=indirect_jump_resolvers,
            indirect_jump_target_limit=indirect_jump_target_limit,
            detect_tail_calls=detect_tail_calls,
            skip_unmapped_addrs=skip_unmapped_addrs,
            low_priority=low_priority,
            model=model,
        )

        # necessary warnings
        if collect_data_references is not None:
            l.warning(
                '"collect_data_references" is deprecated and will be removed soon. Please use "data_references" instead'
            )
            data_references = collect_data_references
        if extra_cross_references is not None:
            l.warning(
                '"extra_cross_references" is deprecated and will be removed soon. Please use "cross_references" instead'
            )
            cross_references = extra_cross_references

        # data references collection and force smart scan must be enabled at the same time. otherwise decoding errors
        # caused by decoding data will lead to incorrect cascading re-lifting, which is suboptimal
        if force_smart_scan and not data_references:
            l.warning(
                'It is recommended to enable "data_references" if "force_smart_scan" is enabled for best '
                'result. Otherwise you may want to disable "force_smart_scan" or enable '
                '"force_complete_scan".'
            )

        # smart complete scanning and naive complete scanning cannot be enabled at the same time
        if force_smart_scan and force_complete_scan:
            l.warning(
                'You cannot enable "force_smart_scan" and "force_complete_scan" at the same time. I am disabling '
                '"force_complete_scan".'
            )
            force_complete_scan = False

        if elf_eh_frame is not None:
            l.warning('"elf_eh_frame" is deprecated and will be removed soon. Please use "eh_frame" instead.')
            eh_frame = eh_frame or elf_eh_frame

        self._pickle_intermediate_results = pickle_intermediate_results

        self._use_symbols = symbols
        self._use_function_prologues = function_prologues
        self._force_smart_scan = force_smart_scan
        self._force_complete_scan = force_complete_scan
        self._use_eh_frame = eh_frame
        self._eh_frame_boundaries = eh_frame_boundaries
        self._use_exceptions = exceptions
        # the instruction that CET-enabled compilers place at every indirect branch target, i.e., function entries
        self._ibt_marker: bytes | None = {"AMD64": b"\xf3\x0f\x1e\xfa", "X86": b"\xf3\x0f\x1e\xfb"}.get(
            self.project.arch.name
        )
        self._retedges = retedges

        self._nodecode_window_size = nodecode_window_size
        self._nodecode_threshold = nodecode_threshold
        self._nodecode_step = nodecode_step
        self._repeating_byte_run_threshold = repeating_byte_run_threshold
        # a run of the nop byte is transparent -- execution really does flow through it into whatever follows -- so
        # repeating-byte-run detection must leave it alone. other padding bytes are not code, but they are still
        # padding rather than data we failed to recognize.
        nop = self.project.arch.nop_instruction
        self._nop_byte = nop[0] if len(set(nop)) == 1 else None
        self._padding_bytes = {0x00, 0xCC} if self.project.arch.name in {"X86", "AMD64"} else {0x00}
        self._indirect_calls_always_return = indirect_calls_always_return
        self._jumptable_resolver_resolve_calls = jumptable_resolver_resolves_calls

        if self._indirect_calls_always_return is None:
            # heuristics
            self._indirect_calls_always_return = self._regions_size >= 50_000

        if self._jumptable_resolver_resolve_calls is None:
            # heuristics
            self._jumptable_resolver_resolve_calls = self._regions_size < 50_000
        for ijr in self.indirect_jump_resolvers:
            if isinstance(ijr, JumpTableResolver):
                ijr.resolve_calls = self._jumptable_resolver_resolve_calls
                if self._jt_deeper_lower_bound is not None:
                    ijr.deeper_lower_bound = self._jt_deeper_lower_bound
                elif ijr.deeper_lower_bound is None:
                    ijr.deeper_lower_bound = not self._rust_jt_in_front(ijr)
                if self._jt_check_tables is not None:
                    ijr.check_tables = self._jt_check_tables
                elif ijr.check_tables is None:
                    ijr.check_tables = self._rust_jt_in_front(ijr)

        if heuristic_plt_resolving is None:
            # If unspecified, we only enable heuristic PLT resolving when there is at least one binary loaded with the
            # ELF backend
            self._heuristic_plt_resolving = len(self.project.loader.all_elf_objects) > 0
        else:
            self._heuristic_plt_resolving = heuristic_plt_resolving

        self._start_at_entry = start_at_entry
        self._extra_function_starts = function_starts

        self._extra_memory_regions = extra_memory_regions

        self._cross_references = cross_references
        # You need data refs to get cross refs
        self._collect_data_ref = data_references or self._cross_references

        self._arch_options = (
            arch_options if arch_options is not None else CFGArchOptions(self.project.arch, **extra_arch_options)
        )

        self._data_type_guessing_handlers = [] if data_type_guessing_handlers is None else data_type_guessing_handlers

        self._cfb = cfb
        # the CFBlanket's lift profile id per const_prop value (see _cfb_profile)
        self._cfb_profiles: dict[bool, int] = {}
        # whether the CFBlanket gets native records for _cfb_block's blocks; decided when the scan starts
        self._cfb_native_blocks = False

        # mapping to all known thunks
        self._known_thunks = {}
        # their addresses: the extra_stop_points of every lift, shared by the lifted Blocks
        self._known_thunk_addrs: set[int] = set()
        # True while kb.functions is a RecoveryFunctionManager (installed by _pre_analysis)
        self._recovery_functions = False

        # Go runtime functions that never return, that return through gogo without a ret, and the stack-growth
        # stubs, each mapped to the evidence that identified them
        self._go_noreturn_funcs: dict[int, str] = {}
        self._go_resuming_funcs: dict[int, str] = {}
        self._go_stack_growth_funcs: dict[int, str] = {}

        # when True, jump/call targets loaded from registered read-only regions (e.g. PE IAT slots) are
        # constant-folded at lift time and consumed in _create_jobs without invoking indirect jump resolvers
        self._fold_ro_const_loads = False
        # direct libVEX lifting (angr.rustylib.vexlift); None means every block takes the Python lifting path
        self._rust_lifter: VexLifter | None = None
        self._lift_stats: defaultdict[str, int] = defaultdict(int)

        self._initial_state = None

        # Create the segment list
        self._seg_list = SegmentList()

        # loader snapshot and the linear-sweep state (Rust)
        self._loader_snapshot = build_loader_snapshot(self.project.loader, self.project.arch, [self._binary])
        self._binary_object_idx = object_index(self.project.loader, self._binary, [self._binary])
        check_xfg = self.project.arch.name in {"X86", "AMD64"} and not (
            self.project.simos is not None and self.project.simos.name == "Linux"
        )
        self._sweep = LinearSweep(
            self._loader_snapshot,
            list(self._regions.items()),
            list(self._exec_mem_regions),
            self._nodecode_window_size,
            self._nodecode_threshold,
            self._nodecode_step,
            check_xfg,
        )

        self._read_addr_to_run = defaultdict(list)
        self._write_addr_to_run = defaultdict(list)

        # addresses of jobs that were still unprocessed when the analysis was aborted (informational; derived from
        # resume_state)
        self.unprocessed_job_addrs: set[int] = set()
        # the captured state of this analysis if it gets aborted; pass it to a new CFGFast instance (together with
        # model=self.model) to resume the aborted analysis
        self.resume_state: CFGResumeState | None = None
        # the resume state of a previously aborted analysis that this analysis should continue from
        self._input_resume_state = resume_state

        self._remaining_eh_frame_addrs: list[int] | None = None
        # function starts from .eh_frame that act as hard function boundaries during tracing
        self._eh_frame_boundary_addrs: set[int] = set()
        self._eh_frame_boundary_addrs_sorted: list[int] = []
        self._remaining_function_prologue_addrs: list[int] | None = None
        # all prologue hits; direct unconditional jumps onto one are treated as tail calls
        self._function_prologue_addrs: set[int] = set()
        self._used_function_prologue_addrs: set[int] = set()
        self._ptr_hints: SortedDict | None = None
        self._processed_eh_prolog3_callsites: set[int] = set()
        self._processed_cxx_frame_handler3_callsites: set[int] = set()
        self._processed_seh_prolog4_callsites: set[tuple[int, int]] = set()

        # exception handling
        self._exception_handling_by_endaddr = SortedDict()

        self._last_percentage = 0.0
        self._last_progress_notify = 0.0
        # record the number of resolved and unresolved indirect jumps *during* _process_unresolved_indirect_jumps()
        # always clear them after returning from _process_unresolved_indirect_jumps()
        self._transitory_resolved_indirect_jumps = 0
        self._transitory_unresolved_indirect_jumps = 0
        # jump tables that the compiler emitted without a bounds check are sized from data references, so they are
        # resolved only after the rest of the analysis is exhausted and those references are complete
        self._defer_unbounded_jumptables = True

        self._drop_bad_funcs = drop_bad_funcs
        self._treat_functions_as_complete = treat_functions_as_complete

        self.stage: str = ""

        #
        # Variables used during analysis
        #
        self._scan: ScanState | None = None
        # ScanState.take_completed filter mode; None selects CFGBase._make_completed_functions
        self._completed_filter: int | None = None
        self._returning_analyzer: ReturningAnalyzer | None = None
        self._returning_manager: RecoveryFunctionManager | None = None
        self._block_scanner: BlockScanner | None = None
        self._block_scan_stats: dict[str, int] = {}
        self._ijr_stats: dict[str, int] = {}
        self._ijr_shadow_mismatches: list[dict] = []
        self._ijr_jt_records: list[dict] = []
        self._pending_jobs = None  # type: ignore
        self._traced_addresses = None  # type: ignore
        # The known call targets of each indirect call block whose call target depends on its predecessors
        self._predecessor_dependent_calls: dict[int, set[int]] = {}
        self._function_returns = None  # type: ignore
        self._function_exits = None  # type: ignore
        self._gp_value: int | None = None
        self._ro_region_cdata_cache: list | None = None
        self._job_ctr = 0
        self._decoding_assumptions: dict[int, DecodingAssumption] = {}
        self._arm_mode_evidence_checked = False
        # The ARMDecodingMode that the force scan does not guess. None to allow both decoding modes.
        self._arm_mode_without_evidence: int | None = None
        self._decoding_assumption_relations: networkx.DiGraph = None  # type: ignore

        # A mapping between address and the actual data in memory
        # self._memory_data = { }
        # A mapping between address of the instruction that's referencing the memory data and the memory data itself
        # self.insn_addr_to_memory_data = { }
        # self._graph = None

        # Start working!
        try:
            self._analyze()
        except BaseException:
            self._uninstall_recovery_functions()
            raise
        finally:
            # the snapshot pins the loader's backer buffers; it is analysis-time only
            self._loader_snapshot = None
            self._sweep = None

    def __getstate__(self):
        self._drain_new_memory_data_addrs()
        d = dict(self.__dict__)
        d["_progress_callback"] = None
        d["_rust_lifter"] = None
        d["_loader_snapshot"] = None
        d["_sweep"] = None
        if self._scan is not None:
            d["_scan"] = d["_pending_jobs"] = d["_traced_addresses"] = d["_function_returns"] = None
            d["_completed_functions"] = set(self._completed_functions)
        d["_block_scanner"] = None
        d["_ijr_chain"] = d["_ijr_fcp"] = None
        d["_returning_analyzer"] = d["_returning_manager"] = None
        return d

    def __setstate__(self, d):
        self.__dict__.update(d)

    #
    # Utils
    #

    @staticmethod
    def _calc_entropy(data, size=None):
        """
        Calculate the entropy of a piece of data

        :param data: The target data to calculate entropy on
        :param size: Size of the data, Optional.
        :return: A float
        """

        if not data:
            return 0
        entropy = 0
        if size is None:
            size = len(data)

        data = bytes(memoryview(data)[:size])
        for x in range(256):
            p_x = float(data.count(x)) / size
            if p_x > 0:
                entropy += -p_x * math.log2(p_x)
        return entropy

    #
    # Properties
    #

    @property
    def graph(self) -> SpillingCFG:
        return self._model.graph

    @property
    def _insn_addr_to_memory_data(self):
        l.warning("_insn_addr_to_memory_data has been made public and is deprecated. Please fix your code accordingly.")
        return self._model.insn_addr_to_memory_data

    @property
    def _memory_data(self):
        return self._model.memory_data

    @property
    def memory_data(self):
        return self._model.memory_data

    @property
    def jump_tables(self):
        return self._model.jump_tables

    @property
    def insn_addr_to_memory_data(self):
        return self._model.insn_addr_to_memory_data

    #
    # Private methods
    #

    # Progress bar management

    def _calculate_progress_and_notify(self, skip_percentage: bool = False) -> None:
        # Do not calculate progress if the user doesn't care about the progress at all
        if not (self._show_progressbar or self._progress_callback):
            return

        # Do not notify too often; this method is called hundreds of thousands of times on large binaries.
        now = time.perf_counter()
        if now - self._last_progress_notify < PROGRESS_NOTIFY_INTERVAL:
            return
        self._last_progress_notify = now

        max_percentage_stage_1 = 50.0
        if not skip_percentage:
            percentage = min(
                self._seg_list.occupied_size * max_percentage_stage_1 / self._regions_size, max_percentage_stage_1
            )
        else:
            percentage = self._last_percentage
        ram_usage = self.ram_usage / (1024 * 1024)
        transitory = self._transitory_resolved_indirect_jumps + self._transitory_unresolved_indirect_jumps
        # p - pending
        # r - resolved
        # ur - unresolved
        if transitory > 0:
            indir_jump_text = (
                f"{len(self._indirect_jumps_to_resolve) - transitory}p/"
                + f"{self._transitory_resolved_indirect_jumps}r/"
                + f"{self._transitory_unresolved_indirect_jumps}ur/"
                + f"{len(self.indirect_jumps)} IJs"
            )
        else:
            indir_jump_text = f"{len(self._indirect_jumps_to_resolve)}p/{len(self.indirect_jumps)} IJs"
        text = (
            f"{self.stage} | {len(self.functions)} funcs, {len(self.graph)} blocks | "
            + indir_jump_text
            + " | "
            + f"{ram_usage:0.2f} MB RAM"
        )
        self._update_progress(percentage, text=text, cfg=self)

    def _update_progress(self, percentage, text=None, **kwargs):
        self._last_percentage = percentage
        super()._update_progress(percentage, text=text, **kwargs)

    # Methods for scanning the entire image

    def _next_unscanned_addr(self, alignment=None):
        """
        Find the next address that we haven't processed

        :param alignment: Assures the address returns must be aligned by this number
        :return: An address to process next, or None if all addresses have been processed
        """

        return self._sweep.next_unscanned_addr(self._seg_list, alignment)

    def _update_unscanned_addr(self, new_addr: int):
        self._sweep.update_unscanned_addr(new_addr)

    def _load_a_byte_as_int(self, addr):
        if self._base_state is not None:
            try:
                val = self._base_state.mem_concrete(addr, 1, inspect=False, disable_actions=True)
            except SimValueError:
                # Not concretizable
                l.debug("Address %#x is not concretizable!", addr)
                return None
        else:
            val = self._loader_snapshot.load_byte(addr)
            if val is None:
                return None
        return val

    @property
    def _byte_loader(self):
        # the sweep reads bytes from the snapshot unless a base state overrides memory
        return self._load_a_byte_as_int if self._base_state is not None else None

    def _repeating_byte_run_length(self, start_addr: int, min_length: int, ignore: int | None = None) -> int:
        """
        Measure the run of one repeated byte that begins at ``start_addr``, bounded by the enclosing region.

        :param start_addr:  The address the run has to begin at.
        :param min_length:  The shortest run that counts.
        :param ignore:      A byte whose runs are not reported.
        :return:            The length of the run, or 0 if it is shorter than ``min_length``.
        """

        return self._sweep.repeating_byte_run_length(start_addr, min_length, ignore)

    def _apply_memory_data_requests(self, requests: list[tuple[int, int, str]]) -> None:
        """
        Store the MemoryData records the linear sweep asked for, in the order it found them.
        """

        for addr, size, sort in requests:
            md = MemoryData(addr, size, sort)
            if sort in (MemoryDataSort.String, MemoryDataSort.UnicodeString):
                md.fill_content(self.project.loader)
            self.model.memory_data[addr] = md

    def _next_code_addr(self):
        addr, requests = self._sweep.next_code_addr(self._seg_list, self._byte_loader)
        self._apply_memory_data_requests(requests)
        return addr

    def _next_code_addr_smart(self) -> int | None:
        addr, requests = self._sweep.next_code_addr_smart(self._seg_list, self._byte_loader)
        self._apply_memory_data_requests(requests)
        return addr

    # Overridden methods from ForwardAnalysis

    def _job_key(self, job: CFGJob):
        return job.addr

    @staticmethod
    def _capture_resume_job(job: CFGJob) -> ResumeJob:
        """
        Convert an unprocessed CFGJob into a ResumeJob descriptor that carries no CFGNode references.
        """
        func_edges = []
        for edge in job._func_edges or ():
            if isinstance(edge, (FunctionTransitionEdge, PyFunctionTransitionEdge)):
                func_edges.append(
                    (
                        "transition",
                        edge.dst_addr,
                        edge.src_func_addr,
                        edge.to_outside,
                        edge.dst_func_addr,
                        edge.stmt_idx,
                        edge.ins_addr,
                        edge.is_exception,
                    )
                )
            elif isinstance(edge, (FunctionCallEdge, PyFunctionCallEdge)):
                func_edges.append(
                    (
                        "call",
                        edge.dst_addr,
                        edge.ret_addr,
                        edge.src_func_addr,
                        edge.syscall,
                        edge.stmt_idx,
                        edge.ins_addr,
                    )
                )
            elif isinstance(edge, (FunctionFakeRetEdge, PyFunctionFakeRetEdge)):
                func_edges.append(("fakeret", edge.dst_addr, edge.src_func_addr, edge.confirmed))
            elif isinstance(edge, (FunctionReturnEdge, PyFunctionReturnEdge)):
                func_edges.append(("return", edge.ret_from_addr, edge.ret_to_addr, edge.dst_func_addr))
        # only integer source addresses can be re-resolved against the model when resuming
        src_node_addr = job.src_node.addr if job.src_node is not None else None
        return ResumeJob(
            addr=job.addr,
            func_addr=job.func_addr,
            jumpkind=job.jumpkind,
            returning_source=job.returning_source,
            syscall=job.syscall,
            gp=job.gp,
            last_addr=job.last_addr,
            src_node_addr=src_node_addr if isinstance(src_node_addr, int) else None,
            src_ins_addr=job.src_ins_addr,
            src_stmt_idx=job.src_stmt_idx,
            func_edges=tuple(func_edges),
        )

    def _rebuild_resume_job(self, rj: ResumeJob) -> CFGJob:
        """
        Re-create a CFGJob from a ResumeJob descriptor, re-resolving the source block against the current model (the
        original node may have been replaced during normalization).
        """
        src_node = None
        if rj.src_node_addr is not None:
            src_node = self._model.get_any_node(rj.src_node_addr, force_fastpath=True)
            if rj.src_ins_addr is not None and (
                src_node is None
                or src_node.size is None
                or not src_node.addr <= rj.src_ins_addr < src_node.addr + src_node.size
            ):
                # the source block was split (normalization); find the node that contains the source instruction
                node = self._model.get_any_node(rj.src_ins_addr, anyaddr=True)
                if node is not None:
                    src_node = node

        func_edges = []
        for desc in rj.func_edges:
            tag = desc[0]
            if tag == "return":
                func_edges.append(self._return_edge_cls(desc[1], desc[2], desc[3]))
            elif src_node is None:
                continue
            elif tag == "transition":
                func_edges.append(
                    self._transition_edge_cls(
                        src_node,
                        desc[1],
                        desc[2],
                        to_outside=desc[3],
                        dst_func_addr=desc[4],
                        stmt_idx=desc[5],
                        ins_addr=desc[6],
                        is_exception=desc[7],
                    )
                )
            elif tag == "call":
                func_edges.append(
                    self._call_edge_cls(
                        src_node, desc[1], desc[2], desc[3], syscall=desc[4], stmt_idx=desc[5], ins_addr=desc[6]
                    )
                )
            elif tag == "fakeret":
                func_edges.append(self._fakeret_edge_cls(src_node, desc[1], desc[2], confirmed=desc[3]))

        return self._job_cls(
            rj.addr,
            rj.func_addr,
            rj.jumpkind,
            last_addr=rj.last_addr,
            src_node=src_node,
            src_ins_addr=rj.src_ins_addr,
            src_stmt_idx=rj.src_stmt_idx,
            returning_source=rj.returning_source,
            syscall=rj.syscall,
            func_edges=func_edges or None,
            job_type=CFGJobType.NORMAL,
            gp=rj.gp,
        )

    def _seed_resume_state(self, resume_state: CFGResumeState) -> None:
        """
        Re-create the unprocessed jobs and unresolved indirect jumps of a previously aborted CFG recovery. Jobs are
        re-created with their original function context (func_addr) and source block/function edges, so mid-function
        block addresses (e.g., call return sites and intra-function jump targets) are neither promoted to function
        heads the way function_starts seeds would be, nor left without incoming edges (which would make
        make_functions treat them as unreachable function chunks).
        """
        for rj in resume_state.jobs:
            if rj.jumpkind == "Ijk_FakeRet" and rj.returning_source is not None:
                if (
                    self.functions.contains_addr(rj.returning_source)
                    and self.functions.get_by_addr(rj.returning_source, meta_only=True).returning is False
                ):
                    # the callee is already known to never return; do not re-create the return-site job
                    continue
                if (
                    self.functions.contains_addr(rj.returning_source)
                    and self.functions.get_by_addr(rj.returning_source, meta_only=True).returning is True
                ):
                    self._pending_jobs.add_returning_function(rj.returning_source)
            job = self._rebuild_resume_job(rj)
            if rj.jumpkind == "Ijk_FakeRet":
                self._pending_jobs.add_job(job)
            else:
                self._insert_job(job)
            self._register_analysis_job(rj.func_addr, job)

        for ij in resume_state.indirect_jumps:
            self.indirect_jumps[ij.addr] = ij
            self._indirect_jumps_to_resolve[ij] = None
            self._register_analysis_job(ij.func_addr, ij)

    def _init_scan_state(self) -> None:
        """
        Create the containers of the scan loop: a Rust ScanState for integer-keyed CFGs over a
        RecoveryFunctionManager, or the Python containers otherwise.
        """
        if self._rust_scan_state and self._recovery_functions:
            graph = self.model.graph
            node_of_id = graph._keys.node_of_id
            model = self.model
            scan = ScanState(resolver=lambda idx: node_of_id(idx, model))
            functions = self.kb.functions
            assert isinstance(functions, RecoveryFunctionManager)
            scan.bind(
                graph._graph,
                functions.store,
                functions,
                self.kb,
                self.project._sim_procedures,
                (SimMemoryError, SimEngineError),
            )
            scan.traced.update(graph.node_addrs())
            self._scan = scan
            self._pending_jobs = scan.pending
            self._traced_addresses = scan.traced
            self._function_returns = scan
            completed = scan.completed
            for addr in self._completed_functions:
                completed.add(addr)
            self._completed_functions = completed
            self._completed_filter = self._completed_filter_mode()
            self._init_returning_analyzer(functions)
            return

        self._scan = None
        self._pending_jobs = PyPendingJobs(self.kb, self._deregister_analysis_job)
        self._traced_addresses = set(self.model.graph.node_addrs())
        self._function_returns = PyFunctionReturns()
        self._job_cls = PyCFGJob
        self._transition_edge_cls = PyFunctionTransitionEdge
        self._call_edge_cls = PyFunctionCallEdge
        self._fakeret_edge_cls = PyFunctionFakeRetEdge
        self._return_edge_cls = PyFunctionReturnEdge

    def _init_block_scanner(self) -> None:
        """
        Set up the Rust per-block scan when this run can use it: the Rust scan state and lifter, a supported
        architecture, and none of the per-job hooks overridden by a subclass.
        """
        self._drain_new_memory_data_addrs()
        self._block_scanner = None
        if not self._rust_block_scan or self._scan is None or self._rust_lifter is None or self._sweep is None:
            return
        cls = type(self)
        for name in (
            "_pre_job_handling",
            "_get_successors",
            "_handle_successor",
            "_post_job_handling",
            "_intra_analysis",
            "_scan_block",
            "_scan_irsb",
            "_scan_procedure",
            "_generate_cfgnode",
            "_create_jobs",
            "_create_job_call",
            "_is_branching_to_outside",
            "_process_block_arch_specific",
            "_collect_data_references",
            "_add_data_reference",
            "_get_initial_registers",
            "_is_call_returning",
            "_graph_add_edge",
            "_function_add_node",
            "_function_add_return_site",
            "_post_process_successors",
            "_block_restores_lr",
            "_job_queue_empty",
            "_pop_pending_job",
        ):
            if getattr(cls, name) is not getattr(CFGFast, name):
                return
        syscall = self._syscall_check_spec()
        graph = self.model.graph
        node_of_id = graph._keys.node_of_id
        model = self.model
        self._block_scanner = BlockScanner(
            self,
            self._scan,
            graph._graph,
            self.kb.functions.store,
            self._rust_lifter,
            self._loader_snapshot,
            self._sweep,
            lambda idx: node_of_id(idx, model),
            syscall,
            [(end, exc.handler_addr) for end, exc in self._exception_handling_by_endaddr.items()],
            [sort for sort in MEMORY_DATA_SORTS if sort is not None],
            self.project.arch.registers,
            (
                (
                    self._arch_options.ret_jumpkind_heuristics,
                    self._arch_options.pattern_match_ifuncs,
                    self._arch_options.has_arm_code,
                )
                if is_arm_arch(self.project.arch)
                else None
            ),
        )
        if self._cfb is not None:
            self._block_scanner.set_cfb(True, self._cfb_native_blocks)

    def _cfb_block(self, addr: int, size: int) -> Block:
        """
        The Block that the Python path hands to the CFBlanket for a block the Rust lifter lifted: the same lift
        options, lifted lazily.
        """
        # self._lift() with its defaults spelled out: one Block per Rust-lifted node, so skip the kwargs plumbing
        return self.project.factory.block(
            addr,
            size=size,
            collect_data_refs=True,
            strict_block_end=True,
            load_from_ro_regions=True,
            const_prop=self._fold_ro_const_loads,
            extra_stop_points=self._known_thunk_addrs,
            backup_state=self._base_state,
            opt_level=1,
            cross_insn_opt=False,
        )

    def _cfb_native(self) -> bool:
        """
        Whether the CFBlanket gets native records for the blocks _cfb_block would create. A Block created with a
        backup state, or while there are patches, reads its bytes at once, so those are created eagerly.
        """
        return self._base_state is None and not self.project.kb.patches.has_patches()

    def _cfb_profile(self) -> int:
        """
        The CFBlanket lift profile of _cfb_block with the current options.
        """
        const_prop = self._fold_ro_const_loads
        profile = self._cfb_profiles.get(const_prop)
        if profile is None:
            assert self._cfb is not None
            profile = self._cfb.register_block_profile(
                {
                    "collect_data_refs": True,
                    "strict_block_end": True,
                    "load_from_ro_regions": True,
                    "const_prop": const_prop,
                    "extra_stop_points": self._known_thunk_addrs,
                    "backup_state": self._base_state,
                    "opt_level": 1,
                    "cross_insn_opt": False,
                }
            )
            self._cfb_profiles[const_prop] = profile
        return profile

    def _cfb_scan_args(self) -> tuple[CfbStore, int, bool, bool]:
        """
        (store, lift profile, whether events are wanted, whether on_object_added wants them one by one) for the Rust
        scan's CFBlanket blocks.
        """
        assert self._cfb is not None
        cfb = self._cfb
        return cfb._store, self._cfb_profile(), cfb._want_events, cfb._on_object_added_callback is not None

    def _cfb_deliver_events(self) -> None:
        assert self._cfb is not None
        self._cfb._deliver_events()

    def _cfb_begin_scan_batch(self) -> None:
        assert self._cfb is not None
        self._cfb._bulk_enter()

    def _cfb_end_scan_batch(self) -> None:
        assert self._cfb is not None
        self._cfb._bulk_exit()

    def _cfb_add_rust_blocks(self, blocks: list[tuple[int, int]]) -> None:
        """
        Add the blocks of the nodes that the Rust per-block scan created to the CFBlanket, in creation order.
        """
        assert self._cfb is not None
        is_arm = is_arm_arch(self.project.arch)
        self._cfb.add_objs((addr & ~1 if is_arm else addr, self._cfb_block(addr, size)) for addr, size in blocks)

    def _rust_decoding_assumption(
        self, src_realaddr: int | None, real_addr: int, size: int, is_thumb: bool, jumpkind: str
    ) -> None:
        """
        The decoding assumption _generate_cfgnode records for an ARM block lifted by the Rust block scan.
        """
        assumption = DecodingAssumption(real_addr, size, ARMDecodingMode.THUMB if is_thumb else ARMDecodingMode.ARM)
        if src_realaddr is not None and jumpkind != "Ijk_Call":
            self._decoding_assumption_relations.add_edge(src_realaddr, real_addr)
        self._decoding_assumptions[real_addr] = assumption

    def _rust_post_process_successors(self, irsb: LiftSummary, successors: list[tuple]) -> list[int]:
        """
        _post_process_successors for the Rust block scan; each successor carries its index as a fifth item.
        """
        return [suc[4] for suc in self._post_process_successors(irsb, successors)]

    def _release_block_scanner(self) -> None:
        if self._block_scanner is not None:
            self._drain_new_memory_data_addrs()
            self._block_scan_stats = dict(self._block_scanner.stats())
            self._lift_stats["rust"] += self._block_scan_stats.get("lift:rust", 0)
            self._block_scanner = None

    def _drain_new_memory_data_addrs(self) -> None:
        """
        Move the addresses of the memory data that the Rust block scan recorded into _new_memory_data_addrs.
        """
        if self._block_scanner is not None:
            self._new_memory_data_addrs.update(self._block_scanner.take_new_memory_data_addrs())

    def record_memory_data_addr(self, addr: int) -> None:
        # keep the order in which the addresses were found
        self._drain_new_memory_data_addrs()
        super().record_memory_data_addr(addr)

    def reset_memory_data_addrs(self) -> None:
        if self._block_scanner is not None:
            self._block_scanner.take_new_memory_data_addrs()
        super().reset_memory_data_addrs()

    def _syscall_check_spec(self) -> tuple:
        """
        How Rust tells syscall addresses apart (project.simos.is_syscall_addr): ("never",), ("userland", kernel_base,
        align, max_number), ("dict", handlers) or ("callback", is_syscall_addr).
        """
        simos = self.project.simos
        if simos is None or type(simos).is_syscall_addr is SimOS.is_syscall_addr:
            return ("never",)
        if type(simos).is_syscall_addr is SimUserland.is_syscall_addr:
            assert isinstance(simos, SimUserland)
            if simos.kernel_base is None:
                return ("never",)
            if simos.unknown_syscall_number is None:
                return ("callback", simos.is_syscall_addr)
            return ("userland", simos.kernel_base, simos.syscall_addr_alignment, simos.unknown_syscall_number)
        if type(simos).is_syscall_addr is SimWindows.is_syscall_addr:
            assert isinstance(simos, SimWindows)
            return ("dict", simos._syscall_handlers)
        return ("callback", simos.is_syscall_addr)

    def _init_returning_analyzer(self, functions: RecoveryFunctionManager) -> None:
        """
        Set up the Rust returning fixpoint for the scan-time calls of _analyze_function_features, unless a subclass
        overrides what it ports.
        """
        self._returning_analyzer = None
        self._returning_manager = None
        simos = self.project.simos
        cls = type(self)
        if (
            not self._rust_returning
            or self._scan is None
            or self._sweep is None
            or simos is None
            or cls._determine_function_returning is not CFGBase._determine_function_returning
            or cls._inside_regions is not CFGBase._inside_regions
        ):
            return
        # syscall_from_addr returns a procedure only for is_syscall_addr addresses in these implementations
        if type(simos).syscall_from_addr in (
            SimOS.syscall_from_addr,
            SimUserland.syscall_from_addr,
            SimWindows.syscall_from_addr,
        ):
            syscall = self._syscall_check_spec()
        else:
            syscall = ("always",)
        self._returning_analyzer = ReturningAnalyzer(
            self._scan,
            functions.store,
            self._sweep,
            self.project._sim_procedures,
            UnresolvableJumpTarget,
            syscall,
            self._syscall_returning,
        )
        self._returning_manager = functions

    def _syscall_returning(self, addr: int) -> bool | None:
        try:
            procedure = self.project.simos.syscall_from_addr(addr, allow_unsupported=False)
        except AngrUnsupportedSyscallError:
            return None
        if procedure is not None and hasattr(procedure, "NO_RET"):
            return not procedure.NO_RET
        return None

    def _analyze_function_features(self, all_funcs_completed=False):
        analyzer = self._returning_analyzer
        functions = self.kb.functions
        if analyzer is None or functions is not self._returning_manager or self._updated_nonreturning_functions is None:
            return super()._analyze_function_features(all_funcs_completed=all_funcs_completed)
        assert isinstance(functions, RecoveryFunctionManager)
        ret, noret = analyzer.analyze(list(self._updated_nonreturning_functions), all_funcs_completed)
        # the RecoveryFunction.returning setter marks the view dirty
        views = functions._views
        for addr in itertools.chain(ret, noret):
            view = views.get(addr)
            if view is not None:
                view.mark_dirty()
        return {"functions_return": ret, "functions_do_not_return": noret}

    def _completed_filter_mode(self) -> int | None:
        """
        The ScanState.take_completed filter for this run: 1 (AMD64), 2 (X86), 0 (no _function_completed work), or None
        for the Python path (an overridden _function_completed, or Clinic data references on pcode arches).
        """
        if not self._rust_completed_filter or type(self)._function_completed is not CFGFast._function_completed:
            return None
        arch_name = self.project.arch.name
        if self._collect_data_ref and ":" in arch_name:
            return None
        if arch_name == "AMD64":
            return 1
        if arch_name == "X86":
            return 2
        return 0

    def _make_completed_functions(self):
        scan = self._scan
        if (
            scan is not None
            and self._completed_filter is not None
            and self._loader_snapshot is not None
            and not self.project.kb.patches.values()
        ):
            completed = scan.take_completed(self._loader_snapshot, self._completed_filter)
            if completed is not None:
                candidates, newly_completed = completed
                # the functions that are not candidates still lose their cached propagation results
                self._discard_constant_propagations(newly_completed)
                for func_addr in candidates:
                    self._function_completed(func_addr)
                return
        super()._make_completed_functions()

    def _discard_constant_propagations(self, func_addrs: list[int]) -> None:
        """
        Drop the propagation results that ConstantResolver cached for these functions, in kb.propagations and in the
        Rust resolver chain.
        """
        if not func_addrs:
            return
        discard = self.kb.propagations.discard
        for func_addr in func_addrs:
            discard(("FCP", func_addr))
        chain = self._ijr_chain
        if chain is not None:
            chain.functions_completed(func_addrs)

    def _rust_jt_in_front(self, resolver: JumpTableResolver) -> bool:
        """
        Whether the Rust JumpTableResolver answers this run's tables before the Python resolver does.
        """
        return (
            self._rust_ijr
            and self._resolve_indirect_jumps
            and "JumpTableResolver" in self._rust_ijr_kinds
            and type(resolver) is JumpTableResolver
            and resolver.use_rust
            and self.project.arch.name in self._rust_jt_arches
        )

    def _init_ijr_chain(self) -> None:
        """
        Set up the Rust resolver chain when this run can use it.
        """
        self._ijr_chain = None
        self._ijr_fcp = None
        if not self._rust_ijr or not self._resolve_indirect_jumps:
            return
        cls = type(self)
        for name in (
            "_lift",
            "_resolve_indirect_jump_timelessly",
            "_timeless_precheck",
            "_ijr_stmt_block",
            "_process_one_indirect_jump",
            "_process_unresolved_indirect_jumps",
            "_indirect_jump_encountered",
            "_resolve_plt",
            "_ijr_unresolved_jump",
            "_addr_in_exec_memory_regions",
        ):
            if getattr(cls, name) is not getattr(CFGFast, name):
                return
        self._ijr_chain = build_ijr_chain(self)
        self._ijr_fcp = build_ijr_fcp_service(self)
        if self._rust_ijr_scan and self._ijr_chain is not None and self._block_scanner is not None:
            elf_objects = self.project.loader.all_elf_objects
            self._block_scanner.set_ijr(
                self._ijr_chain,
                bool(self._heuristic_plt_resolving and not elf_objects),
                [a for obj in elf_objects for a in obj.reverse_plt] if self._heuristic_plt_resolving else [],
                self.indirect_jumps,
            )

    def _ijr_unresolved_jump(
        self,
        addr: int,
        irsb: LiftSummary,
        cfg_node: CFGNode,
        stmt_idx: int,
        ins_addr: int,
        current_function_addr: int,
        jumpkind: str,
    ) -> list[CFGJob]:
        """
        What _create_jobs does for an indirect exit that the timeless resolvers left unresolved, for the Rust block
        scan (no PLT heuristic or PLT function, no IndirectJump at addr yet): record the IndirectJump for the
        deferred resolvers, and for a call, its fake-return.
        """
        arch = self.project.arch
        if arch.branch_delay_slot and block_is_single_instruction(
            cfg_node.instruction_addrs, cfg_node.addr, cfg_node.size, arch
        ):
            # the block cannot hold both a branch and its delay slot; the indirect exit is a decode artifact
            return []
        branch_ins_addr = block_branch_ins_addr(cfg_node.instruction_addrs, cfg_node.addr, cfg_node.size, arch)
        ij = IndirectJump(
            addr,
            branch_ins_addr if branch_ins_addr is not None else addr,
            current_function_addr,
            jumpkind,
            stmt_idx,
            resolved_targets=[],
        )
        self.indirect_jumps[addr] = ij
        self._indirect_jumps_to_resolve[ij] = None
        self._register_analysis_job(current_function_addr, ij)
        if jumpkind == "Ijk_Call":
            return self._create_job_call(
                addr, irsb, cfg_node, stmt_idx, ins_addr, current_function_addr, None, jumpkind
            )
        return []

    def _release_ijr_chain(self) -> None:
        chain = self._ijr_chain
        fcp = self._ijr_fcp
        self._ijr_chain = None
        self._ijr_fcp = None
        if chain is None and fcp is None:
            return
        stats: dict[str, int] = {}
        mismatches: list[dict] = []
        if chain is not None:
            stats.update(chain.stats())
            mismatches += [dict(m) for m in chain.mismatches()]
        if fcp is not None:
            stats.update(fcp.stats())
            mismatches += [dict(m) for m in fcp.mismatches()]
        self._ijr_stats = stats
        # resolvers whose answers may differ (JumpTableResolver) record every shadowed jump, classified offline
        self._ijr_shadow_mismatches = [m for m in mismatches if m["what"] != "classified"]
        self._ijr_jt_records = [m for m in mismatches if m["what"] == "classified"]
        if self._rust_ijr_shadow_log is not None and self._ijr_shadow_mismatches:
            with open(self._rust_ijr_shadow_log, "a", encoding="utf-8") as f:
                f.writelines(json.dumps(m) + "\n" for m in self._ijr_shadow_mismatches)

    def _release_scan_tables(self) -> None:
        """
        Release what only the scan loop and the passes before make_functions() use. The pending jobs and the
        FunctionReturns stay for _analyze_all_function_features().
        """
        self._release_block_scanner()
        if self._ijr_chain is not None or self._ijr_fcp is not None:
            self._release_ijr_chain()
        self._completed_filter = None
        self._returning_analyzer = None
        self._returning_manager = None
        self._traced_addresses = None  # type: ignore
        if self._scan is not None:
            self._completed_functions = set(self._completed_functions)
            self._scan.release_scan_tables()

    def _release_scan_state(self) -> None:
        self._release_scan_tables()
        self._scan = None
        self._pending_jobs = None  # type: ignore
        self._function_returns = None

    # Job queue and job accounting live in the ScanState when there is one

    @property
    def jobs(self):
        if self._scan is None:
            yield from super().jobs
        else:
            yield from self._scan.queued_jobs()

    def has_job(self, job) -> bool:
        if self._scan is None:
            return super().has_job(job)
        return self._scan.has_job_addr(job.addr)

    def _has_queued_jobs(self) -> bool:
        if self._scan is None:
            return bool(self._job_info_queue)
        return self._scan.queue_len() > 0

    def _queued_jobs(self) -> list:
        if self._scan is None:
            return [job_info.job for job_info in self._job_info_queue]
        return self._scan.queued_jobs()

    def _insert_job(self, job) -> None:
        if self._scan is None:
            super()._insert_job(job)
        else:
            self._scan.push(job)

    def _peek_job(self, pos: int):
        if self._scan is None:
            return super()._peek_job(pos)
        return self._scan.peek_at(pos)

    def _remove_job(self, predicate) -> None:
        if self._scan is None:
            super()._remove_job(predicate)
        else:
            self._scan.remove_jobs_by_mask([bool(predicate(job)) for job in self._scan.queued_jobs()])

    def _register_analysis_job(self, func_addr, job):
        if self._scan is None:
            super()._register_analysis_job(func_addr, job)
        else:
            self._scan.register_job(func_addr, job)

    def _deregister_analysis_job(self, func_addr, job):
        if self._scan is None:
            super()._deregister_analysis_job(func_addr, job)
        else:
            self._scan.deregister_job(func_addr, job)

    def _get_finished_functions(self):
        if self._scan is None:
            return super()._get_finished_functions()
        return self._scan.finished_functions()

    def _cleanup_analysis_jobs(self, finished_func_addrs=None):
        if self._scan is None:
            super()._cleanup_analysis_jobs(finished_func_addrs=finished_func_addrs)
            return
        if finished_func_addrs is None:
            finished_func_addrs = self._get_finished_functions()
        self._scan.cleanup_analysis_jobs(list(finished_func_addrs))

    def _analysis_core_baremetal(self) -> None:
        scan = self._scan
        if scan is None:
            super()._analysis_core_baremetal()
            return

        # ForwardAnalysis._analysis_core_baremetal over the ScanState queue
        if not scan.queue_len():
            self._job_queue_empty()

        while not self.should_abort:
            if self._status_callback is not None:
                self._status_callback(self)

            if self.should_abort:
                return

            if not scan.queue_len():
                self._job_queue_empty()

            if not scan.queue_len():
                break

            # the Rust per-block scan processes jobs until the queue runs empty or the front job needs Python; under
            # low_priority it also returns after a time budget so that other threads get the GIL
            runner = self._block_scanner
            if runner is not None and self._status_callback is None:
                if not self._low_priority:
                    if not runner.run(self):
                        continue
                elif not runner.run(self, RUST_SCAN_BUDGET_NS):
                    self._release_gil(1, 1, 0.001)
                    continue

            job = scan.peek()
            try:
                self._pre_job_handling(job)
            except AngrDelayJobNotice:
                continue
            except AngrSkipJobNotice:
                scan.pop_front(job.addr)
                continue

            scan.pop_front(job.addr)

            successors = self._get_successors(job)
            all_new_jobs = []
            for successor in successors:
                new_jobs = self._handle_successor(job, successor, successors)
                if new_jobs:
                    all_new_jobs.extend(new_jobs)
                    for new_job in new_jobs:
                        self._insert_job(new_job)
            self._post_job_handling(job, all_new_jobs, successors)

            if self.should_abort:
                break

            self._intra_analysis()

    def _pre_analysis(self):
        self.stage = "Pre-analysis"

        self._install_recovery_functions()

        # Create a read-only memory view in loader for faster data loading
        self.project.loader.gen_ro_memview()

        # Call _initialize_cfg() before self.functions is used.
        self._initialize_cfg()
        self.kb.xrefs.bind_cfg_model(self._model)

        # Scan for __x86_return_thunk and friends
        self._known_thunks = self._find_thunks()
        self._known_thunk_addrs = set(self._known_thunks)

        # Go runtime knowledge. Seeding the verdicts before recovery starts is what keeps the code that follows a
        # panic-stub call site from ever being attached to a function, and the code that follows a morestack call
        # site attached to its function.
        if self._is_go_binary():
            go_funcs = find_go_runtime_functions(self.project, kb=self.kb)
            self._go_noreturn_funcs = go_funcs.noreturn
            self._go_resuming_funcs = go_funcs.resuming
            self._go_stack_growth_funcs = go_funcs.stack_growth
            l.debug(
                "Identified %d non-returning and %d resuming Go runtime functions.",
                len(self._go_noreturn_funcs),
                len(self._go_resuming_funcs),
            )
        self._apply_go_noreturn_funcs(create=True)

        # Initialize variables used during analysis
        self._predecessor_dependent_calls = {}
        self._init_scan_state()

        # Populate known objects in segment tracker
        # FIXME: Cache the segment list, or add a new CFG analysis state tracking object
        for n in self.model.nodes():
            self._seg_list.occupy(n.addr, n.size, "code")
        for d in self.model.memory_data.values():
            if d.size is not None and d.size > 0:
                self._seg_list.occupy(d.addr, d.size, d.sort)

        # process metadata regions (PE import/export tables, IAT, etc.) and mark them as data
        self._ptr_hints: SortedDict | None = None
        self._process_metadata_regions()
        self._processed_eh_prolog3_callsites = set()
        self._processed_cxx_frame_handler3_callsites = set()
        self._processed_seh_prolog4_callsites = set()

        # Sadly, not all calls to functions are explicitly made by call
        # instruction - they could be a jmp or b, or something else. So we
        # should record all exits from a single function, and then add
        # necessary calling edges in our call map during the post-processing
        # phase.
        self._function_exits: defaultdict[int, set[int]] = defaultdict(set)

        # Create an initial state. Store it to self so we can use it globally.
        self._initial_state = self.project.factory.blank_state(
            mode="fastpath", add_options={o.SYMBOL_FILL_UNCONSTRAINED_MEMORY, o.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
        )
        initial_options = self._initial_state.options - {o.TRACK_CONSTRAINTS} - o.refs
        initial_options |= {o.SUPER_FASTPATH}
        # initial_options.remove(o.COW_STATES)
        self._initial_state.options = initial_options

        # Process known exception handlings
        if self._use_exceptions:
            self._preprocess_exception_handlings()

        starting_points: set[int] = set()

        if self._use_symbols:
            starting_points |= self._function_addresses_from_symbols

        # Add function hints from CLE (e.g., PE export tables)
        for addr, name in self._function_addr_and_names_from_hints:
            if self._inside_regions(addr):
                starting_points.add(addr)
                if name:
                    self.kb.functions.function(addr, name=name)

        if self._extra_function_starts:
            starting_points |= set(self._extra_function_starts)

        # Sort it; we reverse the list so that popping from the end is faster
        sorted_starting_points: list[int] = sorted(starting_points, reverse=False)

        if self._start_at_entry and self.project.entry is not None and self._inside_regions(self.project.entry):
            if self.project.entry not in starting_points:
                # make sure self.project.entry is inserted
                sorted_starting_points = [self.project.entry, *sorted_starting_points]
            else:
                # make sure project.entry is the first item
                sorted_starting_points.remove(self.project.entry)
                sorted_starting_points = [self.project.entry, *sorted_starting_points]

        # Create jobs for all starting points
        for sp in sorted_starting_points:
            job = self._job_cls(sp, sp, "Ijk_Boring", job_type=CFGJobType.NORMAL)
            self._insert_job(job)
            # register the job to function `sp`
            self._register_analysis_job(sp, job)

        if self._input_resume_state is not None:
            self._seed_resume_state(self._input_resume_state)

        self._updated_nonreturning_functions = set()

        if self._use_eh_frame:
            eh_frame_addrs = {a for a in self._function_addresses_from_eh_frame if self._inside_regions(a)}
            self._remaining_eh_frame_addrs = sorted(eh_frame_addrs, reverse=True)
            if self._eh_frame_boundaries and isinstance(self._binary, cle.ELF):
                # PE exception records describe function chunks as well as functions, so only ELF FDEs are trusted
                self._eh_frame_boundary_addrs = eh_frame_addrs
                self._eh_frame_boundary_addrs_sorted = sorted(eh_frame_addrs)

        if self._use_function_prologues:
            func_addrs_from_prologs = self._func_addrs_from_prologues()
            if self._ptr_hints:
                # ensure function addresses from prologs do not overlap with pointer hints
                filtered_func_addrs_from_prologs = []
                for fa in func_addrs_from_prologs:
                    closest_ptr = next(self._ptr_hints.irange(maximum=fa, reverse=True), None)
                    if closest_ptr is not None and closest_ptr <= fa < closest_ptr + self._ptr_hints[closest_ptr]:
                        continue
                    filtered_func_addrs_from_prologs.append(fa)
                func_addrs_from_prologs = filtered_func_addrs_from_prologs
            self._function_prologue_addrs = set(func_addrs_from_prologs)
            self._remaining_function_prologue_addrs = sorted(func_addrs_from_prologs, reverse=True)
        self._used_function_prologue_addrs = set()

        # assumption management
        self._decoding_assumptions: dict[int, DecodingAssumption] = {}
        self._arm_mode_evidence_checked = False
        # The ARMDecodingMode that the force scan does not guess. None to allow both decoding modes.
        self._arm_mode_without_evidence: int | None = None
        self._decoding_assumption_relations = networkx.DiGraph()

        # register read-only regions to PyVEX
        self._lifter_register_readonly_regions()
        self._rust_lifter = self._init_rust_lifter()

        self._job_ctr = 0

        if self._cfb is not None:
            self._cfb_native_blocks = self._cfb_native()
        self._init_block_scanner()
        self._init_ijr_chain()

        self.stage = "Analysis (Stage 1)"

    def _pre_job_handling(self, job: CFGJob):  # pylint:disable=arguments-differ
        """
        Some pre job-processing tasks, like update progress bar.

        :param CFGJob job: The CFGJob instance.
        :return: None
        """

        self._job_ctr += 1
        if self._low_priority:
            self._release_gil(self._job_ctr, 20, 0.001)

        # a new entry is picked. Deregister it
        self._deregister_analysis_job(job.func_addr, job)

        if not self._inside_regions(job.addr):
            obj = self.project.loader.find_object_containing(job.addr)
            if obj is not None and isinstance(obj, self._cle_pseudo_objects):
                pass
            elif obj is None and self.project.is_hooked(job.addr):
                # The kernel user helpers of ARM Linux are hooked, but they are not in any loaded object
                pass
            else:
                # it's outside permitted regions. skip.
                if job.jumpkind == "Ijk_Call":
                    # still add call edges so we will not lose track of the functions later, especially in decompiler
                    _, _, cfg_node, _ = self._generate_cfgnode(job, job.func_addr)
                    if cfg_node is not None:
                        self._graph_add_edge(cfg_node, job.src_node, job.jumpkind, job.src_ins_addr, job.src_stmt_idx)
                    job.apply_function_edges(self, clear=True)
                raise AngrSkipJobNotice

        self._calculate_progress_and_notify()

    def _intra_analysis(self):
        pass

    def _get_successors(self, job: CFGJob) -> list[CFGJob]:  # type: ignore[override] # pylint:disable=arguments-differ
        # current_function_addr = job.func_addr
        # addr = job.addr

        # if current_function_addr != -1:
        #    l.debug("Tracing new exit %#x in function %#x", addr, current_function_addr)
        # else:
        #    l.debug("Tracing new exit %#x", addr)

        jobs = self._scan_block(job)

        # l.debug("... got %d jobs: %s", len(jobs), jobs)

        job_: CFGJob
        for job_ in jobs:
            # register those jobs
            self._register_analysis_job(job_.func_addr, job_)

        return jobs

    def _handle_successor(self, job, successor, successors):
        return [successor]

    def _merge_jobs(self, *jobs):
        pass

    def _widen_jobs(self, *jobs):
        pass

    def _post_process_successors(self, irsb, successors):
        if is_arm_arch(self.project.arch):
            if irsb.addr % 2 == 1:
                # we are in thumb mode. filter successors
                successors = self._arm_thumb_filter_jump_successors(
                    irsb,
                    successors,
                    lambda tpl: tpl[1],
                    lambda tpl: tpl[0],
                    lambda tpl: tpl[3],
                )

            # make sure we don't jump to the beginning of another function with a different mode
            filtered_successors = []
            for successor in successors:
                addr_v = successor[2]
                if isinstance(addr_v, pyvex.expr.Const):
                    addr = addr_v.con.value
                elif isinstance(addr_v, int) and successor[0] == DEFAULT_STATEMENT:
                    # conditional exits (IRConst targets on the pyvex path, ints on the LiftSummary path) are never
                    # checked
                    addr = addr_v
                else:
                    # do nothing
                    filtered_successors.append(successor)
                    continue
                # THUMB mode?
                addr_to_test = addr - 1 if addr % 2 == 1 else addr + 1
                if self.functions.contains_addr(addr_to_test):
                    # oops. skip it
                    continue
                filtered_successors.append(successor)
            successors = filtered_successors

        return successors

    def _post_job_handling(self, job, new_jobs, successors):
        pass

    def _function_completed(self, func_addr: int):
        # drop the propagation result that ConstantResolver cached for this function
        self._discard_constant_propagations([func_addr])

        if self.project.arch.name == "AMD64":
            func_block_count = self.kb.functions.get_func_block_count(func_addr)

            # determine if the function is __rust_probestack
            if func_block_count == 3:
                func = self.kb.functions.get_by_addr(func_addr)  # must exist
                block_bytes = {func.get_block(block_addr).bytes for block_addr in func.block_addrs_set}
                if block_bytes == {
                    b"UH\x89\xe5I\x89\xc3I\x81\xfb\x00\x10\x00\x00v\x1c",
                    b"H\x81\xec\x00\x10\x00\x00H\x85d$\x08I\x81\xeb\x00\x10\x00\x00I\x81\xfb\x00\x10\x00\x00w\xe4",
                    b"L)\xdcH\x85d$\x08H\x01\xc4\xc9\xc3",
                }:
                    func.info["is_rust_probestack"] = True
                    self.kb.functions.add_key_func_addr("rust_probestack", func_addr)

            # determine if the function is __alloca_probe
            if func_block_count == 4:
                func = self.kb.functions.get_by_addr(func_addr)  # must exist
                block_bytes = {func.get_block(block_addr).bytes for block_addr in func.block_addrs_set}
                if block_bytes in AMD64_ALLOCA_PROBE_BLOCK_BYTES:
                    func.info["is_alloca_probe"] = True
                    self.kb.functions.add_key_func_addr("alloca_probe", func_addr)

            # determine if the function is _guard_xfg_dispatch_icall_nop or _guard_xfg_dispatch_icall_fptr
            if func_block_count in {1, 2}:
                func = self.kb.functions.get_by_addr(func_addr)  # must exist
                if not func.is_simprocedure:
                    # _guard_xfg_dispatch_icall_nop jumps to _guard_xfg_dispatch_icall_fptr, but we may or may not
                    # identify _guard_xfg_dispatch_icall_fptr as a separate function.
                    # so, two possibilities:
                    # - _guard_xfg_dispatch_icall_nop is a function with one block and jumps to
                    #   _guard_xfg_dispatch_icall_fptr.
                    # - _guard_xfg_dispatch_icall_nop is a function with 2 blocks, and the second block is the body of
                    #   _guard_xfg_dispatch_icall_fptr.
                    try:
                        block = func.get_block(func.addr)
                    except SimTranslationError:
                        block = None
                    if block is not None and block.instructions == 1 and len(block.capstone.insns) == 1:
                        insn = block.capstone.insns[0]
                        if block.bytes == b"\xff\xe0":
                            func.info["jmp_rax"] = True
                            self.kb.functions.add_key_func_addr("jmp_rax", func.addr)
                        elif (
                            insn.mnemonic == "jmp"
                            and insn.operands[0].type == capstone.x86.X86_OP_MEM
                            and insn.operands[0].mem.base == capstone.x86.X86_REG_RIP
                            and insn.operands[0].mem.disp > 0
                            and insn.operands[0].mem.index == 0
                        ):
                            # where is it jumping to?
                            jumpout_targets = list(self.graph.successors(self.model.get_any_node(func.addr)))
                            if len(jumpout_targets) == 1:
                                jumpout_target = jumpout_targets[0].addr
                                if len(func.block_addrs_set) == 1 and len(func.jumpout_sites) == 1:
                                    if (
                                        self.kb.functions.contains_addr(jumpout_target)
                                        and self.kb.functions.get_by_addr(jumpout_target)
                                        .get_block(jumpout_target)
                                        .bytes
                                        == b"\xff\xe0"
                                    ):
                                        func.info["jmp_rax"] = True
                                        self.kb.functions.add_key_func_addr("jmp_rax", func.addr)
                                elif (
                                    len(func.block_addrs_set) == 2
                                    and func.get_block(jumpout_target).bytes == b"\xff\xe0"
                                ):
                                    # check the second block and ensure it's jmp rax
                                    func.info["jmp_rax"] = True
                                    self.kb.functions.add_key_func_addr("jmp_rax", func.addr)

        elif self.project.arch.name == "X86":
            func_block_count = self.kb.functions.get_func_block_count(func_addr)

            # determine if the function is __alloca_probe
            if func_block_count == 4:
                func = self.kb.functions.get_by_addr(func_addr)  # must exist
                block_bytes = {func.get_block(block_addr).bytes for block_addr in func.block_addrs_set}
                if block_bytes == {
                    b"-\x00\x10\x00\x00\x85\x00\xeb\xe9",
                    b";\xc8r\n",
                    b"Q\x8dL$\x04+\xc8\x1b\xc0\xf7\xd0#\xc8\x8b\xc4%\x00\xf0\xff\xff;\xc8r\n",
                    b"\x8b\xc1Y\x94\x8b\x00\x89\x04$\xc3",
                }:
                    func.info["is_alloca_probe"] = True
                    self.kb.functions.add_key_func_addr("alloca_probe", func_addr)

            # determine if the function is __EH_prolog3 family or __SEH_prolog4 family
            if self.kb.functions.contains_addr(func_addr):
                func = self.kb.functions.get_by_addr(func_addr)
                try:
                    block = func.get_block(func.addr)
                except (SimMemoryError, SimTranslationError, SimEngineError):
                    block = None
                if block is not None:
                    b = block.bytes

                    # __EH_prolog3 family identification (common 23-byte prefix)
                    if len(b) >= 34 and b[:23] == (
                        b"\x50\x64\xff\x35\x00\x00\x00\x00\x8d\x44\x24\x0c\x2b\x64\x24\x0c\x53\x56\x57\x89\x28\x8b\xe8"
                    ):
                        if b[31:33] == b"\x89\x65":
                            func.info["is_EH_prolog3_catch"] = True
                            self.kb.functions.add_key_func_addr("EH_prolog3_catch", func_addr)
                        elif b[31:33] == b"\x89\x45":
                            func.info["is_EH_prolog3_GS"] = True
                            self.kb.functions.add_key_func_addr("EH_prolog3_GS", func_addr)
                        else:
                            func.info["is_EH_prolog3"] = True
                            self.kb.functions.add_key_func_addr("EH_prolog3", func_addr)

                    # __SEH_prolog4 family identification
                    # starts with push <handler> (68 xx xx xx xx) then 24-byte common prefix

                    elif (
                        len(b) >= 40
                        and b[0] == 0x68
                        and b[5:29]
                        == (
                            b"\x64\xff\x35\x00\x00\x00\x00"
                            b"\x8b\x44\x24\x10"
                            b"\x89\x6c\x24\x10"
                            b"\x8d\x6c\x24\x10"
                            b"\x2b\xe0"
                            b"\x53\x56\x57"
                        )
                    ):
                        if b[39] == 0x89:
                            func.info["is_SEH_prolog4_GS"] = True
                            self.kb.functions.add_key_func_addr("SEH_prolog4_GS", func_addr)
                        else:
                            func.info["is_SEH_prolog4"] = True
                            self.kb.functions.add_key_func_addr("SEH_prolog4", func_addr)

        if self._collect_data_ref and self.project is not None and ":" in self.project.arch.name:
            # this is a pcode arch - use Clinic to recover data references

            if not self.kb.functions.contains_addr(func_addr):
                return

            # we add an arbitrary limit to function sizes for now to ensure we are now slowing down CFG recovery by too
            # much. we can remove this limit once we significantly speed up RDA and Propagator.

            func = self.kb.functions.get_by_addr(func_addr)
            if func.is_plt or func.is_simprocedure or func.is_syscall:
                return
            if not (9 <= len(func.block_addrs_set) < 12):
                return

            clinic = self.project.analyses.Clinic(func, mode=angr.analyses.decompiler.ClinicMode.COLLECT_DATA_REFS)
            for irsb_addr, refs in clinic.data_refs.items():
                self._process_irsb_data_refs(irsb_addr, refs)

    @staticmethod
    def _block_is_cxx_frame_handler3(node: CFGNode) -> bool:
        # ___CxxFrameHandler3 identification
        return (
            node.size >= 13
            and node.byte_string is not None
            and node.byte_string[:13] == b"\x55\x8b\xec\x83\xec\x08\x53\x56\x57\xfc\x89\x45\xfc"
        )

    def _mark_cxx_frame_handler3(self, addr: int) -> None:
        func = self.kb.functions.function(addr, create=True)
        func.info["is_CxxFrameHandler3"] = True
        self.kb.functions.add_key_func_addr("CxxFrameHandler3", addr)

    def _parse_eh_prolog3_arg(self) -> list[CFGJob]:
        """
        For each call to EH_prolog3, find the argument and make it a block of the current function.
        """

        if self.project.arch.name != "X86":
            return []

        eh_prolog3_addrs = self.kb.functions.get_key_func_addrs("EH_prolog3")
        if not eh_prolog3_addrs:
            # Not found yet; try later
            return []

        eax_offset = self.project.arch.registers["eax"][0]
        jobs = []

        for eh_prolog3_addr in eh_prolog3_addrs:
            node = self.model.get_any_node(eh_prolog3_addr)
            if node is None:
                continue

            for pred in self.graph.predecessors(node):
                if pred.addr in self._processed_eh_prolog3_callsites:
                    continue
                if not self.kb.functions.contains_addr(pred.addr):
                    continue
                func_addr = pred.addr

                # Lift the predecessor block to VEX IR
                try:
                    block = self.project.factory.block(pred.addr, size=pred.size)
                    irsb = block.vex
                except (SimMemoryError, SimTranslationError, SimEngineError):
                    continue

                # Walk statements in reverse to find the last Put to eax
                exc_block_addr = None
                for stmt in reversed(irsb.statements):
                    if isinstance(stmt, pyvex.IRStmt.Put) and stmt.offset == eax_offset:
                        if isinstance(stmt.data, pyvex.IRExpr.Const):
                            exc_block_addr = stmt.data.con.value
                        break

                if exc_block_addr is None:
                    continue

                the_func = self.kb.functions.get_by_addr(func_addr)
                if exc_block_addr in the_func.block_addrs_set:
                    continue
                jobs += self._create_jobs(
                    exc_block_addr, "Ijk_Exception", func_addr, None, exc_block_addr, pred, None, None, None
                )
                self._processed_eh_prolog3_callsites.add(pred.addr)

        return jobs

    def _parse_cxx_frame_handler3_data(self) -> list[CFGJob]:
        """
        Find all ___CxxFrameHandler3 functions, look up their predecessor blocks in the CFG model, lift each
        predecessor to VEX IR to extract the constant value assigned to eax, and parse the referenced FuncInfo (and
        UnwindMapEntry) structs, create MemoryData items for them, and occupy memory accordingly.
        """
        if self.project.arch.name != "X86":
            return []

        # Collect all identified ___CxxFrameHandler3 addresses
        cxx_handler_addrs = self.kb.functions.get_key_func_addrs("CxxFrameHandler3")
        if not cxx_handler_addrs:
            # Not found yet; try later
            return []

        eax_offset = self.project.arch.registers["eax"][0]
        loader = self.project.loader
        jobs = []

        for cxx_handler_addr in cxx_handler_addrs:
            node = self.model.get_any_node(cxx_handler_addr)
            if node is None:
                continue

            for pred in self.graph.predecessors(node):
                if pred.addr in self._processed_cxx_frame_handler3_callsites:
                    continue

                func_addr = pred.function_address
                if func_addr is None:
                    continue

                # Lift the predecessor block to VEX IR
                try:
                    block = self.project.factory.block(pred.addr, size=pred.size)
                    irsb = block.vex
                except (SimMemoryError, SimTranslationError, SimEngineError):
                    continue

                # Walk statements in reverse to find the last Put to eax
                funcinfo_addr = None
                for stmt in reversed(irsb.statements):
                    if isinstance(stmt, pyvex.IRStmt.Put) and stmt.offset == eax_offset:
                        if isinstance(stmt.data, pyvex.IRExpr.Const):
                            funcinfo_addr = stmt.data.con.value
                        break

                if funcinfo_addr is None:
                    continue
                if (
                    funcinfo_addr in self.model.memory_data
                    and self.model.memory_data[funcinfo_addr].sort == MemoryDataSort.EHFuncInfo
                ):
                    continue

                # Parse the FuncInfo struct
                fi = parse_funcinfo(loader.memory, funcinfo_addr)
                if fi is None:
                    continue
                self._seg_list.occupy(funcinfo_addr, FUNCINFO_SIZE, MemoryDataSort.EHFuncInfo)

                # Create MemoryData for FuncInfo
                self.model.memory_data[funcinfo_addr] = MemoryData(
                    funcinfo_addr, FUNCINFO_SIZE, MemoryDataSort.EHFuncInfo
                )

                # Parse UnwindMapEntry array
                if fi.max_state > 0 and fi.p_unwind_map != 0:
                    entries = parse_unwind_map(loader.memory, fi.p_unwind_map, fi.max_state)
                    if entries:
                        total_size = len(entries) * UNWINDMAPENTRY_SIZE
                        self.model.memory_data[fi.p_unwind_map] = MemoryData(
                            fi.p_unwind_map, total_size, MemoryDataSort.EHUnwindMapEntry
                        )
                        self._seg_list.occupy(fi.p_unwind_map, total_size, MemoryDataSort.EHUnwindMapEntry)

                        for entry in entries:
                            if entry.action != 0 and loader.find_section_containing(entry.action) is not None:
                                # Register non-null action pointers as code references
                                self.model.memory_data[entry.addr + 4] = MemoryData(
                                    entry.addr + 4, 4, MemoryDataSort.CodeReference
                                )
                                # add blocks to the corresponding functions
                                jobs += self._create_jobs(
                                    entry.action,
                                    "Ijk_Exception",
                                    func_addr,
                                    None,
                                    entry.action,
                                    pred,
                                    None,
                                    None,
                                    None,
                                )

                # Parse TryBlockMapEntry array and nested HandlerType arrays
                if fi.n_try_blocks > 0 and fi.p_try_block_map != 0:
                    try_blocks = parse_try_block_map(loader.memory, fi.p_try_block_map, fi.n_try_blocks)
                    if try_blocks:
                        tbm_size = len(try_blocks) * TRYBLOCKMAPENTRY_SIZE
                        self.model.memory_data[fi.p_try_block_map] = MemoryData(
                            fi.p_try_block_map, tbm_size, MemoryDataSort.EHTryBlockMap
                        )
                        self._seg_list.occupy(fi.p_try_block_map, tbm_size, MemoryDataSort.EHTryBlockMap)

                        for tb in try_blocks:
                            if tb.handlers and tb.p_handler_array != 0:
                                ha_size = len(tb.handlers) * HANDLERTYPE_SIZE
                                self.model.memory_data[tb.p_handler_array] = MemoryData(
                                    tb.p_handler_array, ha_size, MemoryDataSort.EHHandlerType
                                )
                                self._seg_list.occupy(tb.p_handler_array, ha_size, MemoryDataSort.EHHandlerType)

                self._processed_cxx_frame_handler3_callsites.add(pred.addr)

        return jobs

    def _parse_seh_prolog4_scopetables(self) -> None:
        """
        Find all __SEH_prolog4 / __SEH_prolog4_GS functions, look up their
        predecessor blocks in the CFG model, extract the scope-table pointer
        (the second ``push <imm32>`` in the predecessor block), and parse the
        referenced _EH4_SCOPETABLE structs, creating MemoryData items and
        occupying the corresponding memory.
        """
        if self.project.arch.name != "X86":
            return

        seh_addrs = self.kb.functions.get_key_func_addrs("SEH_prolog4") | self.kb.functions.get_key_func_addrs(
            "SEH_prolog4_GS"
        )
        if not seh_addrs:
            return

        loader = self.project.loader

        # Determine executable memory range for pointer validation
        code_min = code_max = None
        for section in loader.main_object.sections:
            if section.is_executable:
                if code_min is None or section.vaddr < code_min:
                    code_min = section.vaddr
                end = section.vaddr + section.memsize
                if code_max is None or end > code_max:
                    code_max = end
        code_range = (code_min, code_max) if code_min is not None else None

        for seh_addr in seh_addrs:
            node = self.model.get_any_node(seh_addr)
            if node is None:
                continue

            for pred in self.graph.predecessors(node):
                callsite = (pred.addr, pred.size)
                if callsite in self._processed_seh_prolog4_callsites:
                    continue
                self._processed_seh_prolog4_callsites.add(callsite)

                # Predecessor pattern:  push <stack_size>; push <scopetable>; call __SEH_prolog4
                # The scope table is the operand of the second push (i.e. the one just before the call).
                try:
                    block = self.project.factory.block(pred.addr, size=pred.size)
                except (SimMemoryError, SimTranslationError, SimEngineError):
                    continue

                insns = list(block.capstone.insns)
                if len(insns) < 3:
                    continue
                if insns[-1].mnemonic != "call":
                    continue

                # The push right before the call carries the scope table address
                scope_push = insns[-2]
                if scope_push.mnemonic != "push":
                    continue
                op = scope_push.operands[0]
                if op.type != capstone.x86.X86_OP_IMM:
                    continue

                scopetable_addr = op.imm & 0xFFFFFFFF
                if (
                    scopetable_addr in self.model.memory_data
                    and self.model.memory_data[scopetable_addr].sort == MemoryDataSort.EH4ScopeTable
                ):
                    continue

                st = parse_eh4_scopetable(loader.memory, scopetable_addr, code_range=code_range)
                if st is None:
                    continue

                self.model.memory_data[scopetable_addr] = MemoryData(
                    scopetable_addr, st.total_size, MemoryDataSort.EH4ScopeTable
                )
                self._seg_list.occupy(scopetable_addr, st.total_size, MemoryDataSort.EH4ScopeTable)

    def _job_queue_empty(self):
        if self._pending_jobs:
            # fastpath
            # look for a job that comes from a function that must return
            # if we can find one, just use it
            job = self._pop_pending_job(returning=True)
            if job is not None:
                self._insert_job(job)
                return

            self._clean_pending_exits()

        # did we finish analyzing any function?
        # fill in self._completed_functions
        self._make_completed_functions()

        # analyze function features, most importantly, whether each function returns or not
        self._analyze_all_function_features()

        # Clear _changed_functions set
        self._updated_nonreturning_functions = set()

        if self._pending_jobs:
            self._clean_pending_exits()

            job = self._pop_pending_job(returning=True)
            if job is not None:
                self._insert_job(job)
                return

        # Try to see if there is any indirect jump left to be resolved
        # it's possible that certain indirect jumps must be resolved before the returning status of a function can be
        # determined. e.g., in AArch64
        # __stubs:00000001000064B0 ___stack_chk_fail
        # __stubs:00000001000064B0                 NOP
        # __stubs:00000001000064B4                 LDR             X16, =__imp____stack_chk_fail
        # __stubs:00000001000064B8                 BR              X16
        #
        # we need to rely on indirect jump resolving to identify this call to stack_chk_fail before knowing that
        # function 0x100006480 does not return. Hence, we resolve indirect jumps before popping undecided pending jobs.
        if self._resolve_indirect_jumps and self._indirect_jumps_to_resolve:
            self._transitory_resolved_indirect_jumps = self._transitory_unresolved_indirect_jumps = 0
            self._process_unresolved_indirect_jumps()
            self._transitory_resolved_indirect_jumps = self._transitory_unresolved_indirect_jumps = 0

            if self._has_queued_jobs():
                return

        if self._pending_jobs:
            job = self._pop_pending_job(returning=False)
            if job is not None:
                self._insert_job(job)
                return

        if self._use_eh_frame:
            jobs = self._parse_eh_prolog3_arg()
            if jobs:
                for job in jobs:
                    self._insert_job(job)
                    self._register_analysis_job(job.func_addr, job)
                return

            jobs = self._parse_cxx_frame_handler3_data()
            if jobs:
                for job in jobs:
                    self._insert_job(job)
                    self._register_analysis_job(job.func_addr, job)
                return

            self._parse_seh_prolog4_scopetables()

        if self._use_eh_frame and self._remaining_eh_frame_addrs:
            while self._remaining_eh_frame_addrs:
                eh_addr = self._remaining_eh_frame_addrs.pop()
                if self._seg_list.is_occupied(eh_addr):
                    continue

                job = self._job_cls(eh_addr, eh_addr, "Ijk_Boring", job_type=CFGJobType.EH_FRAME_HINTS)
                self._insert_job(job)
                self._register_analysis_job(eh_addr, job)
                return

        if self._use_function_prologues and self._remaining_function_prologue_addrs:
            while self._remaining_function_prologue_addrs:
                prolog_addr = self._remaining_function_prologue_addrs.pop()
                if self._seg_list.is_occupied(prolog_addr):
                    continue

                job = self._job_cls(prolog_addr, prolog_addr, "Ijk_Boring", job_type=CFGJobType.FUNCTION_PROLOGUE)
                self._used_function_prologue_addrs.add(prolog_addr)
                self._insert_job(job)
                self._register_analysis_job(prolog_addr, job)
                return

        if self._force_complete_scan or self._force_smart_scan:
            self._drain_new_memory_data_addrs()
            if self._new_memory_data_addrs:
                new_mem_data_addrs = set()
                self.model.tidy_data_references(
                    memory_data_addrs=list(self._new_memory_data_addrs),
                    seg_list=self._seg_list,
                    fill_gaps=False,
                    new_mem_data_addrs=new_mem_data_addrs,
                    snapshot=self._loader_snapshot,
                )
                self.reset_memory_data_addrs()
                self._new_memory_data_addrs |= new_mem_data_addrs

            addr = self._next_code_addr_smart() if self._force_smart_scan else self._next_code_addr()

            if addr is None:
                l.debug("Force-scan jumping failed")
            else:
                l.debug("Force-scanning to %#x", addr)

            if addr is not None:
                if is_arm_arch(self.project.arch):
                    addr = self._force_scan_arm_addr(addr)
                    if addr is None:
                        # we are out of the mapped memory range - just return
                        return

                job = self._job_cls(addr, addr, "Ijk_Boring", last_addr=None, job_type=CFGJobType.COMPLETE_SCANNING)
                self._insert_job(job)
                self._register_analysis_job(addr, job)

        if self._deferred_indirect_jumps and not self._has_queued_jobs():
            # Nothing else is left to traverse, so the data references that bound unbounded jump tables are as
            # complete as they will get. Resolve the jump tables that were postponed for that reason.
            self._resolve_deferred_indirect_jumps()

    def _force_scan_arm_addr(self, addr: int) -> int | None:
        """
        Decide whether the force scan decodes the code at an address of an ARM binary in THUMB mode. We do not guess a
        decoding mode that no code reachable from the entry point and the function symbols uses.

        :return: The address to scan, with the THUMB bit set or cleared. None if the address is not mapped.
        """
        if "has_arm_code" in self._arch_options and self._arch_options["has_arm_code"] is False and addr % 2 == 0:
            addr |= 1
        else:
            if not self._arm_mode_evidence_checked:
                self._arm_mode_evidence_checked = True
                self._arm_mode_without_evidence = self._find_arm_mode_without_evidence()
            if self._arm_mode_without_evidence == ARMDecodingMode.THUMB:
                if addr % 4 != 0:
                    # ARM instructions do not start at unaligned addresses
                    aligned_addr = (addr + 3) & ~3
                    self._seg_list.occupy(addr, aligned_addr - addr, "alignment")
                    return aligned_addr if self._fast_memory_load_bytes(aligned_addr, 4) is not None else None
                return addr if self._fast_memory_load_bytes(addr, 8) is not None else None
            if self._arm_mode_without_evidence == ARMDecodingMode.ARM:
                return addr | 1 if self._fast_memory_load_bytes(addr, 8) is not None else None

        if addr % 2 == 0 and addr % 4 != 0:
            # it's not aligned by 4, so it's definitely not ARM mode
            addr |= 1
        else:
            # load 8 bytes and test with THUMB-mode prologues
            bytes_prefix = self._fast_memory_load_bytes(addr, 8)
            if bytes_prefix is None:
                return None
            if any(re.match(prolog, bytes_prefix) for prolog in self.project.arch.thumb_prologs):
                addr |= 1

        if addr % 2 == 0:
            # another heuristics: take a look at the closest function. if it's THUMB mode, this address
            # should be THUMB, too.
            func = self.functions.floor_func(addr)
            if func is None:
                func = self.functions.ceiling_func(addr)
            if func is not None and func.addr % 2 == 1:
                addr |= 1

        return addr

    def _find_arm_mode_without_evidence(self) -> int | None:
        """
        Find the decoding mode that the force scan of an ARM binary should not guess.

        :return: The ARMDecodingMode that no block reachable from the entry point and the function symbols uses. None
                 if both decoding modes are used or if the reachable blocks are not trusted.
        """
        evidence = self._arm_mode_evidence()
        return None if evidence is None else evidence[1]

    def _arm_mode_evidence(self) -> tuple[set[CFGNODE_K], int | None] | None:
        """
        Collect the blocks that are reachable from the function symbols and the entry point of an ARM binary.

        :return: The keys of the reachable blocks and the ARMDecodingMode that no reachable block uses. The decoding
                 mode is None if both decoding modes are used or if fewer than half of the blocks are reachable. The
                 result is None if no function symbol has a block and the entry point does not reach an import,
                 because the decoding mode of the entry point is a guess in this case.
        """
        graph = self.graph
        stack = [node for addr in self._function_addresses_from_symbols for node in self.model.get_all_nodes(addr)]
        trusted = bool(stack)
        stack.extend(self.model.get_all_nodes(self.project.entry))
        seen: set[CFGNODE_K] = set()
        counts = [0, 0]
        while stack:
            node = stack.pop()
            key = (node.addr, node.size)
            if key in seen:
                continue
            seen.add(key)
            counts[node.addr & 1] += 1
            stack.extend(graph.successors(node))

        if not trusted:
            import_addrs = self._main_object_import_addrs()
            if not any(addr in import_addrs for addr, _ in seen):
                return None

        mode = None
        if len(seen) * 2 >= graph.number_of_nodes():
            if counts[ARMDecodingMode.THUMB] == 0 and counts[ARMDecodingMode.ARM]:
                mode = ARMDecodingMode.THUMB
            elif counts[ARMDecodingMode.ARM] == 0 and counts[ARMDecodingMode.THUMB]:
                mode = ARMDecodingMode.ARM
        return seen, mode

    def _remove_conflicting_arm_thumb_blocks(self) -> None:
        """
        Remove the wrongly decoded block of each ARM block and THUMB block that cover the same bytes. A block is
        wrongly decoded if it is not reachable from the function symbols and the entry point while the other block
        is reachable, or if neither block is reachable and no reachable block uses its decoding mode. We keep both
        blocks when nothing tells which block is wrongly decoded.
        """
        graph = self.graph
        blocks = sorted(
            (addr & ~1, (addr & ~1) + size, addr & 1, (addr, size)) for addr, size in graph.node_keys if size
        )
        pairs: list[tuple[CFGNODE_K, CFGNODE_K]] = []
        active: list[tuple[int, int, int, CFGNODE_K]] = []
        for block in blocks:
            start, _, mode, key = block
            active = [other for other in active if other[1] > start]
            pairs.extend((other[3], key) for other in active if other[2] != mode)
            active.append(block)
        if not pairs:
            return
        evidence = self._arm_mode_evidence()
        if evidence is None:
            return
        reachable, mode_without_evidence = evidence

        to_remove: list[CFGNODE_K] = []
        for a_key, b_key in pairs:
            a_reachable = a_key in reachable
            if a_reachable != (b_key in reachable):
                to_remove.append(b_key if a_reachable else a_key)
            elif not a_reachable and mode_without_evidence is not None:
                to_remove.append(a_key if a_key[0] & 1 == mode_without_evidence else b_key)

        removed: set[CFGNODE_K] = set()
        while to_remove:
            key = to_remove.pop()
            if key in removed:
                continue
            removed.add(key)
            node = graph.get_node_by_key(key)
            successors = list(graph.successors(node))
            self._model.remove_node(node.addr, node)
            graph.remove_node(node)
            if node.addr in self.kb.functions:
                del self.kb.functions[node.addr]
            # The blocks that only the removed block leads to are decoded in the same mode, so we remove these blocks
            # as well
            for succ in successors:
                succ_key = (succ.addr, succ.size)
                if (
                    succ.addr & 1 == node.addr & 1
                    and succ_key not in reachable
                    and succ_key not in removed
                    and not succ.is_simprocedure
                    and succ.addr not in self._function_addresses_from_symbols
                    and graph.in_degree(succ) == 0
                ):
                    to_remove.append(succ_key)

    def _main_object_import_addrs(self) -> set[int]:
        """
        Get the addresses of the PLT stubs and the resolved imports of the main object.
        """
        obj = self.project.loader.main_object
        if obj is None:
            return set()
        addrs = {reloc.resolvedby.rebased_addr for reloc in obj.imports.values() if reloc.resolvedby is not None}
        if isinstance(obj, cle.MetaELF):
            addrs.update(obj.reverse_plt)
        return addrs

    def _resolve_deferred_indirect_jumps(self):
        """
        Resolve indirect jumps whose resolution was postponed until the data references bounding them were collected.

        Resolving one may uncover code that carries the reference bounding the next, so this stops as soon as a jump
        queues new jobs and resumes on the next call. Jumps that still cannot be resolved are marked unresolvable, so
        every call shrinks the set and this terminates.
        """

        jumps = sorted(self._deferred_indirect_jumps, key=lambda j: j.addr)
        self._deferred_indirect_jumps = set()
        l.debug("Resolving %d deferred indirect jump(s).", len(jumps))

        self._unbounded_jumptable_final_pass = True
        try:
            for idx, jump in enumerate(jumps):
                self._process_one_indirect_jump(jump)
                if self._has_queued_jobs():
                    self._deferred_indirect_jumps |= set(jumps[idx + 1 :])
                    break
        finally:
            self._unbounded_jumptable_final_pass = False

    def _repair_edges(self):
        remaining_edges_to_repair = []

        for edge in self._model.edges_to_repair:
            src, dst, data = edge

            if not self._model.graph.has_node(src):
                continue  # Source no longer in the graph, drop it

            new_dst = self._model.get_any_node(dst.addr)
            if new_dst is None:
                # The node may be defined in a later edit. Keep it for subsequent analyses.
                l.debug("Cannot repair edge %s at this time, destination node does not exist", edge)
                remaining_edges_to_repair.append(edge)
                continue

            if not self._model.graph.has_edge(src, new_dst):
                l.debug("Repairing edge: %s", edge)
                self._graph_add_edge(new_dst, src, data["jumpkind"], data["ins_addr"], data["stmt_idx"])

        self._model.edges_to_repair = remaining_edges_to_repair

    def _repair_guessed_jumptables(self):
        """
        The jump targets of some jumptables are guessed purely based on heuristics. We need to make sure that the
        guessed jump tables do not overlap with other jump tables.
        """

        # first, collect the addresses of all jump tables
        jumptable_addr_and_ijs: list[tuple[int, int, IndirectJump]] = []
        for block_addr, ij in self.indirect_jumps.items():
            if ij.jumptable_addr is not None:
                jumptable_addr_and_ijs.append((block_addr, ij.jumptable_addr, ij))

        # sort them by jump table address
        jumptable_addr_and_ijs.sort(key=lambda x: x[1])

        # CFG edges to remove, keyed by source block address
        edges_to_remove: defaultdict[int, set[int]] = defaultdict(set)

        # check if any guessed jumptables (1) overlap with others, or (2) overlap with data referenced elsewhere.
        # we reduce the size of the prior jumptable if necessary
        xrefs = self.kb.xrefs
        for i in range(len(jumptable_addr_and_ijs) - 1):
            block_addr1, addr1, ij1 = jumptable_addr_and_ijs[i]
            if not (
                ij1.jumptable
                and len(ij1.jumptables) == 1
                and ij1.jumptables[0].entries_guessed
                and ij1.jumptables[0].size is not None
            ):
                # this is not a jump table or is not guessed. skip.
                continue
            new_size_0: int | None = None
            new_size_1: int | None = None

            _, addr2, _ = jumptable_addr_and_ijs[i + 1]

            # jumptable overlap with data check
            stop_addr = xrefs.get_next_xref_addr_by_dst(addr1 + 1)
            if stop_addr is not None and addr1 < stop_addr < addr1 + ij1.jumptables[0].size:
                new_size_0 = stop_addr - addr1

            # jumptables overlap check
            # make sure the two jump tables do have the same start address. otherwise we cannot reduce the size of the
            # first jump table.
            if addr1 != addr2 and addr1 + ij1.jumptables[0].size > addr2:
                new_size_1 = max(0, addr2 - addr1)

            if new_size_0 is not None or new_size_1 is not None:
                new_size = min(
                    new_size_0 if new_size_0 is not None else ij1.jumptables[0].size,
                    new_size_1 if new_size_1 is not None else ij1.jumptables[0].size,
                )
                # update the jumptable entry
                ij1.jumptables[0].size = new_size
                # record edges to remove
                new_table_entry_count = new_size // ij1.jumptables[0].entry_size
                dropped_entries = ij1.jumptables[0].entries[new_table_entry_count:]
                edges_to_remove[block_addr1] |= set(dropped_entries)
                new_entries = ij1.jumptables[0].entries[:new_table_entry_count]

                # update the jumptable targets
                # TODO: resolved_targets is a set, which means we cannot reliable drop the last N entries, so we
                # TODO: cannot support updating the targets of jump tables with custom arithmetic transformations on
                # TODO: jumptargets.
                if ij1.resolved_targets == set(ij1.jumptables[0].entries):
                    ij1.resolved_targets = set(new_entries)

                ij1.jumptables[0].entries = new_entries

        # remove CFG edges
        # we don't update function graphs because they will be re-generated in self.make_functions() later
        l.debug("Removing %d edges due to jumptable repair...", sum(len(v) for v in edges_to_remove.values()))
        for src_addr, dst_addrs in edges_to_remove.items():
            src_node = self.model.get_any_node(src_addr)
            if src_node is None:
                continue
            for dst_addr in dst_addrs:
                dst_node = self.model.get_any_node(dst_addr)
                if dst_node is None:
                    continue
                if self.model.graph.has_edge(src_node, dst_node):
                    self.model.graph.remove_edge(src_node, dst_node)

    def _trivial_jump_target(self, addr: int) -> int | None:
        """
        If the function at ``addr`` consists of a single instruction that unconditionally and directly jumps
        somewhere (i.e. it "simply jumps to another function and does nothing else"), return the jump target
        address; otherwise None. On MIPS, the function also has the delay slot of the jump.
        """
        num_insns = 2 if self.project.arch.branch_delay_slot else 1
        try:
            block = self.project.factory.block(addr)
            # accessing .instructions / .vex triggers lazy lifting, which may raise -- keep it inside the try
            if block.instructions != num_insns:
                return None
            vex = block.vex
        except (SimMemoryError, SimTranslationError, SimEngineError):
            return None
        if vex.jumpkind != "Ijk_Boring":
            return None
        next_expr = vex.next
        if isinstance(next_expr, pyvex.expr.Const):
            return next_expr.con.value
        return None

    def _absorb_eh_frame_chunks(self) -> None:
        """
        Cold parts (.text.unlikely) get their own FDEs but are chunks of the function that jumps into them, not
        functions. Such an FDE start is only reached by jumps from one function, and it either jumps back into that
        function, is only reached by conditional jumps, or never returns. Drop these functions before
        make_functions() so that the traversal absorbs their blocks into the owner.
        """
        for addr in self._eh_frame_boundary_addrs_sorted:
            if addr in self._function_addresses_from_symbols or not self.kb.functions.contains_addr(addr):
                continue
            entry = self.model.get_any_node(addr)
            if entry is None:
                continue
            # CET-enabled compilers place the IBT marker at function entries only, never at the start of a cold chunk
            if (
                self._ibt_marker is not None
                and self._fast_memory_load_bytes(addr, len(self._ibt_marker)) == self._ibt_marker
            ):
                continue
            preds = [
                (src, jumpkind)
                for src, jumpkind in self.model.get_predecessors_and_jumpkinds(entry)
                if jumpkind != "Ijk_FakeRet"
            ]
            if not preds or any(jumpkind != "Ijk_Boring" for _, jumpkind in preds):
                continue
            # falling through from the preceding block (usually alignment padding) is not a jump into a chunk
            preds = [(src, jumpkind) for src, jumpkind in preds if src.addr + src.size != addr]
            if not preds:
                continue
            owners = {src.function_address for src, _ in preds}
            if len(owners) != 1:
                continue
            owner = next(iter(owners))
            if owner == addr or not self.kb.functions.contains_addr(owner):
                continue

            func = self.kb.functions.get_by_addr(addr)
            jumps_back = any(
                jumpkind == "Ijk_Boring" and succ.function_address == owner and succ.addr != owner
                for block_addr in func.block_addrs_set
                for node in self.model.nodes_by_addr(block_addr)
                for succ, jumpkind in self.model.get_successors_and_jumpkinds(node)
            )
            conditional_only = all(
                sum(1 for _, jumpkind in self.model.get_successors_and_jumpkinds(src) if jumpkind != "Ijk_FakeRet") > 1
                for src, _ in preds
            )
            if jumps_back or conditional_only or func.returning is False:
                l.debug("FDE start %#x is a chunk of function %#x; absorbing it.", addr, owner)
                del self.kb.functions[addr]
                self._eh_frame_boundary_addrs.discard(addr)
        self._eh_frame_boundary_addrs_sorted = sorted(self._eh_frame_boundary_addrs)

    def _split_entry_tail_jump_targets(self) -> None:
        """
        A function's entry is its lowest address, so an unconditional jump from the entry block to a lower address is
        a tail call (e.g., the argument-adjusting thunk `add r0, r0, #200; b callee`), even when nothing else marks
        the target as a function. Only functions with confirmed entries (called, or seeded from symbols or
        function_starts) qualify: a bogus start inside a function may well begin with a jump back to a loop head.
        Registering the target before make_functions() makes it a function head there.
        """
        arch = self.project.arch
        extra_starts = set(self._extra_function_starts) if self._extra_function_starts else set()
        for func_addr in list(self.kb.functions):
            entry = self.model.get_any_node(func_addr)
            if entry is None:
                continue
            succs = self.model.get_successors_and_jumpkinds(entry)
            if len(succs) != 1 or succs[0][1] != "Ijk_Boring":
                continue
            target = succs[0][0]
            if get_real_address_if_arm(arch, target.addr) >= get_real_address_if_arm(
                arch, func_addr
            ) or self.kb.functions.contains_addr(target.addr):
                continue
            confirmed = (
                func_addr in self._function_addresses_from_symbols
                or func_addr in extra_starts
                or any(jk == "Ijk_Call" for _, jk in self.model.get_predecessors_and_jumpkinds(entry))
            )
            if not confirmed:
                continue
            l.debug("Entry block of function %#x tail-jumps back to %#x; making it a function.", func_addr, target.addr)
            self.kb.functions.function(target.addr, create=True)

    def _propagate_key_func_info_to_jump_thunks(self) -> None:
        """
        Copy the ``info`` metadata of every key function onto any function that is a trivial jump thunk to it.
        """
        functions = self.kb.functions

        # Seed from the cached key-function address map (no Function deserialization).
        key_func_addrs: set[int] = set()
        for addrs in functions.get_key_func_type_and_addrs().values():
            key_func_addrs |= addrs
        if not key_func_addrs:
            return

        # Only single-block functions can be a trivial single-instruction jump thunk. Pull their addresses from the
        # cached block-count map instead of materializing every Function.
        single_block_addrs = functions.get_func_addr_with_block_count(1)
        if not single_block_addrs:
            return

        # Fixpoint: a thunk that inherits key-function markers can itself be the target of another thunk.
        targets: dict[int, int | None] = {}
        changed = True
        rounds = 0
        while changed and rounds < 8:
            changed = False
            rounds += 1
            for func_addr in single_block_addrs:
                if func_addr in key_func_addrs:
                    continue
                if func_addr in targets:
                    target = targets[func_addr]
                else:
                    # the natural block holds at least the instructions of the CFG node at its address, so a node
                    # with two or more instructions rules out a single-instruction block
                    node = self.model.get_any_node(func_addr)
                    if node is not None and len(node.instruction_addrs) >= 2:
                        target = None
                    else:
                        target = self._trivial_jump_target(func_addr)
                    targets[func_addr] = target
                if target is None or target not in key_func_addrs:
                    continue
                src_info = functions.get_by_addr(target, meta_only=True).info
                func = functions.get_by_addr(func_addr)
                for key, value in src_info.items():
                    if key not in func.info:
                        func.info[key] = value
                key_func_addrs.add(func_addr)
                changed = True

    def _post_analysis(self):
        self.stage = "Analysis (Stage 2)"

        # is the resulting model known to be partial? this is the case when the analysis was aborted, and when the
        # caller declared upfront that this run only extends a partial model (treat_functions_as_complete=False)
        model_is_partial = self.should_abort or not self._treat_functions_as_complete

        if self.should_abort:
            # the analysis was aborted before completion; capture the unprocessed jobs (preserving their function
            # context) and the unresolved indirect jumps so that the caller may resume the analysis later by passing
            # resume_state (and model) to a new CFGFast instance
            unprocessed_jobs = self._queued_jobs() + list(self._pending_jobs.all_jobs())
            self.resume_state = CFGResumeState(
                jobs=[self._capture_resume_job(j) for j in unprocessed_jobs],
                indirect_jumps=sorted(self._indirect_jumps_to_resolve, key=lambda ij: ij.addr),
            )
            self.unprocessed_job_addrs = {j.addr for j in unprocessed_jobs}

        if model_is_partial:
            # returning=False conclusions reached over a partial model may be transient: e.g., a PLT stub is
            # concluded as non-returning while the job that would process its jump target (an always-returning extern
            # function) is still sitting in the queue, or the callee simply lies in a not-yet-recovered part of the
            # binary. An analysis over the complete binary corrects such conclusions once the callee is processed;
            # since the correction will not come in this run, reset them to undetermined so that neither this run's
            # make_functions() nor a future resumed analysis (which would suppress all return sites of calls to these
            # functions) treats them as ground truth. Provably non-returning SimProcedures and syscalls keep their
            # status.
            for func_addr in list(self.functions.nonreturning_func_addrs()):
                if not self.functions.contains_addr(func_addr):
                    continue
                func = self.functions.get_by_addr(func_addr)
                if not func.is_simprocedure and not func.is_syscall:
                    func.returning = None

        self._calculate_progress_and_notify(skip_percentage=True)
        if (self._force_complete_scan or self._force_smart_scan) and self._drop_bad_funcs and not model_is_partial:
            # note: when the model is partial, functions may be truncated (their outgoing edges were never
            # processed), which makes them look like bad functions; do not drop them
            self.drop_bad_functions()
        self._calculate_progress_and_notify(skip_percentage=True)

        self._repair_guessed_jumptables()
        self._repair_edges()

        self._make_completed_functions()
        self._calculate_progress_and_notify(skip_percentage=True)

        if self._normalize:
            # Normalize the control flow graph first before rediscovering all functions
            self.normalize()

        nodes_before = self.graph.number_of_nodes()
        if self.project.arch.name in ("X86", "AMD64", "MIPS32"):
            self._remove_redundant_overlapping_blocks()
        elif is_arm_arch(self.project.arch):
            self._remove_conflicting_arm_thumb_blocks()
            self._remove_redundant_overlapping_blocks(function_alignment=4, is_arm=True)
        if self._normalize and self.graph.number_of_nodes() != nodes_before:
            # the removed blocks may have kept other overlapping blocks from being split
            self.normalize()

        # The targets of merged jump tables may include blocks that we removed above
        self._prune_taken_jump_targets()

        self._updated_nonreturning_functions = set()

        # Propagate special metadata from key functions to trivial jump thunks that target them.
        self._propagate_key_func_info_to_jump_thunks()
        self._absorb_eh_frame_chunks()
        self._split_entry_tail_jump_targets()

        # Revisit all edges and rebuild all functions to correctly handle returning/non-returning functions.
        self._release_scan_tables()
        self.make_functions()
        self._calculate_progress_and_notify(skip_percentage=True)

        # make_functions() built a brand new function manager, so the Go verdicts must be re-applied
        # before the returning fixpoint runs over it.
        self._apply_go_noreturn_funcs()

        # when the model is partial, functions may be truncated and callees may be missing; the batch function-
        # feature analysis would incorrectly conclude returning=False for functions whose return sites or callees
        # were simply never processed, and a future resumed analysis would then suppress their fall-through edges.
        # skip it entirely for partial models - the incrementally determined features stay in place, and a full
        # analysis re-runs this pass with complete knowledge.
        if not model_is_partial:
            self._analyze_all_function_features(all_funcs_completed=True)

        # Scan all functions, and make sure all fake ret edges are either confirmed or removed
        for nonreturning_func_addr in sorted(self.functions.nonreturning_func_addrs()):
            callers = {
                pred
                for pred in self.functions.callgraph.predecessors(nonreturning_func_addr)
                if pred != nonreturning_func_addr
            }

            for caller_addr in callers:
                if not self.functions.contains_addr(caller_addr):
                    continue
                f = self.functions.get_by_addr(caller_addr)

                callsites_to_functions = defaultdict(list)  # callsites to functions mapping
                for src_addr, dst_addr in f.call_edge_addrs():
                    callsites_to_functions[src_addr].append(dst_addr)

                edges_to_remove = []
                for src, dst in f.unconfirmed_fakeret_edges():
                    # Get all possible functions being called here
                    target_funcs = set(callsites_to_functions[src.addr])
                    if target_funcs and all(
                        self.functions.contains_addr(t) and self.functions.is_func_nonreturning(t) for t in target_funcs
                    ):
                        # Remove this edge
                        edges_to_remove.append((src, dst))
                    else:
                        # Mark this edge as confirmed
                        f.confirm_fakeret(src, dst)

                for src, dst in edges_to_remove:
                    f.remove_fakeret(src, dst)

                # Finally, mark endpoints of every single function
                f.mark_nonreturning_calls_endpoints()

        if not model_is_partial:
            # keep returning=None (undetermined) for truncated functions when the model is partial
            for func_addr in sorted(self.functions.unknown_returning_func_addrs()):
                f = self.functions.get_by_addr(func_addr)
                # Scan all functions, and make sure .returning for all functions are either True or False
                if f.returning is None:
                    # An unresolvable call is not an endpoint, but its callee may return
                    f.returning = f.has_endpoints() or self._ends_with_unresolvable_call(f, True)

            # optional: find and mark functions that must be alignments
            self.mark_function_alignments()

        if self._retedges:
            # make return edges
            self.make_return_edges()

        if self.project.arch.name != "Soot" and self.project.loader.main_object.sections:
            # this binary has sections
            # make sure we have data entries assigned at the beginning of each data section
            for sec in self.project.loader.main_object.sections:
                if sec.memsize > 0 and not sec.is_executable and sec.is_readable:
                    for seg in self.project.loader.main_object.segments:
                        if seg.vaddr <= sec.vaddr < seg.vaddr + seg.memsize:
                            break
                    else:
                        continue

                    if sec.vaddr not in self.model.memory_data:
                        self.model.memory_data[sec.vaddr] = MemoryData(sec.vaddr, 0, MemoryDataSort.Unknown)

        # If they asked for it, give it to them.  All of it.
        if self._cross_references:
            self.do_full_xrefs()

        r = True
        while r:
            r = self.model.tidy_data_references(
                exec_mem_regions=self._exec_mem_regions,
                xrefs=self.kb.xrefs,
                seg_list=self._seg_list,
                data_type_guessing_handlers=self._data_type_guessing_handlers,
                snapshot=self._loader_snapshot,
            )

        if self._collect_data_ref:
            self._post_process_string_references()

        self._rename_common_functions_and_symbols()

        CFGBase._post_analysis(self)

        self.kb.rtdb.release_mapped_pages()
        # paged graph store: write dirty segments back so that the runtime db holds a complete copy
        self.model.graph.flush()

        # drop the read-only memory view in loader
        self.project.loader.discard_ro_memview()

        # Clean up
        self._predecessor_dependent_calls = {}
        self._release_scan_state()
        self._lifter_deregister_readonly_regions()
        # the resolvers' last symbolic step would otherwise keep their states (and what their BPs reference) alive
        self.project.factory.release_default_engine_step()

        if self._trim_heap_after_analysis:
            # the scan frees much more than later analyses allocate, and glibc keeps freed memory by default
            release_freed_heap()

        self._finish_progress()

    def do_full_xrefs(self, overlay_state=None):
        """
        Perform xref recovery on all functions.

        :param SimState overlay:    An overlay state for loading constant data.
        :return:                    None
        """

        l.info("Building cross-references...")
        # Time to make our CPU hurt
        state = self.project.factory.blank_state() if overlay_state is None else overlay_state
        for f_addr in self.functions:
            f = None
            try:
                f = self.functions[f_addr]
                if f.is_simprocedure:
                    continue
                l.debug("\tFunction %s", f.name)
                # constant prop
                prop = self.project.analyses.Propagator(func=f, base_state=state)
                # Collect all the refs
                self.project.analyses.XRefs(func=f, replacements=prop.replacements)
            except Exception:  # pylint: disable=broad-except
                if f is not None:
                    l.exception("Error collecting XRefs for function %s.", f.name, exc_info=True)
                else:
                    l.exception("Error collecting XRefs for function %#x.", f_addr, exc_info=True)

    def _rename_common_functions_and_symbols(self):
        """
        This function implements logic for renaming some commonly seen functions in an architecture- and OS-specific
        way.
        """

        if (
            self.project.simos is not None
            and self.project.arch.name in {"X86", "AMD64"}
            and self.project.simos.name == "Win32"
            and isinstance(self.project.loader.main_object, cle.PE)
        ):
            security_cookie_addr = self.project.loader.main_object.load_config.get("SecurityCookie", None)
            security_check_cookie_found = False
            security_init_cookie_found = False
            if security_cookie_addr is not None:
                if security_cookie_addr not in self.kb.labels:
                    self.kb.labels[security_cookie_addr] = "_security_cookie"
                # identify _security_init_cookie and _security_check_cookie
                xrefs = self.kb.xrefs.get_xrefs_by_dst(security_cookie_addr)
                # the matchers need a cookie reference at the function's first instruction (_security_check_cookie
                # and the win8 _security_init_cookie) or, in a function built from a normalized CFG, at the last
                # instruction of one of its blocks (_security_init_cookie); other functions are not loaded
                ref_ins_addrs = {xref.ins_addr for xref in xrefs}
                last_ins_ref_funcs: set[int] | None = None
                if self.normalized:
                    last_ins_ref_funcs = set()
                    for ins_addr in ref_ins_addrs:
                        # the addresses with a block that contains the instruction
                        min_addr = max(ins_addr - VEX_IRSB_MAX_SIZE, 0)
                        node_addrs = {
                            n.addr
                            for n in self.model.get_all_nodes_intersecting_region(ins_addr)
                            if min_addr <= n.addr <= ins_addr
                        }
                        for node_addr in node_addrs:
                            for node in self.model.nodes_by_addr(node_addr):
                                if node.instruction_addrs and node.instruction_addrs[-1] == ins_addr:
                                    last_ins_ref_funcs.add(node.function_address)
                tested_func_addrs = set()
                for xref in xrefs:
                    assert xref.block_addr is not None
                    cfg_node = self.model.get_any_node(xref.block_addr)
                    if cfg_node is None:
                        continue
                    func_addr = cfg_node.function_address
                    if func_addr not in tested_func_addrs and self.kb.functions.contains_addr(func_addr):
                        first_ins_ref = func_addr in ref_ins_addrs
                        try_check = not security_check_cookie_found and first_ins_ref
                        try_init = not security_init_cookie_found and (
                            last_ins_ref_funcs is None or func_addr in last_ins_ref_funcs
                        )
                        try_init_win8 = not security_init_cookie_found and first_ins_ref
                        if try_check or try_init or try_init_win8:
                            func = self.kb.functions.get_by_addr(func_addr)
                            if try_check and is_function_security_check_cookie(
                                func, self.project, security_cookie_addr
                            ):
                                security_check_cookie_found = True
                                func.is_default_name = False
                                func.name = "_security_check_cookie"
                            elif (
                                try_init and is_function_security_init_cookie(func, self.project, security_cookie_addr)
                            ) or (
                                try_init_win8
                                and is_function_security_init_cookie_win8(func, self.project, security_cookie_addr)
                            ):
                                security_init_cookie_found = True
                                func.is_default_name = False
                                func.name = "_security_init_cookie"
                        tested_func_addrs.add(func_addr)
                    if security_init_cookie_found and security_check_cookie_found:
                        # both are found. exit from the loop
                        break

            else:
                # security_cookie_addr is None; let's invoke the stricter version to find _security_check_cookie
                for func_addr in self.kb.functions:
                    if self.kb.functions.get_func_block_count(func_addr) in {5, 6}:
                        func = self.kb.functions.get_by_addr(func_addr)
                        r, cookie_addr = is_function_security_check_cookie_strict(func, self.project)
                        if r:
                            security_cookie_addr = cookie_addr
                            if security_cookie_addr not in self.kb.labels:
                                self.kb.labels[security_cookie_addr] = "_security_cookie"
                            security_check_cookie_found = True
                            func.is_default_name = False
                            func.name = "_security_check_cookie"
                            break

            # special handling: some binaries do not have SecurityCookie set, but still contain _security_init_cookie
            if security_init_cookie_found is False and self.functions.contains_addr(self.project.entry):
                start_func = self.functions.get_by_addr(self.project.entry)
                for callee in start_func.transition_graph:
                    if (
                        isinstance(callee, FuncNode)
                        and not security_init_cookie_found
                        and self.kb.functions.contains_addr(callee.addr)
                    ):
                        callee_func = self.kb.functions.get_by_addr(callee.addr)
                        if is_function_likely_security_init_cookie(callee_func):
                            security_init_cookie_found = True
                            callee_func.is_default_name = False
                            callee_func.name = "_security_init_cookie"
                            break

    def _post_process_string_references(self) -> None:
        """
        Finds overlapping string references and retrofit them so that we see full strings in memory data.

        This function does not work well for Go binaries or any other binaries where a large non-null-terminating
        string table is used for all strings in the binary: All strings will be made much longer than they should have
        been. We try to accommodate these cases with an update ratio: nothing is merged when half of all string
        references or more would change.
        """

        self.model.memory_data.store.merge_string_references(256, 0.5)

    # Methods to get start points for scanning

    def _func_addrs_from_prologues(self):
        """
        Scan the entire program image for function prologues, and start code scanning at those positions

        :return: A list of possible function addresses
        """

        has_arm_code = "has_arm_code" not in self._arch_options or self._arch_options["has_arm_code"]
        unassured_functions = func_addrs_from_prologues(
            self._loader_snapshot,
            self._binary_object_idx,
            self._exec_mem_regions,
            has_arm_code=bool(has_arm_code),
            fallback=self._prologue_regex_fallback,
        )
        l.info("Found %d functions with prologue scanning.", len(unassured_functions))
        return unassured_functions

    @staticmethod
    def _prologue_regex_fallback(pattern: bytes, backer, lo: int, endpos: int) -> list[int]:
        # prologue patterns the Rust regex engine rejects (look-around) are matched with Python's re
        return [mo.start() for mo in re.compile(pattern).finditer(backer, lo, endpos)]

    # Basic block scanning

    def _scan_block(self, cfg_job: CFGJob) -> list[CFGJob]:
        """
        Scan a basic block starting at a specific address

        :param CFGJob cfg_job: The CFGJob instance.
        :return: a list of successors
        :rtype: list
        """

        addr = cfg_job.addr
        current_func_addr = cfg_job.func_addr

        # Fix the function address
        # This is for rare cases where we cannot successfully determine the end boundary of a previous function, and
        # as a consequence, our analysis mistakenly thinks the previous function goes all the way across the boundary,
        # resulting the missing of the second function in function manager.
        if addr in self._function_addresses_from_symbols or addr in self._eh_frame_boundary_addrs:
            current_func_addr = addr

        if self._addr_hooked_or_syscall(addr):
            entries = self._scan_procedure(cfg_job, current_func_addr)

        else:
            entries = self._scan_irsb(cfg_job, current_func_addr)

        return entries

    def _scan_procedure(self, cfg_job, current_func_addr) -> list[CFGJob]:
        """
        Checks the hooking procedure for this address searching for new static
        exit points to add to successors (generating entries for them)
        if this address has not been traced before. Updates previous CFG nodes
        with edges.

        :param CFGJob cfg_job:      The CFGJob instance.
        :param int current_func_addr: Address of the current function.
        :return: List of successors
        :rtype: list
        """

        addr = cfg_job.addr

        try:
            if self.project.is_hooked(addr):
                procedure = self.project.hooked_by(addr)
                assert procedure is not None
                name = procedure.display_name
            else:
                procedure = self.project.simos.syscall_from_addr(addr)
                assert procedure is not None
                name = procedure.display_name

            if not self.model.has_node_addr(addr):
                cfg_node = CFGNode(
                    addr,
                    0,
                    self.model,
                    function_address=current_func_addr,
                    simprocedure_name=name,
                    no_ret=procedure.NO_RET,
                    block_id=addr,
                    uses_x87_stack=False,
                )
                self._model.add_node(addr, cfg_node)

            else:
                cfg_node = next(self.model.nodes_by_addr(addr))

        except (SimMemoryError, SimEngineError):
            return []

        self._graph_add_edge(cfg_node, cfg_job.src_node, cfg_job.jumpkind, cfg_job.src_ins_addr, cfg_job.src_stmt_idx)
        self._function_add_node(cfg_node, current_func_addr)

        # Add edges going to this node in function graphs
        cfg_job.apply_function_edges(self, clear=True)

        # If we have traced it before, don't trace it anymore
        if addr in self._traced_addresses:
            return []
        # Mark the address as traced
        self._traced_addresses.add(addr)

        entries: list[CFGJob] = []

        if (
            cfg_job.src_node is not None
            and cfg_job.src_node.addr not in self.kb.labels
            and cfg_job.jumpkind == "Ijk_Boring"
            and self._is_noop_jump_block(cfg_job.src_node.block)
        ):
            # the caller node is very likely to be a PLT stub
            if not self.functions.contains_addr(cfg_job.src_node.addr):
                src_func = self.functions.function(addr=cfg_job.src_node.addr, create=True)
            else:
                src_func = self.functions.get_by_addr(cfg_job.src_node.addr)
            assert src_func is not None
            if len(src_func.block_addrs_set) <= 1 and src_func.is_default_name:
                # assign a name to the caller function that jumps to this procedure
                src_func.name = procedure.display_name
                # mark it as PLT
                src_func.is_plt = True

        if procedure.ADDS_EXITS:
            # Get two blocks ahead
            if cfg_job.src_node is None:
                l.warning("%s is supposed to yield new exits, but it fails to do so.", name)
                return []
            grandparent_nodes = list(self.graph.predecessors(cfg_job.src_node))
            grandparent_node = grandparent_nodes[0] if grandparent_nodes else None
            blocks_ahead = []
            if grandparent_node is not None:
                blocks_ahead.append(self._lift(grandparent_node.addr).vex)
            blocks_ahead.append(self._lift(cfg_job.src_node.addr).vex)
            procedure.project = self.project
            procedure.arch = self.project.arch
            try:
                new_exits = procedure.static_exits(blocks_ahead, cfg=self)
            except Exception:  # pylint: disable=broad-except
                # static_exits() is a best-effort heuristic that speculatively
                # executes blocks CFGFast lifted ahead of the callsite. Those
                # blocks may not even lie on a path to the call, so any failure
                # is local to this callsite and must not abort the whole scan.
                l.warning("Error computing static exits for %s at %#x.", name, cfg_job.src_node.addr, exc_info=True)
                new_exits = []

            for new_exit in new_exits:
                addr_ = new_exit["address"]
                jumpkind = new_exit["jumpkind"]
                namehint = new_exit.get("namehint", None)
                if isinstance(addr_, claripy.ast.BV) and not addr_.symbolic:  # pylint:disable=isinstance-second-argument-not-valid-type
                    addr_ = addr_.concrete_value
                if not isinstance(addr_, int):
                    continue
                # is it valid?
                if self.project.loader.find_object_containing(addr_) is None:
                    continue
                entries += self._create_jobs(
                    addr_,
                    jumpkind,
                    current_func_addr,
                    None,
                    addr_,
                    cfg_node,
                    None,
                    None,
                    None,
                )
                if namehint and (addr_ not in self.kb.labels or self.kb.labels[addr_] == "_ftext"):
                    unique_label = self.kb.labels.get_unique_label(namehint)
                    self.kb.labels[addr_] = unique_label

        # determine if this procedure returns
        # whether this procedure returns or not depends on the context
        # the procedure may return, but we will determine if we are inserting a fake_ret edge at each call site
        proc_returns = procedure.DYNAMIC_RET or not procedure.NO_RET

        if proc_returns:
            # it returns
            self.model.mark_node_addr_has_return(addr)
            self._function_exits[current_func_addr].add(addr)
            self._function_add_return_site(addr, current_func_addr)
        else:
            # the procedure does not return
            assert self._updated_nonreturning_functions is not None
            self._updated_nonreturning_functions.add(current_func_addr)
            cfg_node.no_ret = True  # update cfg_node
            self.kb.functions.get_by_addr(current_func_addr).returning = False

        return entries

    def _scan_irsb(self, cfg_job, current_func_addr) -> list[CFGJob]:
        """
        Generate a list of successors (generating them each as entries) to IRSB.
        Updates previous CFG nodes with edges.

        :param CFGJob cfg_job: The CFGJob instance.
        :param int current_func_addr: Address of the current function
        :return: a list of successors
        :rtype: list
        """
        addr, function_addr, cfg_node, irsb = self._generate_cfgnode(cfg_job, current_func_addr)

        # special handling for __CxxFrameHandler3 in x86
        if cfg_node is not None and self.project.arch.name == "X86" and self._block_is_cxx_frame_handler3(cfg_node):
            function_addr = addr
            self._mark_cxx_frame_handler3(addr)

        # function_addr and current_function_addr can be different. e.g. when tracing an optimized tail-call that jumps
        # into another function that has been identified before.

        if cfg_node is None:
            # exceptions occurred, or we cannot get a CFGNode for other reasons
            return []

        # Add edges going to this node in function graphs
        cfg_job.apply_function_edges(self, clear=True)

        self._graph_add_edge(cfg_node, cfg_job.src_node, cfg_job.jumpkind, cfg_job.src_ins_addr, cfg_job.src_stmt_idx)
        self._function_add_node(cfg_node, function_addr)

        if self.functions.get_by_addr(function_addr).returning is not True:
            assert self._updated_nonreturning_functions is not None
            self._updated_nonreturning_functions.add(function_addr)

        # the function address is updated by _generate_cfgnode() because the CFG node has been assigned to a
        # different function (`function_addr`) before. this can happen when the beginning block of a function is
        # first reached through a direct jump (as the result of tail-call optimization) and then reached through a
        # call.
        # this is very likely to be fixed during the second phase of CFG traversal, so we can just let it be.
        # however, extra call edges pointing to the expected function address (`current_func_addr`) will lead to
        # the creation of an empty function in function manager, and because the function is empty, we cannot
        # determine if the function will return or not!
        # assuming tail-call optimization is what is causing this situation, and if the original function has been
        # determined to be returning, we update the newly created function's returning status here.
        # this is still a hack. the complete solution is to record this situation and account for it when CFGBase
        # analyzes the returning status of each function. we will cross that bridge when we encounter such cases.
        #
        # We do not copy the status when we follow a return site whose callee is not known to return.
        behind_undecided_call = cfg_job.jumpkind == "Ijk_FakeRet" and (
            cfg_job.returning_source is None
            or not self.functions.contains_addr(cfg_job.returning_source)
            or self.functions.get_by_addr(cfg_job.returning_source, meta_only=True).returning is not True
        )
        if (
            current_func_addr != function_addr
            and not behind_undecided_call
            and self.kb.functions[function_addr].returning is not None
            and self.kb.functions.contains_addr(current_func_addr)
        ):
            self.kb.functions[current_func_addr].returning = self.kb.functions[function_addr].returning
            if self.kb.functions[current_func_addr].returning:
                self._pending_jobs.add_returning_function(current_func_addr)

        # If we have traced it before, don't trace it anymore
        real_addr = get_real_address_if_arm(self.project.arch, addr)
        if real_addr in self._traced_addresses:
            # the address has been traced before
            if cfg_job.jumpkind == "Ijk_Boring" and addr in self._predecessor_dependent_calls:
                # The new predecessor may bring a new call target
                return self._predecessor_dependent_call_resolve_again(cfg_node, function_addr)
            return []
        # Mark the address as traced
        self._traced_addresses.add(real_addr)

        # irsb cannot be None here, but we add a check for resilience
        if irsb is None:
            return []

        # IRSB is only used once per CFGNode. We should be able to clean up the CFGNode here in order to save memory
        cfg_node.irsb = None

        caller_gp = None
        if self.project.arch.name in {"MIPS32", "MIPS64"}:
            # the caller might have gp passed on
            caller_gp = cfg_job.gp
        self._process_block_arch_specific(addr, cfg_node, irsb, function_addr, caller_gp=caller_gp)

        # Scan the basic block to collect data references
        if self._collect_data_ref:
            self._collect_data_references(irsb, addr)

        # Get all possible successors
        irsb_next, jumpkind = irsb.next, irsb.jumpkind
        successors: list[tuple[int, int | None, Any, str]] = []

        if isinstance(irsb, LiftSummary):
            # the statement-less summary: targets are ints (or None for a non-constant default exit)
            successors = irsb.conditional_successors(self.project.arch.branch_delay_slot)
        elif irsb.statements:
            ins_addr = addr
            for i, stmt in enumerate(irsb.statements):
                if isinstance(stmt, pyvex.IRStmt.Exit):
                    if self._is_division_fault_exit(ins_addr, stmt):
                        continue
                    branch_ins_addr = exit_branch_ins_addr(
                        ins_addr, irsb.instruction_addresses, irsb.addr, irsb.size, self.project.arch
                    )
                    if self._is_branch_vex_artifact_only(irsb, branch_ins_addr, stmt):
                        continue
                    successors.append((i, branch_ins_addr, stmt.dst, stmt.jumpkind))
                elif isinstance(stmt, pyvex.IRStmt.IMark):
                    ins_addr = stmt.addr + stmt.delta
        else:
            for ins_addr, stmt_idx, exit_stmt in irsb.exit_statements:
                if self._is_division_fault_exit(ins_addr, exit_stmt):
                    continue
                branch_ins_addr = exit_branch_ins_addr(
                    ins_addr, irsb.instruction_addresses, irsb.addr, irsb.size, self.project.arch
                )
                if self._is_branch_vex_artifact_only(irsb, branch_ins_addr, exit_stmt):
                    continue
                successors.append((stmt_idx, branch_ins_addr, exit_stmt.dst, exit_stmt.jumpkind))

        # default statement
        default_branch_ins_addr = block_branch_ins_addr(
            irsb.instruction_addresses, irsb.addr, irsb.size, self.project.arch
        )

        successors.append((DEFAULT_STATEMENT, default_branch_ins_addr, irsb_next, jumpkind))

        # exception handling
        exc = self._exception_handling_by_endaddr.get(addr + irsb.size, None)
        if exc is not None:
            successors.append((DEFAULT_STATEMENT, default_branch_ins_addr, exc.handler_addr, "Ijk_Exception"))

        entries = []

        successors = self._post_process_successors(irsb, successors)

        # Process each successor
        is_arm = is_arm_arch(self.project.arch)
        for suc in successors:
            stmt_idx, ins_addr, target, jumpkind = suc

            new_jobs = self._create_jobs(
                target, jumpkind, function_addr, irsb, addr, cfg_node, ins_addr, stmt_idx, successors
            )
            entries += new_jobs
            if is_arm:
                for job in new_jobs:
                    if job.jumpkind in {"Ijk_Boring", "Ijk_FakeRet"}:
                        self._decoding_assumption_relations.add_edge(real_addr, job.addr & 0xFFFF_FFFE)

        return entries

    def _call_target_depends_on_predecessors(self, irsb: pyvex.IRSB) -> bool:
        """
        Test if the call target of a block is derived from the value that a register has at the start of the block.
        We do not follow sp or the MIPS gp register.

        :return: True if the call target is derived from the value of a register at the start of the block. False
                 otherwise.
        """
        if not isinstance(irsb.next, pyvex.IRExpr.RdTmp):
            return False
        ignored_regs = {self.project.arch.sp_offset}
        if self.project.arch.name in {"MIPS32", "MIPS64"}:
            ignored_regs.add(self.project.arch.registers["gp"][0])
        written_regs: set[int] = set()
        derived_regs: set[int] = set()
        derived_tmps: set[int] = set()
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.Put):
                written_regs.add(stmt.offset)
                if (
                    isinstance(stmt.data, pyvex.IRExpr.RdTmp)
                    and stmt.data.tmp in derived_tmps
                    and stmt.offset not in ignored_regs
                ):
                    derived_regs.add(stmt.offset)
                else:
                    derived_regs.discard(stmt.offset)
            elif isinstance(stmt, pyvex.IRStmt.WrTmp):
                data = stmt.data
                if isinstance(data, pyvex.IRExpr.Get):
                    if data.offset in derived_regs or (
                        data.offset not in written_regs and data.offset not in ignored_regs
                    ):
                        derived_tmps.add(stmt.tmp)
                elif any(
                    isinstance(e, pyvex.IRExpr.RdTmp) and e.tmp in derived_tmps for e in (data, *data.child_expressions)
                ):
                    derived_tmps.add(stmt.tmp)
        return irsb.next.tmp in derived_tmps

    def _predecessor_dependent_call_resolve_again(self, cfg_node: CFGNode, function_addr: int) -> list[CFGJob]:
        """
        Resolve an indirect call again after a new predecessor of the call block is found, and create jobs for the new
        call targets.
        """
        addr = cfg_node.addr
        irsb = self._lift(addr, size=cfg_node.size).vex
        resolved, targets = self._resolve_indirect_jump_timelessly(addr, irsb, function_addr, "Ijk_Call")
        if not resolved:
            return []
        known_targets = self._predecessor_dependent_calls[addr]
        ins_addr = block_branch_ins_addr(irsb.instruction_addresses, irsb.addr, irsb.size, self.project.arch)
        jobs: list[CFGJob] = []
        for target in targets:
            if target in known_targets:
                continue
            known_targets.add(target)
            jobs += self._create_job_call(
                addr, irsb, cfg_node, DEFAULT_STATEMENT, ins_addr, function_addr, target, "Ijk_Call"
            )
        return jobs

    def _resolve_const_folded_next(self, irsb: LiftSummary | pyvex.IRSB | None, jumpkind: str) -> int | None:
        """
        Check whether the jump/call target of this block was constant-folded from a registered read-only region
        at lift time (recorded in IRSB.const_vals), e.g. an import call through the IAT (or delay-load IAT) in a PE
        binary. This reproduces the decision of the timeless load-based resolvers (AMD64PeIatResolver and
        MemoryLoadResolver) without re-lifting the block or dispatching the resolvers: the loaded pointer is the
        same value they would read, and it is accepted when it is a valid jump target (executable or hooked), which
        is exactly MemoryLoadResolver's ``_is_target_valid`` criterion (a superset of AMD64PeIatResolver's hooked
        check). Everything else falls back to the regular indirect jump resolution logic.

        :param irsb:        The (possibly statement-less) IRSB of the block.
        :param jumpkind:    The jumpkind of the default exit.
        :return:            The resolved target, or None if unavailable.
        """
        if not self._fold_ro_const_loads or irsb is None:
            return None
        if jumpkind not in ("Ijk_Call", "Ijk_Boring"):
            return None
        if isinstance(irsb, LiftSummary):
            next_tmp = irsb.next_tmp
            if next_tmp is None:
                return None
            const_vals = irsb.const_vals
        else:
            if not irsb.const_vals or not isinstance(irsb.next, pyvex.IRExpr.RdTmp):
                return None
            next_tmp = irsb.next.tmp
            const_vals = irsb.const_vals
        for cv in const_vals:
            if cv.tmp == next_tmp:
                if self._addr_in_exec_memory_regions(cv.value) or self.project.is_hooked(cv.value):
                    return cv.value
                return None
        return None

    def _create_jobs(
        self,
        target: Any,
        jumpkind: str,
        current_function_addr: int,
        irsb: pyvex.IRSB | None,
        addr: int,
        cfg_node: CFGNode,
        ins_addr: int | None,
        stmt_idx: int | None,
        all_successors: list[tuple[int, int | None, Any, str]] | None,
    ) -> list[CFGJob]:
        """
        Given a node and details of a successor, makes a list of CFGJobs
        and if it is a call or exit marks it appropriately so in the CFG

        :param target:                  Destination of the resultant job
        :param jumpkind:                The jumpkind of the edge going to this node
        :param current_function_addr:   Address of the current function
        :param irsb:                    IRSB of the predecessor node
        :param addr:                    The predecessor address
        :param cfg_node:                The CFGNode of the predecessor node
        :param ins_addr:                Address of the source instruction.
        :param stmt_idx:                ID of the source statement.
        :param all_successors:          All successors of the current block.
        :return:                        a list of CFGJobs
        """
        target_addr: int | None
        if type(target) is pyvex.IRExpr.Const:  # pylint: disable=unidiomatic-typecheck
            target_addr = target.con.value
        elif type(target) in (
            pyvex.IRConst.U8,
            pyvex.IRConst.U16,
            pyvex.IRConst.U32,
            pyvex.IRConst.U64,
        ):  # pylint: disable=unidiomatic-typecheck
            target_addr = target.value
        elif type(target) is int:  # pylint: disable=unidiomatic-typecheck
            target_addr = target
        else:
            target_addr = None

        if target_addr in self._known_thunks and jumpkind == "Ijk_Boring":
            thunk_kind = self._known_thunks[target_addr][0]
            if thunk_kind == "ret":
                jumpkind = "Ijk_Ret"
                target_addr = None
            elif thunk_kind == "jmp":
                pass  # ummmmmm not sure about this one
            else:
                raise AngrCFGError("This shouldn't be possible")

        jobs: list[CFGJob] = []
        is_syscall = jumpkind.startswith("Ijk_Sys")

        # Special handling:
        # If a call instruction has a target that points to the immediate next instruction, we treat it as a boring
        # jump. This does not apply to delay-slot architectures: a call whose target is the address right past the
        # delay slot (e.g., MIPS "bal .+8" in crt code) still updates the return-address register, and its target is
        # treated as a function start.
        if (
            jumpkind == "Ijk_Call"
            and not self.project.arch.call_pushes_ret
            and not self.project.arch.branch_delay_slot
            and cfg_node.instruction_addrs
            and ins_addr == cfg_node.instruction_addrs[-1]
            and irsb is not None
            and target_addr == irsb.addr + irsb.size
        ):
            jumpkind = "Ijk_Boring"

        # VEX ends a block at a spin-wait hint (x86 pause, ARM yield) with Ijk_Yield; execution continues at the next
        # instruction.
        if jumpkind == "Ijk_Yield":
            jumpkind = "Ijk_Boring"

        if target_addr is None:
            # The target address is not a concrete value
            assert irsb is not None and stmt_idx is not None

            if jumpkind == "Ijk_Ret":
                # This block ends with a return instruction.
                if current_function_addr != -1:
                    self._function_exits[current_function_addr].add(addr)
                    self._function_add_return_site(addr, current_function_addr)
                    self.functions[current_function_addr].returning = True
                    self._pending_jobs.add_returning_function(current_function_addr)

                self.model.mark_node_addr_has_return(addr)

            elif self._resolve_indirect_jumps and (
                jumpkind in ("Ijk_Boring", "Ijk_Call", "Ijk_InvalICache") or jumpkind.startswith("Ijk_Sys")
            ):
                # This is an indirect jump. Try to resolve it.
                assert ins_addr is not None
                # fast path: the target may have been constant-folded from a read-only region at lift time
                # (e.g. an AMD64 PE IAT slot); consuming it here avoids re-lifting the block and running the
                # indirect jump resolvers
                folded_target = self._resolve_const_folded_next(irsb, jumpkind)
                if folded_target is not None:
                    # the statement-less irsb already carries the instruction addresses that the resolver path
                    # would recompute from a re-lift
                    cfg_node.instruction_addrs = InsAddrList.from_addr_list(irsb.instruction_addresses)
                    resolved, resolved_targets, ij = True, {folded_target}, None
                else:
                    # FIXME: in some cases, a statementless irsb will be missing its instr addresses
                    # and this next part will fail. Use the real IRSB instead
                    irsb = self._lift(cfg_node.addr, size=cfg_node.size).vex
                    assert irsb is not None
                    cfg_node.instruction_addrs = InsAddrList.from_addr_list(irsb.instruction_addresses)
                    resolved, resolved_targets, ij = self._indirect_jump_encountered(
                        addr, cfg_node, irsb, current_function_addr, stmt_idx
                    )
                if resolved:
                    if (
                        jumpkind == "Ijk_Call"
                        and ij is None
                        and folded_target is None
                        and self._call_target_depends_on_predecessors(irsb)
                    ):
                        self._predecessor_dependent_calls[addr] = set(resolved_targets)
                    for resolved_target in resolved_targets:
                        if jumpkind == "Ijk_Call":
                            jobs += self._create_job_call(
                                cfg_node.addr,
                                irsb,
                                cfg_node,
                                stmt_idx,
                                ins_addr,
                                current_function_addr,
                                resolved_target,
                                jumpkind,
                            )
                        else:
                            to_outside, target_func_addr = self._is_branching_to_outside(
                                cfg_node, resolved_target, current_function_addr, jumpkind, all_successors, irsb
                            )
                            if (
                                jumpkind == "Ijk_Boring"
                                and target_func_addr == current_function_addr
                                and cfg_node.addr == current_function_addr
                            ):
                                # This is a function thunk only if it is at the start of the function.
                                # This check corrects situations where such indirect jumps appear at the middle of
                                # a function, but we incorrectly mark them as starting new functions.
                                target_func_addr = resolved_target
                            edge = self._transition_edge_cls(
                                cfg_node,
                                resolved_target,
                                current_function_addr,
                                to_outside=to_outside,
                                stmt_idx=stmt_idx,
                                ins_addr=ins_addr,
                                dst_func_addr=target_func_addr,
                            )
                            ce = self._job_cls(
                                resolved_target,
                                target_func_addr,
                                jumpkind,
                                last_addr=resolved_target,
                                src_node=cfg_node,
                                src_stmt_idx=stmt_idx,
                                src_ins_addr=ins_addr,
                                func_edges=[edge],
                            )
                            jobs.append(ce)
                    return jobs

                if ij is None:
                    # this is not a valid indirect jump. maybe it failed sanity checks.
                    # for example, `jr $v0` might show up in a MIPS binary without a following instruction (because
                    # decoding failed). in this case, `jr $v0` shouldn't be a valid instruction, either.
                    return []

                if jumpkind in ("Ijk_Boring", "Ijk_InvalICache"):
                    resolved_as_plt = False

                    if irsb and self._heuristic_plt_resolving:
                        # Test it on the initial state. Does it jump to a valid location?
                        # It will be resolved only if this is a .plt entry
                        resolved_as_plt = self._resolve_plt(addr, irsb, ij)

                        if resolved_as_plt:
                            # this is definitely a PLT stub
                            jump_target = next(iter(ij.resolved_targets))
                            target_func_addr = jump_target  # TODO: FIX THIS

                            edge = self._transition_edge_cls(
                                cfg_node,
                                jump_target,
                                current_function_addr,
                                to_outside=True,
                                dst_func_addr=jump_target,
                                stmt_idx=stmt_idx,
                                ins_addr=ins_addr,
                            )
                            ce = self._job_cls(
                                jump_target,
                                target_func_addr,
                                jumpkind,
                                last_addr=jump_target,
                                src_node=cfg_node,
                                src_stmt_idx=stmt_idx,
                                src_ins_addr=ins_addr,
                                func_edges=[edge],
                            )
                            jobs.append(ce)

                    if resolved_as_plt:
                        # has been resolved as a PLT entry. Remove it from indirect_jumps_to_resolve
                        if ij in self._indirect_jumps_to_resolve:
                            del self._indirect_jumps_to_resolve[ij]
                            self._deregister_analysis_job(current_function_addr, ij)
                    else:
                        is_plt = addr in self.functions and self.functions.get_by_addr(addr).is_plt
                        if is_plt:
                            # this is definitely a PLT entry, but we could not resolve it. this is probably due to
                            # missing SimProcedures. we do not want to resolve this indirect jump again in the future.
                            self._indirect_jump_unresolved(ij)
                        else:
                            # add it to indirect_jumps_to_resolve
                            self._indirect_jumps_to_resolve[ij] = None

                            # register it as a job for the current function
                            self._register_analysis_job(current_function_addr, ij)

                else:  # jumpkind == "Ijk_Call" or jumpkind.startswith('Ijk_Sys')
                    self._indirect_jumps_to_resolve[ij] = None
                    self._register_analysis_job(current_function_addr, ij)
                    if jumpkind == "Ijk_Call" and self._call_target_depends_on_predecessors(irsb):
                        # A predecessor that we find later may bring the call target
                        self._predecessor_dependent_calls[addr] = set()

                    jobs += self._create_job_call(
                        addr,
                        irsb,
                        cfg_node,
                        stmt_idx,
                        ins_addr,
                        current_function_addr,
                        None,
                        jumpkind,
                        is_syscall=is_syscall,
                    )

        elif target_addr is not None:
            # This is a direct jump with a concrete target.

            # pylint: disable=too-many-nested-blocks
            if jumpkind in {"Ijk_Boring", "Ijk_InvalICache", "Ijk_Privileged", "Ijk_Exception"}:
                to_outside, target_func_addr = self._is_branching_to_outside(
                    cfg_node, target_addr, current_function_addr, jumpkind, all_successors, irsb
                )
                edge = self._transition_edge_cls(
                    cfg_node,
                    target_addr,
                    current_function_addr,
                    to_outside=to_outside,
                    dst_func_addr=target_func_addr,
                    ins_addr=ins_addr,
                    stmt_idx=stmt_idx,
                    is_exception=jumpkind == "Ijk_Exception",
                )

                ce = self._job_cls(
                    target_addr,
                    target_func_addr,
                    jumpkind,
                    last_addr=addr,
                    src_node=cfg_node,
                    src_ins_addr=ins_addr,
                    src_stmt_idx=stmt_idx,
                    func_edges=[edge],
                )
                jobs.append(ce)

            elif jumpkind == "Ijk_Call" or jumpkind.startswith("Ijk_Sys"):
                jobs += self._create_job_call(
                    addr,
                    irsb,
                    cfg_node,
                    stmt_idx,
                    ins_addr,
                    current_function_addr,
                    target_addr,
                    jumpkind,
                    is_syscall=is_syscall,
                )

            else:
                # TODO: Support more jumpkinds
                l.debug("Unsupported jumpkind %s", jumpkind)
                if isinstance(ins_addr, int):
                    l.debug("Instruction address: %#x", ins_addr)

        return jobs

    def _create_job_call(
        self,
        addr: int,
        irsb: pyvex.IRSB | None,
        cfg_node: CFGNode,
        stmt_idx: int,
        ins_addr: int,
        current_function_addr: int,
        target_addr: int | None,
        jumpkind: str,
        is_syscall: bool = False,
    ) -> list[CFGJob]:
        """
        Generate a CFGJob for target address, also adding to _pending_entries
        if returning to succeeding position (if irsb arg is populated)

        :param addr:            Address of the predecessor node
        :param irsb:            IRSB of the predecessor node
        :param cfg_node:        The CFGNode instance of the predecessor node
        :param stmt_idx:        ID of the source statement
        :param ins_addr:        Address of the source instruction
        :param current_function_addr: Address of the current function
        :param target_addr:     Destination of the call
        :param jumpkind:        The jumpkind of the edge going to this node
        :param is_syscall:      Is the jump kind (and thus this) a system call
        :return:                A list of CFGJobs
        """

        jobs: list[CFGJob] = []

        if is_syscall:
            assert irsb is not None
            resolved, resolved_targets, ij = self._indirect_jump_encountered(
                addr, cfg_node, irsb, current_function_addr, stmt_idx
            )
            target_addr = None
            if resolved:
                if len(resolved_targets) == 1:
                    (target_addr,) = resolved_targets
            else:
                if ij is not None:
                    self._indirect_jumps_to_resolve[ij] = None

        new_function_addr = target_addr.method if isinstance(target_addr, SootAddressDescriptor) else target_addr

        if irsb is None:
            return_site = None
        else:
            if self.project.arch.name != "Soot":
                return_site = addr + irsb.size  # We assume the program will always return to the succeeding position
            else:
                # For Soot, we return to the next statement, which is not necessarily the next block (as Shimple does
                # not break blocks at calls)
                assert isinstance(ins_addr, SootAddressDescriptor)
                soot_block = irsb
                return_block_idx = ins_addr.block_idx
                if stmt_idx + 1 >= soot_block.label + len(soot_block.statements):
                    # tick the block ID
                    return_block_idx += 1
                return_site = SootAddressDescriptor(ins_addr.method, return_block_idx, stmt_idx + 1)

        edge = None
        if new_function_addr is not None:
            edge = self._call_edge_cls(
                cfg_node,
                new_function_addr,
                return_site,
                current_function_addr,
                syscall=is_syscall,
                ins_addr=ins_addr,
                stmt_idx=stmt_idx,
            )

        if new_function_addr is not None:
            # Keep tracing from the call
            ce = self._job_cls(
                target_addr,
                new_function_addr,
                jumpkind,
                last_addr=addr,
                src_node=cfg_node,
                src_stmt_idx=stmt_idx,
                src_ins_addr=ins_addr,
                syscall=is_syscall,
                func_edges=[edge],
                gp=self.kb.functions[current_function_addr].info.get("gp", None),
            )
            jobs.append(ce)

        callee_might_return = True
        callee_function = None

        if new_function_addr is not None:
            if is_syscall or self.project.is_hooked(new_function_addr):
                # we can create the function if it is a syscall or a SimProcedure and it does not exist yet. Note that
                # syscalls are handled as SimProcedures anyway.
                callee_function = self.kb.functions.function(addr=new_function_addr, syscall=is_syscall, create=True)
            else:
                callee_function = self.kb.functions.function(addr=new_function_addr, syscall=is_syscall)
            if callee_function is not None:
                callee_might_return = callee_function.returning is not False

        if callee_might_return:
            func_edges = []
            if return_site is not None:
                call_returning: bool | None
                if callee_function is not None:
                    call_returning = self._is_call_returning(cfg_node, callee_function.addr)
                else:
                    call_returning = (
                        True if (new_function_addr is None and self._indirect_calls_always_return) else None
                    )

                if call_returning is True:
                    fakeret_edge = self._fakeret_edge_cls(cfg_node, return_site, current_function_addr, confirmed=True)
                    func_edges.append(fakeret_edge)
                    if new_function_addr is not None:
                        ret_edge = self._return_edge_cls(new_function_addr, return_site, current_function_addr)
                        func_edges.append(ret_edge)

                    # Also, keep tracing from the return site
                    ce = self._job_cls(
                        return_site,
                        current_function_addr,
                        "Ijk_FakeRet",
                        last_addr=addr,
                        src_node=cfg_node,
                        src_stmt_idx=stmt_idx,
                        src_ins_addr=ins_addr,
                        returning_source=new_function_addr,
                        syscall=is_syscall,
                        func_edges=func_edges,
                    )
                    self._pending_jobs.add_job(ce)
                    # register this job to this function
                    self._register_analysis_job(current_function_addr, ce)
                    # since the callee must return, we should let the pending_jobs be aware of it
                    self._pending_jobs.add_returning_function(new_function_addr)
                elif call_returning is None:
                    # HACK: We don't know where we are jumping.  Let's assume we fakeret to the
                    # next instruction after the block
                    # TODO: FIXME: There are arch-specific hints to give the correct ret site
                    # Such as looking for constant values of LR in this block for ARM stuff.
                    fakeret_edge = self._fakeret_edge_cls(cfg_node, return_site, current_function_addr, confirmed=None)
                    func_edges.append(fakeret_edge)
                    self._function_returns.add_function_return(
                        new_function_addr, current_function_addr, addr, return_site
                    )
                    ce = self._job_cls(
                        return_site,
                        current_function_addr,
                        "Ijk_FakeRet",
                        last_addr=addr,
                        src_node=cfg_node,
                        src_stmt_idx=stmt_idx,
                        src_ins_addr=ins_addr,
                        returning_source=new_function_addr,
                        syscall=is_syscall,
                        func_edges=func_edges,
                    )
                    self._pending_jobs.add_job(ce)
                    # register this job to this function
                    self._register_analysis_job(current_function_addr, ce)

        return jobs

    def _is_branching_to_outside(
        self,
        src_node: CFGNode,
        target_addr: int,
        current_function_addr: int,
        jumpkind: str,
        all_successors: list | None,
        irsb: pyvex.IRSB | None = None,
    ) -> tuple[bool, int]:
        """
        Determine if a branch is branching to a different function (i.e., branching to outside the current function).

        :param src_node:                The source CFG node.
        :param target_addr:             The destination address.
        :param current_function_addr:   Address of the current function.
        :param all_successors:          A list of other successors of the current block.
        :param jumpkind:                The jumpkind of the branch.
        :param irsb:                    The IRSB of the source block, if available.
        :return:                        A tuple of (to_outside, target_func_addr)
        """

        src_addr = src_node.addr
        if self._skip_unmapped_addrs and not self._addrs_belong_to_same_section(src_addr, target_addr):
            # if the target address is at another section, it has to be jumping to a new function
            target_func_addr = target_addr
            to_outside = True
        elif target_addr in self._eh_frame_boundary_addrs:
            # .eh_frame records a function starting at the target
            target_func_addr = target_addr
            to_outside = target_addr != current_function_addr
        else:
            # it might be a jumpout
            target_func_addr = None
            real_target_addr = get_real_address_if_arm(self.project.arch, target_addr)
            # case 1: if the node has been traced, see if it belongs to another function
            if real_target_addr in self._traced_addresses:
                node = self.model.get_any_node(target_addr)
                if node is not None:
                    target_func_addr = node.function_address
            # case 2: if the source instruction is the first instruction of the current function, has only one branch
            # to the target address, and is a jump (Ijk_Boring, not a call), then the target address is likely the
            # start of another function. A compiler may also begin a function with an
            # unconditional jump to an internal loop guard (loop rotation). When the loader
            # supplies a non-empty function symbol, its extent is stronger evidence than this
            # tail-jump heuristic: keep a target inside that extent in the current function.
            if (
                target_func_addr is None
                and self._is_single_jump_block(src_node, target_addr)
                and src_addr == current_function_addr
                and jumpkind == "Ijk_Boring"
                and all_successors is not None
                and len(all_successors) == 1
            ):
                current_symbol = self.project.loader.find_symbol(current_function_addr)
                current_symbol_size = getattr(current_symbol, "size", 0) or 0
                target_is_inside_current_symbol = (
                    current_symbol is not None
                    and current_symbol.is_function
                    and current_symbol.rebased_addr == current_function_addr
                    and current_symbol_size > 0
                    and current_function_addr <= target_addr < current_function_addr + current_symbol_size
                )
                if not target_is_inside_current_symbol:
                    target_func_addr = target_addr
            # case 3: an unconditional jump to an untraced indirect-branch landing pad (endbr64/endbr32). compilers
            # only emit these at function entries (jump table cases are reached with notrack jumps), so this is a
            # tail call.
            if (
                target_func_addr is None
                and self._ibt_marker is not None
                and jumpkind == "Ijk_Boring"
                and all_successors is not None
                and len(all_successors) == 1
                and target_addr != src_addr + src_node.size
                and real_target_addr not in self._traced_addresses
                and self._fast_memory_load_bytes(target_addr, len(self._ibt_marker)) == self._ibt_marker
            ):
                target_func_addr = target_addr
            # case 4 (ARM): an unconditional direct jump onto a function prologue (a push of lr), or out of a block that
            # has already restored the link register from the stack, is a tail call. Without symbols this is the only
            # evidence that the target is a function; the prologue seed itself is dropped later because the address is
            # occupied. The target may be the next instruction (a tail call to the function that follows). Other
            # architectures' prologue patterns (e.g. x86-64 `sub rsp, N`) also match mid-function stack adjustments.
            if (
                target_func_addr is None
                and jumpkind == "Ijk_Boring"
                and all_successors is not None
                and len(all_successors) == 1
                and real_target_addr not in self._traced_addresses
                and is_arm_arch(self.project.arch)
                and (target_addr in self._function_prologue_addrs or self._block_restores_lr(src_node, irsb))
            ):
                target_func_addr = target_addr
            # case 5 (MIPS): a jump through t9 is a tail call. If we take the target as a part of the current function, we
            # get a wrong gp there, and wrong targets for its calls.
            if (
                target_func_addr is None
                and all_successors is not None
                and len(all_successors) == 1
                and real_target_addr not in self._traced_addresses
                and irsb is not None
                and self._is_mips_jump_through_t9(irsb)
            ):
                target_func_addr = target_addr
            # last resort: the block probably belongs to the current function
            if target_func_addr is None:
                target_func_addr = current_function_addr

            to_outside = target_func_addr != current_function_addr

        return to_outside, target_func_addr

    def _block_restores_lr(self, src_node: CFGNode, irsb: pyvex.IRSB | None) -> bool:
        """
        Does the block restore the link register from the stack (pop {..., lr} / ldmia sp!, {..., lr})? After that an
        unconditional branch cannot continue the current function. Loads of lr from elsewhere do not count: the
        register may be used as a scratch register.
        """
        if irsb is None or irsb.statements is None:
            # the fast path lifts without statements
            irsb = self._lift(src_node.addr, size=src_node.size).vex
        lr_offset = self.project.arch.registers["lr"][0]
        sp_offset = self.project.arch.sp_offset
        sp_tmps: set[int] = set()
        stack_loaded_tmps: set[int] = set()
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.WrTmp):
                data = stmt.data
                if (isinstance(data, pyvex.IRExpr.Get) and data.offset == sp_offset) or (
                    isinstance(data, pyvex.IRExpr.Binop)
                    and data.op in ("Iop_Add32", "Iop_Sub32")
                    and isinstance(data.args[0], pyvex.IRExpr.RdTmp)
                    and data.args[0].tmp in sp_tmps
                    and isinstance(data.args[1], pyvex.IRExpr.Const)
                ):
                    sp_tmps.add(stmt.tmp)
                elif (
                    isinstance(data, pyvex.IRExpr.Load)
                    and isinstance(data.addr, pyvex.IRExpr.RdTmp)
                    and data.addr.tmp in sp_tmps
                ):
                    stack_loaded_tmps.add(stmt.tmp)
            elif (
                isinstance(stmt, pyvex.IRStmt.Put)
                and stmt.offset == lr_offset
                and isinstance(stmt.data, pyvex.IRExpr.RdTmp)
                and stmt.data.tmp in stack_loaded_tmps
            ):
                return True
        return False

    # Data reference processing

    def _collect_data_references(self, irsb, irsb_addr):
        """
        Unoptimizes IRSB and _add_data_reference's for individual statements or
        for parts of statements (e.g. Store)

        :param pyvex.IRSB irsb: Block to scan for data references
        :param int irsb_addr: Address of block
        :return: None
        """

        data_refs = irsb.data_refs
        if data_refs is not None:
            # pyvex has collected data refs for us
            self._process_irsb_data_refs(irsb.addr, data_refs)
        elif irsb.statements:
            # no data refs collected by pyvex, so we fall back to scanning the statements ourselves
            self._collect_data_references_by_scanning_stmts(irsb, irsb_addr)

    def _process_irsb_data_refs(self, irsb_addr, data_refs):
        assumption = self._decoding_assumptions.get(irsb_addr & ~1)
        for ref in data_refs:
            # data_addr + data_size might overflow; we ignore such cases
            max_addr = 0xFFFF_FFFF if self.project.arch.bits == 32 else 0xFFFF_FFFF_FFFF_FFFF
            if ref.data_addr + ref.data_size > max_addr:
                continue

            if ref.data_type_str == "integer(store)":
                data_type_str = "integer"
                is_store = True
            else:
                data_type_str = ref.data_type_str
                is_store = False

            self._add_data_reference(
                irsb_addr,
                ref.stmt_idx,
                ref.ins_addr,
                ref.data_addr,
                data_size=ref.data_size,
                data_type=data_type_str,
            )

            # special logic: we do not call occupy for storing attempts in executable memory regions
            if (
                not self._seg_list.is_occupied(ref.data_addr)
                and ref.data_size
                and (not is_store or not self._addr_in_exec_memory_regions(ref.data_addr))
            ):
                self._seg_list.occupy(ref.data_addr, ref.data_size, "unknown")
                if assumption is not None:
                    assumption.add_data_seg(ref.data_addr, ref.data_size)

            if ref.data_size == self.project.arch.bytes and is_arm_arch(self.project.arch):
                self._process_irsb_data_ref_inlined_data(irsb_addr, ref)

    def _process_irsb_data_ref_inlined_data(self, irsb_addr: int, ref):
        # ARM (and maybe a few other architectures as well) has inline pointers
        sec = self.project.loader.find_section_containing(ref.data_addr)
        if sec is not None and sec.is_readable and not sec.is_writable:
            # points to a non-writable region. read it out and see if there is another pointer!
            v = self._fast_memory_load_pointer(ref.data_addr, ref.data_size)
            if v is None:
                return

            # this value can either be a pointer or an offset from the pc... we need to try them both
            # attempt 1: a direct pointer
            sec_2nd = self.project.loader.find_section_containing(v)
            if sec_2nd is not None and sec_2nd.is_readable:
                # found it!
                self._add_data_reference(
                    irsb_addr,
                    ref.stmt_idx,
                    ref.ins_addr,
                    v,
                    data_size=None,
                    data_type=MemoryDataSort.Unknown,
                )

                if (
                    sec_2nd.is_executable
                    and not self._seg_list.is_occupied(v)
                    and v % self.project.arch.instruction_alignment == 0
                ):
                    if is_arm_arch(self.project.arch) and not self._arch_options.has_arm_code and v % 2 != 1:
                        # no ARM code in this binary!
                        return

                    # create a new CFG job
                    ce = self._job_cls(
                        v,
                        v,
                        "Ijk_Boring",
                        job_type=CFGJobType.DATAREF_HINTS,
                    )
                    self._pending_jobs.add_job(ce)
                    self._register_analysis_job(v, ce)

                return

            # attempt 2: pc + offset
            #   ldr r3, [pc, #0x328]
            #   add r3, pc
            # the pc to add to r3 is the address of that instruction + 4 (THUMB) or 8 (ARM)
            #
            # According to the spec:
            # In ARM state, the value of the PC is the address of the current instruction plus 8 bytes.
            # In Thumb state:
            # - For B, BL, CBNZ, and CBZ instructions, the value of the PC is the address of the current instruction
            #   plus 4 bytes.
            # - For all other instructions that use labels, the value of the PC is the address of the current
            #   instruction plus 4 bytes, with bit[1] of the result cleared to 0 to make it word-aligned.
            #
            if (irsb_addr & 1) == 1:
                actual_ref_ins_addr = ref.ins_addr + 2
                v += 4 + actual_ref_ins_addr
                v &= 0xFFFF_FFFF_FFFF_FFFE
            else:
                actual_ref_ins_addr = ref.ins_addr + 4
                v += 8 + actual_ref_ins_addr
            sec_3rd = self.project.loader.find_section_containing(v)
            if sec_3rd is not None and sec_3rd.is_readable:
                # found it!
                self._add_data_reference(
                    irsb_addr, ref.stmt_idx, actual_ref_ins_addr, v, data_size=None, data_type=MemoryDataSort.Unknown
                )

    def _collect_data_references_by_scanning_stmts(self, irsb, irsb_addr):
        # helper methods
        def _process(stmt_idx_, data_, insn_addr, next_insn_addr, data_size=None, data_type=None):
            """
            Helper method used for calling _add_data_reference after checking
            for manipulation of constants

            :param pyvex.IRSB irsb_: Edited block (as might be de-optimised)
            :param pyvex.IRStmt.* stmt_: Statement
            :param int stmt_idx_: Statement ID
            :param data_: data manipulated by statement
            :param int insn_addr: instruction address
            :param int next_insn_addr: next instruction address
            :param data_size: Size of the data being manipulated
            :param str data_type: Type of the data being manipulated
            :return: None
            """
            if type(data_) is pyvex.expr.Const:  # pylint: disable=unidiomatic-typecheck
                val = data_.con.value
                if not isinstance(val, int):
                    # a floating-point immediate (e.g. VFP "vcmp s0, #0") is not an address
                    return
            elif type(data_) is int:
                val = data_
            else:
                return

            if val != next_insn_addr:
                if data_size:
                    # Mark the region as unknown so we won't try to create a code block covering this region in the
                    # future.
                    self._seg_list.occupy(val, data_size, "unknown")
                self._add_data_reference(irsb_addr, stmt_idx_, insn_addr, val, data_size=data_size, data_type=data_type)

        # get all instruction addresses
        instr_addrs = list(irsb.instruction_addresses)

        # ARM-only: we need to simulate temps and registers to handle addresses that are coming from constant pools
        regs = {}
        tmps = {}

        # for each statement, collect all constants that are referenced or used.
        instr_addr = None
        next_instr_addr = None
        for stmt_idx, stmt in enumerate(irsb.statements):
            if type(stmt) is pyvex.IRStmt.IMark:  # pylint: disable=unidiomatic-typecheck
                instr_addr = stmt.addr + stmt.delta
                # there can be weird cases sometimes... I've seen two IMarks with the exact same address showing up one
                # after the other.
                if instr_addrs and instr_addr == instr_addrs[0]:
                    instr_addr = instr_addrs[0]
                    instr_addrs = instr_addrs[1:]
                    next_instr_addr = instr_addrs[0] if instr_addrs else None

            elif type(stmt) is pyvex.IRStmt.WrTmp:  # pylint: disable=unidiomatic-typecheck
                if type(stmt.data) is pyvex.IRExpr.Load:  # pylint: disable=unidiomatic-typecheck
                    # load
                    # e.g. t7 = LDle:I64(0x0000000000600ff8)
                    size = stmt.data.result_size(irsb.tyenv) // 8  # convert to bytes
                    _process(stmt_idx, stmt.data.addr, instr_addr, next_instr_addr, data_size=size, data_type="integer")
                    # if the architecture is ARM and it's loading from a constant, perform the actual load
                    if is_arm_arch(self.project.arch) and isinstance(stmt.data.addr, pyvex.IRExpr.Const):
                        read_addr = stmt.data.addr.con.value
                        v = self._fast_memory_load_pointer(read_addr, size)
                        if v is not None:
                            tmps[stmt.tmp] = v

                elif type(stmt.data) is pyvex.IRExpr.Binop:  # pylint: disable=unidiomatic-typecheck
                    # rip-related addressing
                    if stmt.data.op in ("Iop_Add32", "Iop_Add64"):
                        if all(type(arg) is pyvex.expr.Const for arg in stmt.data.args):
                            # perform the addition
                            loc = stmt.data.args[0].con.value + stmt.data.args[1].con.value
                            _process(stmt_idx, loc, instr_addr, next_instr_addr)
                            continue
                        if (
                            is_arm_arch(self.project.arch)
                            and isinstance(stmt.data.args[0], pyvex.expr.RdTmp)
                            and stmt.data.args[0].tmp in tmps
                            and type(stmt.data.args[1]) is pyvex.expr.Const
                        ):
                            # perform the addition
                            v = tmps[stmt.data.args[0].tmp]
                            loc = v + stmt.data.args[1].con.value
                            _process(stmt_idx, loc, instr_addr, next_instr_addr)
                            continue

                    # binary operation
                    for arg in stmt.data.args:
                        _process(stmt_idx, arg, instr_addr, next_instr_addr)

                elif type(stmt.data) is pyvex.IRExpr.Const:  # pylint: disable=unidiomatic-typecheck
                    _process(stmt_idx, stmt.data, instr_addr, next_instr_addr)

                elif type(stmt.data) is pyvex.IRExpr.ITE:
                    for child_expr in stmt.data.child_expressions:
                        _process(stmt_idx, child_expr, instr_addr, next_instr_addr)

                elif (
                    isinstance(stmt.data, pyvex.IRExpr.Get)
                    and is_arm_arch(self.project.arch)
                    and stmt.data.offset in regs
                ):
                    tmps[stmt.tmp] = regs[stmt.data.offset]

            elif type(stmt) is pyvex.IRStmt.Put:  # pylint: disable=unidiomatic-typecheck
                # put
                # e.g. PUT(rdi) = 0x0000000000400714
                is_itstate = is_arm_arch(self.project.arch) and stmt.offset == self.project.arch.registers["itstate"][0]
                if stmt.offset != self._initial_state.arch.ip_offset and not is_itstate:
                    _process(stmt_idx, stmt.data, instr_addr, next_instr_addr)

                if is_arm_arch(self.project.arch) and not is_itstate:
                    if type(stmt.data) is pyvex.IRExpr.RdTmp and stmt.data.tmp in tmps:
                        regs[stmt.offset] = tmps[stmt.data.tmp]
                    else:
                        if stmt.offset in regs:
                            del regs[stmt.offset]

            elif type(stmt) is pyvex.IRStmt.Store:  # pylint: disable=unidiomatic-typecheck
                # store addr
                _process(stmt_idx, stmt.addr, instr_addr, next_instr_addr)
                # store data
                _process(stmt_idx, stmt.data, instr_addr, next_instr_addr)

            elif type(stmt) is pyvex.IRStmt.Dirty:
                _process(
                    stmt_idx,
                    stmt.mAddr,
                    instr_addr,
                    next_instr_addr,
                    data_size=stmt.mSize,
                    data_type=MemoryDataSort.FloatingPoint,
                )

            elif type(stmt) is pyvex.IRStmt.LoadG:
                _process(
                    stmt_idx,
                    stmt.addr,
                    instr_addr,
                    next_instr_addr,
                    data_size=stmt.addr.result_size(irsb.tyenv) // self.project.arch.byte_width,
                )

    def _add_data_reference(
        self,
        irsb_addr: int,
        stmt_idx: int,
        insn_addr: int,
        data_addr: int,
        data_size: int | None = None,
        data_type: MemoryDataSort | None = None,
    ) -> None:
        """
        Checks addresses are in the correct segments and creates or updates
        MemoryData in _memory_data as appropriate, labelling as segment
        boundaries or data type

        :param irsb_addr:   Address of the IRSB
        :param stmt_idx:    Statement ID
        :param insn_addr:   Address of the instruction
        :param data_addr:   Address of data manipulated by statement
        :param data_size:   Size of the data being manipulated
        :param data_type:   Type of the data being manipulated
        """

        # Make sure data_addr is within a valid memory range
        if not self.project.loader.find_loadable_containing(data_addr):
            # data might be at the end of some section or segment...
            # let's take a look
            for segment in self.project.loader.main_object.segments:
                if segment.vaddr + segment.memsize == data_addr:
                    # yeah!
                    self.model.add_memory_data(data_addr, MemoryDataSort.SegmentBoundary, data_size=0)
                    cr = XRef(
                        ins_addr=insn_addr,
                        block_addr=irsb_addr,
                        stmt_idx=stmt_idx,
                        memory_data=self.model.memory_data[data_addr],
                        xref_type=XRefType.Offset,
                    )
                    self.kb.xrefs.add_xref(cr)
                    break

            return

        if data_type in {
            MemoryDataSort.Integer,
            MemoryDataSort.Unknown,
            MemoryDataSort.Unspecified,
        } and self._seg_list.is_occupied(data_addr):
            existing_data_type = self._seg_list.occupied_by_sort(data_addr)
            if (
                existing_data_type not in {None, MemoryDataSort.Unknown, MemoryDataSort.Unspecified}
                and existing_data_type in MEMORY_DATA_SORTS
            ):
                data_type = existing_data_type

        self.model.add_memory_data(data_addr, data_type, data_size=data_size)
        self.record_memory_data_addr(data_addr)
        cr = XRef(
            ins_addr=insn_addr,
            block_addr=irsb_addr,
            stmt_idx=stmt_idx,
            memory_data=self.model.memory_data[data_addr],
            xref_type=XRefType.Offset,
        )
        self.kb.xrefs.add_xref(cr)

        if is_arm_arch(self.project.arch) and (
            ((irsb_addr & 1) == 1 and data_addr == (insn_addr & 0xFFFF_FFFF_FFFF_FFFE) + 4)
            or data_addr == insn_addr + 8
        ):
            return
        self.model._insn_to_data.set(insn_addr, data_addr)

    def _process_metadata_regions(self):
        # Mark metadata regions (PE import/export tables, IAT, etc.) as data
        entry = self.project.entry if self._start_at_entry else None
        if entry is not None and not self._inside_regions(entry):
            entry = None

        for addr, size, sort in get_data_regions_from_meta_regions(self.project.loader):
            # The declared entry point is a stronger code hint than overlapping metadata.
            if entry is not None and addr <= entry < addr + size:
                size = entry - addr
                if size == 0:
                    continue
            if not self._seg_list.is_occupied(addr):
                self._seg_list.occupy(addr, size, sort)
                self.model.memory_data[addr] = MemoryData(addr, size, sort)
                self.record_memory_data_addr(addr)

        ptr_array_hints = get_pointer_array_hints(self.project.loader)
        ptr_size = self.project.arch.bytes
        remaining_ptr_hints: list[tuple[int, int]] = []  # the pointers that may appear in the middle of an instruction
        for addr, size in ptr_array_hints:
            if not self._seg_list.is_occupied(addr):
                if size > ptr_size:
                    # `mov [off_0], off_1` involves two consecutive pointers in x86, but we have filtered them out
                    self._seg_list.occupy(addr, size, "pointer-array")
                    self.model.memory_data[addr] = MemoryData(addr, size, MemoryDataSort.PointerArray)
                    self.record_memory_data_addr(addr)
                else:
                    remaining_ptr_hints.append((addr, size))

        self._ptr_hints = SortedDict(remaining_ptr_hints)

    # Indirect jumps processing

    def _resolve_plt(self, addr, irsb, indir_jump: IndirectJump):
        """
        Determine if the IRSB at the given address is a PLT stub. If it is, concretely execute the basic block to
        resolve the jump target.

        :param int addr:                Address of the block.
        :param irsb:                    The basic block.
        :param indir_jump:              The IndirectJump instance.
        :return:                        True if the IRSB represents a PLT stub and we successfully resolved the target.
                                        False otherwise.
        :rtype:                         bool
        """

        # is the address identified by CLE as a PLT stub?
        # restrict this heuristics to ELF files only
        if self.project.loader.all_elf_objects and not any(
            addr in obj.reverse_plt for obj in self.project.loader.all_elf_objects
        ):
            return False

        # Make sure the IRSB has statements
        if not irsb.has_statements:
            irsb = self.project.factory.block(irsb.addr, size=irsb.size, opt_level=1, cross_insn_opt=False).vex

        # try to resolve the jump target
        simsucc = self.project.factory.default_engine.process(self._initial_state, block=irsb, force_addr=addr)
        if len(simsucc.successors) == 1:
            ip = simsucc.successors[0].ip
            if isinstance(ip, claripy.ast.BV):
                target_addr = ip.concrete_value
                obj = self.project.loader.find_object_containing(target_addr, membership_check=False)
                if (obj is not None and obj is not self.project.loader.main_object) or self.project.is_hooked(
                    target_addr
                ):
                    # resolved!
                    # Fill the IndirectJump object
                    indir_jump.resolved_targets.add(target_addr)
                    l.debug("Address %#x is resolved as a PLT entry, jumping to %#x", addr, target_addr)
                    return True

        return False

    def _indirect_jump_resolved(self, jump: IndirectJump, jump_addr, resolved_by, targets: list[int]):
        """
        Called when an indirect jump is successfully resolved.

        :param jump:                                The resolved indirect jump.
        :param IndirectJumpResolver resolved_by:    The resolver used to resolve this indirect jump.
        :param list targets:                        List of indirect jump targets.

        :return:                                    None
        """

        source_addr = jump.addr

        if jump.jumptable:
            self._record_jump_tables(jump)

        jump.resolved_targets = targets
        all_targets = set(targets)
        for addr in all_targets:
            to_outside = (
                jump.jumpkind == "Ijk_Call"
                or jump.type == IndirectJumpType.Vtable
                or addr in self.functions
                or not self._addrs_belong_to_same_section(jump.addr, addr)
            )

            # TODO: get a better estimate of the function address
            if jump.type == IndirectJumpType.Vtable:
                target_func_addr = addr
                self.kb.functions.function(target_func_addr, create=True)  # make sure the target function exists
            else:
                target_func_addr = jump.func_addr if not to_outside else addr
            src_node = next(self.model.nodes_by_addr(source_addr))
            if jump.jumpkind == "Ijk_Call":
                func_edge = self._call_edge_cls(
                    src_node,
                    addr,
                    src_node.addr + src_node.size,
                    jump.func_addr,
                    stmt_idx=jump.stmt_idx,
                    ins_addr=jump.ins_addr,
                )
            else:
                func_edge = self._transition_edge_cls(
                    src_node, addr, jump.func_addr, to_outside=to_outside, dst_func_addr=target_func_addr
                )
            job = self._job_cls(
                addr,
                target_func_addr,
                jump.jumpkind,
                last_addr=source_addr,
                src_node=src_node,
                src_ins_addr=jump.ins_addr,
                src_stmt_idx=jump.stmt_idx,
                func_edges=[func_edge],
            )
            self._insert_job(job)
            self._register_analysis_job(target_func_addr, job)

        self._deregister_analysis_job(jump.func_addr, jump)

        self._indirect_jump_resolved_done(jump, resolved_by, targets)

    def _record_jump_tables(self, jump: IndirectJump) -> None:
        """
        Fill in the jump_tables dict and occupy the regions of the jump's tables.
        """
        self.jump_tables[jump.addr] = jump
        for jumptable_info in jump.jumptables:
            if jumptable_info.addr is None:
                continue
            self._seg_list.occupy(jumptable_info.addr, jumptable_info.size, "data")
            if self._collect_data_ref:
                if jumptable_info.addr in self._memory_data:
                    memory_data = self._memory_data[jumptable_info.addr]
                    memory_data.size = jumptable_info.size
                    memory_data.max_size = jumptable_info.size
                    memory_data.sort = MemoryDataSort.Unknown
                else:
                    memory_data = MemoryData(
                        jumptable_info.addr,
                        jumptable_info.size,
                        MemoryDataSort.Unknown,
                        max_size=jumptable_info.size,
                    )
                    self._memory_data[jumptable_info.addr] = memory_data

    def _indirect_jump_resolved_done(self, jump: IndirectJump, resolved_by, targets: list[int]) -> None:
        """
        The bookkeeping after a resolved jump's jobs are created.
        """
        self._transitory_resolved_indirect_jumps += 1
        self._calculate_progress_and_notify(skip_percentage=True)

        CFGBase._indirect_jump_resolved(self, jump, jump.addr, resolved_by, targets)

    def _indirect_jump_unresolved(self, jump):
        """
        Called when we cannot resolve an indirect jump.

        :param IndirectJump jump: The unresolved indirect jump.

        :return:    None
        """

        # add a node from this node to UnresolvableJumpTarget or UnresolvableCallTarget node,
        # depending on its jump kind
        src_node = next(self.model.nodes_by_addr(jump.addr))
        if jump.jumpkind == "Ijk_Boring":
            unresolvable_target_addr = self._unresolvable_jump_target_addr
            simprocedure_name = "UnresolvableJumpTarget"
        elif jump.jumpkind == "Ijk_Call" or jump.jumpkind.startswith("Ijk_Sys"):
            unresolvable_target_addr = self._unresolvable_call_target_addr
            simprocedure_name = "UnresolvableCallTarget"
        else:
            l.error("Unsupported jumpkind in _indirect_jump_unresolved: %s", jump.jumpkind)
            unresolvable_target_addr = self._unresolvable_jump_target_addr
            simprocedure_name = "UnresolvableJumpTarget"

        dst_node = CFGNode(
            unresolvable_target_addr,
            0,
            self.model,
            function_address=unresolvable_target_addr,
            simprocedure_name=simprocedure_name,
            block_id=unresolvable_target_addr,
            uses_x87_stack=False,
        )

        # add the dst_node to self._nodes
        if not self.model.has_node_addr(unresolvable_target_addr):
            self.model.add_node(unresolvable_target_addr, dst_node)

        self._graph_add_edge(dst_node, src_node, jump.jumpkind, jump.ins_addr, jump.stmt_idx)

        if jump.jumpkind == "Ijk_Boring":
            # mark it as a jumpout site for that function
            self._function_add_transition_edge(
                unresolvable_target_addr,
                src_node,
                jump.func_addr,
                to_outside=True,
                dst_func_addr=unresolvable_target_addr,
                ins_addr=jump.ins_addr,
                stmt_idx=jump.stmt_idx,
            )
        else:  # jump.jumpkind == 'Ijk_Call'
            # mark it as a call site for that function
            self._function_add_call_edge(
                unresolvable_target_addr,
                src_node,
                jump.func_addr,
                ins_addr=jump.ins_addr,
                stmt_idx=jump.stmt_idx,
            )

        self._deregister_analysis_job(jump.func_addr, jump)

        self._transitory_unresolved_indirect_jumps += 1
        self._calculate_progress_and_notify(skip_percentage=True)

        CFGBase._indirect_jump_unresolved(self, jump)

    # Exception handling

    def _preprocess_exception_handlings(self):
        self._exception_handling_by_endaddr.clear()

        bin_count = 0
        for obj in self.project.loader.all_objects:
            if isinstance(obj, cle.MetaELF) and hasattr(obj, "exception_handlings") and obj.exception_handlings:
                bin_count += 1
                for exc in obj.exception_handlings:
                    if exc.handler_addr is not None and self._inside_regions(exc.handler_addr):
                        if (exc.start_addr + exc.size) in self._exception_handling_by_endaddr:
                            l.warning(
                                "Multiple exception handlings ending at %#x. Please report it to GitHub.",
                                exc.start_addr + exc.size,
                            )
                            continue
                        self._exception_handling_by_endaddr[exc.start_addr + exc.size] = exc

        l.info(
            "Loaded %d exception handlings from %d binaries.",
            len(self._exception_handling_by_endaddr),
            bin_count,
        )

    # Removers

    def _remove_redundant_overlapping_blocks(self, function_alignment: int = 16, is_arm: bool = False):
        """
        On some architectures there are sometimes garbage bytes (usually nops) between functions in order to properly
        align the succeeding function. CFGFast does a linear sweeping which might create duplicated blocks for
        function epilogues where one block starts before the garbage bytes and the other starts after the garbage bytes.

        This method enumerates all blocks and remove overlapping blocks if one of them is aligned to the specified
        alignment and the other contains only garbage bytes.

        The walks over the sorted node keys run in Rust (OverlapScan); lifting and the graph and function updates for
        each candidate happen here.

        :return: None
        """

        all_plt_stub_addrs = set(
            itertools.chain.from_iterable(
                obj.reverse_plt.keys() for obj in self.project.loader.all_objects if isinstance(obj, cle.MetaELF)
            )
        )
        simos = self.project.simos
        # on x86, blocks lifted from the loader's bytes can often be classified by their first instruction
        x86 = self.project.arch.name in {"X86", "AMD64"} and self._base_state is None
        scan = OverlapScan(
            self.graph._graph,
            set(self.project._sim_procedures),
            all_plt_stub_addrs,
            self._syscall_addr_floor(),
            None if simos is None else simos.is_syscall_addr,
            is_arm_arch(self.project.arch),
            function_alignment=function_alignment,
            x86_snapshot=self._loader_snapshot if x86 else None,
            x86_64=self.project.arch.name == "AMD64",
        )
        functions = self.functions
        functions_store = functions._store if isinstance(functions, RecoveryFunctionManager) else functions

        # go over the list. for each node that is the beginning of a function and is not properly aligned, if its
        # leading instruction is a single-byte or multi-byte nop, make sure there is another CFGNode starts after the
        # nop instruction
        node_keys_to_append = {}
        while (head := scan.next_head(self.graph._graph, functions_store)) is not None:
            self._split_leading_nops(head[0], function_alignment, is_arm, node_keys_to_append)

        # append all new nodes to sorted nodes
        if node_keys_to_append:
            scan.append_keys(list(node_keys_to_append.values()))

        while (pair := scan.next_overlap(self.graph._graph)) is not None:
            scan.resolve(self._resolve_overlapping_blocks(*pair))

    def _syscall_addr_floor(self) -> int | None:
        """
        The lowest address that project.simos.is_syscall_addr() may accept, or None if it accepts none.
        """
        simos = self.project.simos
        if simos is None:
            return None
        is_syscall_addr = type(simos).is_syscall_addr
        if is_syscall_addr is SimOS.is_syscall_addr:
            return None
        if is_syscall_addr is SimUserland.is_syscall_addr:
            assert isinstance(simos, SimUserland)
            return simos.kernel_base
        if is_syscall_addr is SimWindows.is_syscall_addr:
            assert isinstance(simos, SimWindows)
            return min(simos._syscall_handlers, default=None)
        return 0

    def _split_leading_nops(
        self, addr: int, function_alignment: int, is_arm: bool, node_keys_to_append: dict[int, CFGNODE_K]
    ) -> None:
        """
        If the function at `addr` (not called by anyone) starts with alignment nops, create a node and a function
        that start right after the nops.
        """

        a = self.model.get_any_node(addr)
        assert a is not None
        # this function might be created from linear sweeping
        a_real_addr = a.addr & 0xFFFF_FFFE if is_arm else a.addr
        try:
            block = self._lift(a.addr, size=function_alignment - (a_real_addr % function_alignment))
        except SimTranslationError:
            return

        nop_length = None

        if self._is_noop_block(self.project.arch, block):
            # fast path: in most cases, the entire block is a single byte or multi-byte nop, which VEX
            # optimizer is able to tell
            nop_length = block.size

        else:
            # this is not a no-op block. Determine where nop instructions terminate.
            insns = block.capstone.insns
            if insns:
                if self.project.simos is not None and self.project.simos.name == "Win32" and insns[0].mnemonic == "mov":
                    op0, op1 = insns[0].operands
                    if op0.type == 1 and op1.type == 1 and op0.reg == op1.reg:
                        # hot-patch points on Windows DLLs
                        # https://devblogs.microsoft.com/oldnewthing/20110921-00/?p=9583
                        nop_length = None
                else:
                    nop_length = self._get_nop_length(insns)

        if nop_length is None or nop_length <= 0:
            return

        # leading nop for alignment.
        next_node_addr = a.addr + nop_length
        if nop_length < a.size and not (
            self.model.has_node_addr(next_node_addr) or next_node_addr in node_keys_to_append
        ):
            # create a new CFGNode that starts there
            next_node_size = a.size - nop_length
            next_node = CFGNode(
                next_node_addr,
                next_node_size,
                self.model,
                function_address=next_node_addr,
                instruction_addrs=[
                    i for i in a.instruction_addrs if next_node_addr <= i < next_node_addr + next_node_size
                ],
                thumb=a.thumb,
                byte_string=None if a.byte_string is None else a.byte_string[nop_length:],
                block_id=next_node_addr,
                uses_x87_stack=a.uses_x87_stack,
            )
            self.graph.add_node(next_node)

            # create edges accordingly
            all_out_edges = self.graph.out_edges(a, data=True)
            for _, dst, data in all_out_edges:
                self.graph.add_edge(next_node, dst, **data)

            node_keys_to_append[next_node_addr] = get_block_key(next_node)

            # make sure there is a function begins there
            if not self.functions.contains_addr(next_node_addr):
                try:
                    snippet = self._to_snippet(addr=next_node_addr, size=next_node_size, base_state=self._base_state)
                    self.functions.add_node(next_node_addr, snippet)
                    # create function edges going to the next node as outside transitions
                    for _, dst, _ in all_out_edges:
                        self.functions.add_outside_transition_to(
                            next_node_addr,
                            snippet,
                            dst.addr,
                            to_function_addr=dst.function_address,
                            ins_addr=next_node.instruction_addrs[-1] if next_node.instruction_addrs else next_node.addr,
                            stmt_idx=DEFAULT_STATEMENT,
                        )
                except (SimEngineError, SimMemoryError):
                    return

    def _resolve_overlapping_blocks(self, a_key: CFGNODE_K, b_key: CFGNODE_K, big_nop: bool | None = None) -> bool:
        """
        Handle two overlapping blocks a and b (a starts first). Returns True if b was removed, in which case a stays
        the block that the following blocks are compared with. big_nop tells whether the bytes between a and b are
        all nops; they are lifted to find out if it is None.
        """

        a_addr = block_key_to_addr(a_key)
        b_addr = block_key_to_addr(b_key)
        a_size = block_key_to_size(a_key)
        b_size = block_key_to_size(b_key)
        assert a_size is not None and b_size is not None

        # handle ARM vs THUMB...
        if is_arm_arch(self.project.arch):
            a_real_addr = a_addr & 0xFFFF_FFFE
            b_real_addr = b_addr & 0xFFFF_FFFE
        else:
            a_real_addr = a_addr
            b_real_addr = b_addr

        if big_nop is None:
            try:
                block = self.project.factory.fresh_block(
                    a_addr, b_real_addr - a_real_addr, backup_state=self._base_state
                )
            except SimTranslationError:
                return False
            big_nop = bool(block.capstone.insns) and all(self._is_noop_insn(insn) for insn in block.capstone.insns)
        if big_nop:
            # It's a big nop - no function starts with nop
            a = self.graph.get_node_by_key(a_key)
            b = self.graph.get_node_by_key(b_key)

            # add b to indices
            self._model.add_node(b_addr, b)

            # shrink a
            self._shrink_node(a, b_addr - a_addr, remove_function=False)
            return False

        all_functions = self.kb.functions

        # now things are a little harder
        # if there is no incoming edge to b, we should replace b with a
        # this is mostly because we misidentified the function beginning. In fact a is the function beginning,
        # but somehow we thought b is the beginning
        if a_addr + a_size == b_addr + b_size:
            b = self.graph.get_node_by_key(b_key)
            in_edges = len([_ for _, _, data in self.graph.in_edges([b], data=True)])
            if in_edges == 0 and b in self.graph:
                # we use node a to replace node b
                # link all successors of b to a
                a = self.graph.get_node_by_key(a_key)
                for _, dst, data in self.graph.out_edges([b], data=True):
                    self.graph.add_edge(a, dst, **data)

                self._model.remove_node(b_addr, b)
                self.graph.remove_node(b)

                if b_addr in all_functions:
                    del all_functions[b_addr]

                # skip b
                return True

        # next case - if b is directly from function prologue detection, or a basic block that is a successor of
        # a wrongly identified basic block, we might be totally misdecoding b
        a = self.graph.get_node_by_key(a_key)
        b = self.graph.get_node_by_key(b_key)
        if (not b.instruction_addrs or b.instruction_addrs[0] not in a.instruction_addrs) and b in self.graph:
            # use a, truncate b

            new_b_addr = a_addr + a_size  # b starts right after a terminates
            new_b_size = b_addr + b_size - new_b_addr  # this may not be the size we want, since b might be
            # misdecoded

            # totally remove b
            self._model.remove_node(b_addr, b)
            self.graph.remove_node(b)

            if b_addr in all_functions:
                del all_functions[b_addr]

            if new_b_size > 0:
                # there are still some parts left in node b - we don't want to lose it
                dummy_job = self._job_cls(new_b_addr, a.function_address, "Ijk_Boring", job_type=CFGJobType.NORMAL)
                self._scan_block(dummy_job)

            return True

        # for other cases, we'll let them be for now
        return False

    def _remove_node(self, node):
        """
        Remove a CFGNode from self.graph as well as from the function manager (if it is the beginning of a function)

        :param CFGNode node: The CFGNode to remove from the graph.
        :return: None
        """

        self.graph.remove_node(node)
        self._model.remove_node(node.addr, node)

        # We wanna remove the function as well
        if node.addr in self.kb.functions:
            del self.kb.functions[node.addr]

        if node.addr in self.kb.functions.callgraph:
            self.kb.functions.callgraph.remove_node(node.addr)

    def _shrink_node(self, node, new_size, remove_function=True):
        """
        Shrink the size of a node in CFG.

        :param CFGNode node: The CFGNode to shrink
        :param int new_size: The new size of the basic block
        :param bool remove_function: If there is a function starting at `node`, should we remove that function or not.
        :return: None
        """

        # Generate the new node
        new_node = CFGNode(
            node.addr,
            new_size,
            self.model,
            function_address=None if remove_function else node.function_address,
            instruction_addrs=[i for i in node.instruction_addrs if node.addr <= i < node.addr + new_size],
            thumb=node.thumb,
            byte_string=None if node.byte_string is None else node.byte_string[:new_size],
            block_id=node.addr,
            uses_x87_stack=node.uses_x87_stack,
        )

        old_in_edges = self.graph.in_edges(node, data=True)

        for src, _, data in old_in_edges:
            self.graph.add_edge(src, new_node, **data)

        successor_node_addr = node.addr + new_size
        if self.model.has_node_addr(successor_node_addr):
            successor = next(self.model.nodes_by_addr(successor_node_addr))
        else:
            successor_size = node.size - new_size
            successor = CFGNode(
                successor_node_addr,
                successor_size,
                self.model,
                function_address=successor_node_addr if remove_function else node.function_address,
                instruction_addrs=[i for i in node.instruction_addrs if i >= node.addr + new_size],
                thumb=node.thumb,
                byte_string=None if node.byte_string is None else node.byte_string[new_size:],
                uses_x87_stack=node.uses_x87_stack,
            )
        self.graph.add_edge(new_node, successor, jumpkind="Ijk_Boring")

        # if the node B already has resolved targets, we will skip all unresolvable successors when adding old out edges
        # from node A to node B.
        # this matters in cases where node B is resolved as a special indirect jump entry (like a PLT stub), but (node
        # A + node B) wasn't properly resolved.
        unresolvable_target_addrs = (self._unresolvable_jump_target_addr, self._unresolvable_call_target_addr)

        has_resolved_targets = any(
            node_.addr not in unresolvable_target_addrs for node_ in self.graph.successors(successor)
        )

        old_out_edges = self.graph.out_edges(node, data=True)
        for _, dst, data in old_out_edges:
            if (has_resolved_targets and dst.addr not in unresolvable_target_addrs) or not has_resolved_targets:
                self.graph.add_edge(successor, dst, **data)

        # remove the old node from indices
        self._model.remove_node(node.addr, node)

        # remove the old node form the graph
        self.graph.remove_node(node)

        # add the new node to indices
        self._model.add_node(new_node.addr, new_node)

        if node.addr != successor.addr:
            jump = self.indirect_jumps.get(node.addr) or self.model.jump_tables.get(node.addr)
            if jump is not None and jump.jumpkind == "Ijk_Boring":
                # Both blocks end at the same indirect jump
                self._normalize_jump_tables(successor.addr, [node.addr])

        # the function starting at this point is probably totally incorrect
        # hopefully, a future call to `make_functions()` will correct everything
        if node.addr in self.kb.functions:
            del self.kb.functions[node.addr]

            if not remove_function:
                # add functions back
                self._function_add_node(node, node.addr)
                successor_node = self.model.get_any_node(successor_node_addr)
                # if there is absolutely no predecessors to successor_node, we'd like to add it as a new function
                # so that it will not be left behind
                if (
                    successor_node
                    and successor_node.function_address == node.addr
                    and not list(self.graph.predecessors(successor_node))
                ):
                    self._function_add_node(successor_node, successor_node_addr)

        # if node.addr in self.kb.functions.callgraph:
        #    self.kb.functions.callgraph.remove_node(node.addr)

    def drop_bad_functions(self):
        # remove all functions that are bad, i.e., likely the result of decoding data as code
        # - if a function jumps to data, then it's likely bad
        # - if a function starts in the middle of an instruction, then it's likely bad

        BAD_FUNC_MAX_BLOCKS = 4

        nodes_to_remove: list[int] = []
        full_funcs_to_remove: list[int] = []

        for func_addr in self.kb.functions:
            # is this function starting in the middle of an instruction?
            if func_addr in self._used_function_prologue_addrs:
                floor_node_addr = self.model.floor_addr(func_addr - 1)
                if floor_node_addr is not None:
                    floor_node = self.model.get_any_node(floor_node_addr)
                    if (
                        floor_node is not None
                        and floor_node.addr <= func_addr < floor_node.addr + floor_node.size
                        and func_addr not in floor_node.instruction_addrs
                    ):
                        nodes_to_remove.append(func_addr)
                        continue

            if func_addr in self._function_addresses_from_symbols:
                # the file's own symbol table names a function here, so this is not something the linear scan
                # invented out of data. an instruction set the lifter does not implement looks exactly like data
                # from here, and the tests below cannot tell the two apart.
                continue

            if not (
                self.kb.functions.is_func_nonreturning(func_addr)
                or self.kb.functions.is_func_returning_unknown(func_addr)
            ):
                continue

            if self.kb.functions.get_func_block_count(func_addr) >= BAD_FUNC_MAX_BLOCKS:
                continue

            func = self.kb.functions.get_by_addr(func_addr)
            for block_addr in sorted(func.block_addrs, reverse=True):
                cfg_node = self.model.get_any_node(block_addr)
                if cfg_node is not None and cfg_node.size > 0:
                    out_degree = self.model.graph.out_degree[cfg_node]
                    # is it jumping to data?
                    if out_degree == 0:
                        # might be size-limited during CFGNode generation; check the location after the end of the block
                        block_end = cfg_node.addr + cfg_node.size
                        if block_end in self.memory_data:
                            md = self.memory_data[block_end]
                            if md.size and md.sort not in {MemoryDataSort.Unknown, MemoryDataSort.Unspecified, None}:
                                full_funcs_to_remove.append(func_addr)
                                break
                        if self._seg_list.occupied_by_sort(block_end) == "nodecode":
                            full_funcs_to_remove.append(func_addr)
                            break

                    if out_degree < 2 and self._lift_jumpkind(block_addr) == "Ijk_NoDecode":
                        l.debug("Removing function at %#x because of block at #%x jumps to data", func_addr, block_addr)
                        full_funcs_to_remove.append(func_addr)
                        break
                # TODO: Handle Ijk_Privileged in user-space binaries
                # TODO: Include conditional jumps that jump to data

        for func_addr in full_funcs_to_remove:
            func = self.kb.functions.get_by_addr(func_addr)
            for block_addr in list(func.block_addrs_set):
                cfg_node = self.model.get_any_node(block_addr)
                if cfg_node is not None:
                    # mark all blocks as data
                    self._seg_list.occupy(cfg_node.addr, cfg_node.size, "unknown")
                    # remove all CFG nodes
                    self.model.remove_node_and_graph_node(cfg_node)
            del self.kb.functions[func_addr]

        for node_addr in nodes_to_remove:
            cfg_node = self.model.get_any_node(node_addr)
            if cfg_node is not None:
                self.model.remove_node_and_graph_node(cfg_node)
            if self.kb.functions.contains_addr(node_addr):
                del self.kb.functions[func_addr]

    def _analyze_all_function_features(self, all_funcs_completed=False):
        """
        Iteratively analyze all changed functions, update their returning attribute, until a fix-point is reached (i.e.
        no new returning/not-returning functions are found).

        :return: None
        """

        while True:
            new_changes = self._iteratively_analyze_function_features(all_funcs_completed=all_funcs_completed)
            new_returning_functions = new_changes["functions_return"]
            new_not_returning_functions = new_changes["functions_do_not_return"]

            if not new_returning_functions and not new_not_returning_functions:
                break

            for returning_function_addr in new_returning_functions:
                self._pending_jobs.add_returning_function(returning_function_addr)
                frs = self._function_returns.take_function_returns(returning_function_addr)
                if frs is not None:
                    for callee_func_addr, caller_func_addr, _, return_to in frs:
                        # Confirm them all
                        if not self.kb.functions.contains_addr(caller_func_addr):
                            # FIXME: A potential bug might arise here. After post processing (phase 2), if the function
                            # specified by fr.caller_func_addr has been merged to another function during phase 2, we
                            # will simply skip this FunctionReturn here. It might lead to unconfirmed fake_ret edges
                            # in the newly merged function. Fix this bug in the future when it becomes an issue.
                            continue

                        if self.kb.functions.get_by_addr(caller_func_addr, meta_only=True).returning is not True:
                            self._updated_nonreturning_functions.add(caller_func_addr)

                        return_to_node = next(self.model.nodes_by_addr(return_to), None)
                        if return_to_node is None:
                            return_to_snippet = self._snippet_spec(addr=return_to, base_state=self._base_state)
                        else:
                            return_to_snippet = self._snippet_spec(cfg_node=return_to_node)

                        self.kb.functions.add_return_from_call(caller_func_addr, callee_func_addr, return_to_snippet)

            for nonreturning_function_addr in new_not_returning_functions:
                self._pending_jobs.add_nonreturning_function(nonreturning_function_addr)
                frs = self._function_returns.take_function_returns(nonreturning_function_addr)
                if frs is not None:
                    for _, caller_func_addr, _, _ in frs:
                        # Remove all pending FakeRet edges
                        if (
                            self.kb.functions.contains_addr(caller_func_addr)
                            and self.kb.functions.get_by_addr(caller_func_addr).returning is not True
                        ):
                            self._updated_nonreturning_functions.add(caller_func_addr)

    def _pop_pending_job(self, returning=True) -> CFGJob | None:
        while self._pending_jobs:
            job = self._pending_jobs.pop_job(returning=returning)
            if job is not None and job.job_type == CFGJobType.DATAREF_HINTS and self._seg_list.is_occupied(job.addr):
                # ignore this hint from data refs because the target address has already been analyzed
                continue
            return job
        return None

    def _clean_pending_exits(self):
        self._pending_jobs.cleanup()

    #
    # Graph utils
    #

    def _graph_add_edge(
        self,
        cfg_node: CFGNode,
        src_node: CFGNode | None,
        src_jumpkind: str,
        src_ins_addr: int | None,
        src_stmt_idx: int | None,
    ):
        """
        Add edge between nodes, or add node if entry point

        :param cfg_node: node which is jumped to
        :param src_node: node which is jumped from none if entry point
        :param src_jumpkind: what type of jump the edge takes
        :param src_stmt_idx: source statements ID
        :return: None
        """

        if src_node is None:
            self.graph.add_node(cfg_node)
        else:
            self.graph.add_edge(src_node, cfg_node, jumpkind=src_jumpkind, ins_addr=src_ins_addr, stmt_idx=src_stmt_idx)

    @staticmethod
    def _get_return_endpoints(func):
        all_endpoints = func.endpoints_with_type
        return all_endpoints.get("return", [])

    def _get_jumpout_targets(self, func_addr):
        jumpout_targets = set()
        callgraph_outedges = self.functions.callgraph.out_edges(func_addr, data=True)
        # find the ones whose type is transition
        for _, dst, data in callgraph_outedges:
            if data.get("type", None) == "transition":
                jumpout_targets.add(dst)
        return jumpout_targets

    def _get_return_sources(self, func):
        # We will create a return edge for each returning point of this function

        # Get all endpoints
        all_endpoints = func.endpoints_with_type
        # However, we do not want to create return edge if the endpoint is not a returning endpoint.
        # For example, a PLT stub on x86/x64 always jump to the real library function, so we should create a return
        # edge from that library function to the call site, instead of creating a return edge from the PLT stub to
        # the call site.
        if all_endpoints["transition"]:
            # it has jump outs
            # it is, for example, a PLT stub
            # we take the endpoints of the function it calls. this is not always correct, but it can handle many
            # cases.
            jumpout_targets = self._get_jumpout_targets(func.addr)
            jumpout_target_endpoints = set()

            for jumpout_func_addr in jumpout_targets:
                if jumpout_func_addr in self.functions:
                    jumpout_target_endpoints |= set(
                        self._get_return_endpoints(self.functions.get_by_addr(jumpout_func_addr))
                    )

            endpoints = jumpout_target_endpoints
        else:
            endpoints = set()

        # then we take all return endpoints of the current function
        endpoints |= all_endpoints.get("return", set())

        return endpoints

    def _get_tail_caller(self, tailnode, seen):
        """
        recursively search predecessors for the actual caller
        for a tailnode that we will return to

        :return: list of callers for a possible tailnode
        """

        if tailnode.addr in seen:
            return []
        seen.add(tailnode.addr)

        callers = self.model.get_predecessors(tailnode, jumpkind="Ijk_Call")
        direct_jumpers = self.model.get_predecessors(tailnode, jumpkind="Ijk_Boring")
        jump_callers = []

        for jn in direct_jumpers:
            jf = self.model.get_any_node(jn.function_address)
            if jf is not None:
                jump_callers.extend(self._get_tail_caller(jf, seen))

        callers.extend(jump_callers)

        return callers

    def make_return_edges(self):
        """
        For each returning function, create return edges in self.graph.

        :return: None
        """

        for func_addr, func_meta in self.functions.items(meta_only=True):
            if func_meta.returning is False:
                continue

            func_addr_str = hex(func_addr) if isinstance(func_addr, int) else str(func_addr)
            func = self.functions.get_by_addr(func_addr)

            # get the node on CFG
            if func.startpoint is None:
                l.warning("Function %s does not have a startpoint (yet).", func_addr_str)
                continue

            startpoint = self.model.get_any_node(func.startpoint.addr)
            if startpoint is None:
                # weird...
                l.warning("No CFGNode is found for function %s in make_return_edges().", func_addr_str)
                continue

            endpoints = self._get_return_sources(func)

            # get all callers
            callers = self.model.get_predecessors(startpoint, jumpkind="Ijk_Call")

            # handle callers for tailcall optimizations if flag is enabled
            if self._detect_tail_calls and startpoint.addr in self._tail_calls:
                l.debug("Handling return address for tail call for func %s", func_addr_str)
                seen = set()
                tail_callers = self._get_tail_caller(startpoint, seen)
                callers.extend(tail_callers)

            # for each caller, since they all end with a call instruction, get the immediate successor
            return_targets = itertools.chain.from_iterable(
                self.model.get_successors(caller, excluding_fakeret=False, jumpkind="Ijk_FakeRet") for caller in callers
            )
            return_targets = set(return_targets)

            for ep in endpoints:
                src = self.model.get_any_node(ep.addr)
                assert src is not None
                for rt in return_targets:
                    ins_addr = block_branch_ins_addr(src.instruction_addrs, src.addr, src.size, self.project.arch)
                    self._graph_add_edge(rt, src, "Ijk_Ret", ins_addr, DEFAULT_STATEMENT)

    #
    # Function utils
    #

    def _install_recovery_functions(self) -> None:
        """
        Replace kb.functions with a RecoveryFunctionManager for the duration of the scan. make_functions() builds
        the final FunctionManager from it. Soot functions are keyed by method descriptors and keep the plain manager.
        """
        if int not in self.project.arch.function_address_types:
            self._recovery_functions = False
            return
        existing = self.kb.functions
        if not isinstance(existing, RecoveryFunctionManager):
            self.kb.functions = RecoveryFunctionManager(self.kb, existing=existing)
        self._recovery_functions = True

    def _uninstall_recovery_functions(self) -> None:
        """
        Put a plain FunctionManager back when the analysis ends before make_functions() replaced kb.functions.
        """
        if isinstance(self.kb.functions, RecoveryFunctionManager):
            self.kb.functions = self.kb.functions.to_function_manager()

    #
    # make_functions() in Rust
    #

    def _functions_builder(self, tmp_functions) -> FunctionsBuilder | None:
        if (
            not self._rust_make_functions
            or not isinstance(tmp_functions, RecoveryFunctionManager)
            or self._detect_tail_calls
            or self.graph.addr_type != "int"
            or self.graph._extra_edge_attrs
            or not self._make_functions_methods_unchanged()
        ):
            return None
        project = self.project
        hooks = {addr: hooker.kwargs.get("length", 0) or 0 for addr, hooker in project._sim_procedures.items()}
        return FunctionsBuilder(
            self.graph._graph,
            tmp_functions.store,
            hooks,
            self._syscall_addr_floor(),
            project.simos.is_syscall_addr,
            self._new_function_traits,
            self._snippet_for_builder,
            self._loader_snapshot,
            self._addrs_belong_to_same_section,
            is_arm_arch(project.arch),
            self._skip_unmapped_addrs,
        )

    def _normalize_with_rust(self) -> bool:
        graph = self.graph
        if (
            not self._rust_normalize
            or graph.addr_type != "int"
            or graph._extra_edge_attrs
            or graph._node_attrs
            or type(self)._normalize_core is not CFGBase._normalize_core
        ):
            return False

        keys = graph._keys

        def _detach(idx: int) -> None:
            node = keys._drop(idx)
            if node is not None:
                node._detach()

        no_return, groups, warnings = normalize_cfg_graph(graph._graph, _detach, is_arm_arch(self.project.arch))
        model = self.model
        for addr in no_return:
            model.mark_node_addr_has_return(addr, has_return=False)
        for smallest_addr, other_addrs in groups:
            self._normalize_jump_tables(smallest_addr, other_addrs)
        for kind, a, b in warnings:
            if kind == 0:
                l.warning("Unexpected edge with ins_addr being None: %#x -> %#x.", a, b)
            else:
                l.warning(
                    "Found completely overlapping nodes at %#x and %#x. It usually indicates an error in CFG "
                    "recovery. Skip.",
                    a,
                    b,
                )
        self.normalized = True
        return True

    def _alignment_verdicts(self, func_addrs: list[int]) -> list[bool | None] | None:
        arch = self.project.arch
        if (
            not self._rust_alignments
            or arch.name not in ("X86", "AMD64")
            or self._loader_snapshot is None
            or self.project.kb.patches.values()
            or type(self)._is_noop_block is not CFGBase._is_noop_block
            or type(self)._is_noop_insn is not CFGBase._is_noop_insn
        ):
            return None
        fm = self.kb.functions
        return x86_alignment_verdicts(
            self._loader_snapshot,
            self.graph._graph,
            [fm.get_by_addr(a)._graph for a in func_addrs],
            arch.name == "AMD64",
        )

    def _make_functions_methods_unchanged(self) -> bool:
        """
        Whether this class keeps the CFGBase versions of the methods that the FunctionsBuilder replaces.
        """
        cls = type(self)
        return (
            cls._graph_bfs_custom is CFGBase._graph_bfs_custom
            and cls._graph_traversal_handler is CFGBase._graph_traversal_handler
            and cls._addr_to_funcaddr is CFGBase._addr_to_funcaddr
            and cls._to_snippet is CFGBase._to_snippet
            and cls._node_key_to_snippet is CFGBase._node_key_to_snippet
            and cls._addrs_belong_to_same_section is CFGBase._addrs_belong_to_same_section
            and cls._one_fakeret_node_key is CFGBase._one_fakeret_node_key
        )

    def _new_function_traits(self, addr: int) -> tuple[bool, bool, bool | None, str]:
        """
        (is_syscall, is_simprocedure, returning, name) of a function that FunctionManager would create at addr.
        """
        func = Function(self.kb.functions, addr)
        return func.is_syscall, func.is_simprocedure, func.returning, func.name

    def _snippet_for_builder(self, addr: int, size: int | None, thumb: bool, mode: int):
        """
        The node spec of a snippet the FunctionsBuilder does not build itself. mode: 0 is _to_snippet(), 2 is
        project.factory.snippet(); odd modes return None on SimEngineError.
        """
        try:
            if mode < 2:
                node = self._to_snippet(addr=addr, size=size, thumb=thumb, base_state=self._base_state)
            else:
                node = self.project.factory.snippet(addr)
        except SimEngineError:
            if mode & 1:
                return None
            raise
        return node_spec(node)

    def _snippet_spec(self, cfg_node=None, addr=None, size=None, thumb=False, jumpkind=None, base_state=None):
        """
        The (kind, addr, size, thumb) node spec that _to_snippet() would build a CodeNode for, without the object.
        Falls back to _to_snippet() when the function manager is not a RecoveryFunctionManager (Soot).
        """
        if not self._recovery_functions:
            return self._to_snippet(
                cfg_node=cfg_node, addr=addr, size=size, thumb=thumb, jumpkind=jumpkind, base_state=base_state
            )

        if cfg_node is not None:
            addr = cfg_node.addr
            size = cfg_node.size
            thumb = cfg_node.thumb

        if addr is None:
            raise ValueError("_snippet_spec(): Either cfg_node or addr must be provided.")

        if self.project.is_hooked(addr) and jumpkind != "Ijk_NoHook":
            hooker = self.project._sim_procedures[addr]
            return NodeKind.HOOK, addr, hooker.kwargs.get("length", 0) or 0, False

        if cfg_node is not None and not cfg_node.is_simprocedure and not cfg_node.is_syscall:
            return NodeKind.BLOCK, addr, size, bool(thumb)
        # fall back to using the factory to create a snippet
        return node_spec(
            self.project.factory.snippet(addr, size=size, jumpkind=jumpkind, thumb=thumb, backup_state=base_state)
        )

    def _function_add_node(self, cfg_node, function_addr):
        """
        Adds node to function manager, converting address to CodeNode if
        possible

        :param CFGNode cfg_node:    A CFGNode instance.
        :param int function_addr:   Address of the current function.
        :return: None
        """
        snippet = self._snippet_spec(cfg_node=cfg_node)
        self.kb.functions.add_node(function_addr, snippet)
        self._function_add_x87_node(function_addr, cfg_node)

    def _function_add_transition_edge(
        self,
        dst_addr,
        src_node,
        src_func_addr,
        to_outside=False,
        dst_func_addr=None,
        stmt_idx=None,
        ins_addr=None,
        is_exception=False,
    ):
        """
        Add a transition edge to the function transition map.

        :param int dst_addr: Address that the control flow transits to.
        :param CFGNode src_node: The source node that the control flow transits from.
        :param int src_func_addr: Function address.
        :return: True if the edge is correctly added. False if any exception occurred (for example, the target address
                 does not exist)
        :rtype: bool
        """

        try:
            target_node = next(self.model.nodes_by_addr(dst_addr), None)
            if target_node is None:
                target_snippet = self._snippet_spec(addr=dst_addr, base_state=self._base_state)
            else:
                target_snippet = self._snippet_spec(cfg_node=target_node)

            if src_node is None:
                # Add this basic block into the function manager
                self.kb.functions.add_node(src_func_addr, target_snippet)
            else:
                src_snippet = self._snippet_spec(cfg_node=src_node)
                if not to_outside:
                    self.kb.functions.add_transition_to(
                        src_func_addr,
                        src_snippet,
                        target_snippet,
                        stmt_idx=stmt_idx,
                        ins_addr=ins_addr,
                        is_exception=is_exception,
                    )
                else:
                    self.kb.functions.add_outside_transition_to(
                        src_func_addr,
                        src_snippet,
                        target_snippet,
                        to_function_addr=dst_func_addr,
                        stmt_idx=stmt_idx,
                        ins_addr=ins_addr,
                        is_exception=is_exception,
                    )
            return True
        except (SimMemoryError, SimEngineError):
            return False

    def _function_add_call_edge(self, addr, src_node, function_addr, syscall=False, stmt_idx=None, ins_addr=None):
        """
        Add a call edge to the function transition map.

        :param int addr: Address that is being called (callee).
        :param CFGNode src_node: The source CFG node (caller).
        :param int ret_addr: Address that returns to (in case the function returns).
        :param int function_addr: Function address..
        :param bool syscall: If this is a call to a syscall or not.
        :param int or str stmt_idx: Statement ID of this call.
        :param int or None ins_addr: Instruction address of this call.
        :return: True if the edge is added. False if any exception occurred.
        :rtype: bool
        """
        try:
            if src_node is None:
                self.kb.functions.add_node(function_addr, addr, syscall=syscall)
            else:
                src_snippet = self._snippet_spec(cfg_node=src_node)

                return_to_outside = False

                ret_snippet = None

                self.kb.functions.add_call_to(
                    function_addr,
                    src_snippet,
                    addr,
                    ret_snippet,
                    syscall=syscall,
                    stmt_idx=stmt_idx,
                    ins_addr=ins_addr,
                    return_to_outside=return_to_outside,
                )
            return True
        except (SimMemoryError, SimEngineError):
            return False

    def _function_add_fakeret_edge(self, addr, src_node, src_func_addr, confirmed=None):
        """
        Generate CodeNodes for target and source, if no source node add node
        for function, otherwise creates fake return to in function manager

        :param int addr: target address
        :param angr.analyses.CFGNode src_node: source node
        :param int src_func_addr: address of function
        :param confirmed: used as attribute on eventual digraph
        :return: None
        """

        target_node = next(self.model.nodes_by_addr(addr))
        if target_node is None:
            target_snippet = self._snippet_spec(addr=addr, base_state=self._base_state)
        else:
            target_snippet = self._snippet_spec(cfg_node=target_node)

        if src_node is None:
            self.kb.functions.add_node(src_func_addr, target_snippet)
        else:
            src_snippet = self._snippet_spec(cfg_node=src_node)
            self.kb.functions.add_fakeret_to(src_func_addr, src_snippet, target_snippet, confirmed=confirmed)

    def _function_add_return_site(self, addr, function_addr):
        """
        Generate CodeNodes for target address, registers node for function to
        function manager as return site

        :param int addr: target address
        :param int function_addr: address of function
        :return: None
        """
        node = next(self.model.nodes_by_addr(addr), None)
        target = self._snippet_spec(node) if node is not None else addr
        self.kb.functions.add_return_from(function_addr, target)

    def _function_add_return_edge(self, return_from_addr, return_to_addr, function_addr):
        """
        Generate CodeNodes for return_to_addr, add this node for function to
        function manager generating new edge

        :param int return_from_addr: target address
        :param int return_to_addr: target address
        :param int function_addr: address of function
        :return: None
        """

        return_to_node = next(self.model.nodes_by_addr(return_to_addr), None)
        if return_to_node is None:
            return_to_snippet = self._snippet_spec(addr=return_to_addr, base_state=self._base_state)
            to_outside = False
        else:
            return_to_snippet = self._snippet_spec(cfg_node=return_to_node)
            to_outside = return_to_node.function_address != function_addr

        self.kb.functions.add_return_from_call(
            function_addr, return_from_addr, return_to_snippet, to_outside=to_outside
        )

    #
    # Architecture-specific methods
    #

    def _arm_track_lr_on_stack(self, addr, irsb, function):
        """
        At the beginning of the basic block, we check if the first instruction stores the LR register onto the stack.
        If it does, we calculate the offset of that store, and record the offset in function.info.

        For instance, here is the disassembly of a THUMB mode function:

        000007E4  STR.W           LR, [SP,#var_4]!
        000007E8  MOV             R2, R1
        000007EA  SUB             SP, SP, #0xC
        000007EC  MOVS            R1, #0
        ...
        00000800  ADD             SP, SP, #0xC
        00000802  LDR.W           PC, [SP+4+var_4],#4

        The very last basic block has a jumpkind of Ijk_Boring, which is because VEX cannot do such complicated analysis
        to determine the real jumpkind.

        As we can see, instruction 7e4h stores LR at [sp-4], and at the end of this function, instruction 802 loads LR
        from [sp], then increments sp by 4. We execute the first instruction, and track the following things:
        - if the value from register LR is stored onto the stack.
        - the difference between the offset of the LR store on stack, and the SP after the store.

        If at the end of the function, the LR is read out from the stack at the exact same stack offset, we will change
        the jumpkind of the final IRSB to Ijk_Ret.

        This method can be enabled by setting "ret_jumpkind_heuristics", which is an architecture-specific option on
        ARM, to True.

        :param int addr: Address of the basic block.
        :param pyvex.IRSB irsb: The basic block object.
        :param Function function: The function instance.
        :return: None
        """

        if irsb.statements is None:
            return

        if "lr_saved_on_stack" in function.info:
            return

        # if it does, we log it down to the Function object.
        lr_offset = self.project.arch.registers["lr"][0]
        sp_offset = self.project.arch.sp_offset
        initial_sp = 0x7FFF0000
        initial_lr = 0xABCDEF
        tmps = {}

        # pylint:disable=too-many-nested-blocks
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.IMark):
                if stmt.addr + stmt.delta != addr:
                    break
            elif isinstance(stmt, pyvex.IRStmt.WrTmp):
                data = stmt.data
                if isinstance(data, pyvex.IRExpr.Get):
                    if data.offset == sp_offset:
                        tmps[stmt.tmp] = initial_sp
                    elif data.offset == lr_offset:
                        tmps[stmt.tmp] = initial_lr
                elif isinstance(data, pyvex.IRExpr.Binop) and data.op == "Iop_Sub32":
                    arg0, arg1 = data.args
                    if (
                        isinstance(arg0, pyvex.IRExpr.RdTmp)
                        and isinstance(arg1, pyvex.IRExpr.Const)
                        and arg0.tmp in tmps
                    ):
                        tmps[stmt.tmp] = tmps[arg0.tmp] - arg1.con.value

            elif isinstance(stmt, (pyvex.IRStmt.Store, pyvex.IRStmt.StoreG)):
                data = stmt.data
                storing_lr = False
                if isinstance(data, pyvex.IRExpr.RdTmp) and data.tmp in tmps:
                    val = tmps[data.tmp]
                    if val == initial_lr:
                        # we are storing LR to somewhere
                        storing_lr = True
                if storing_lr and isinstance(stmt.addr, pyvex.IRExpr.RdTmp) and stmt.addr.tmp in tmps:
                    storing_addr = tmps[stmt.addr.tmp]

                    function.info["lr_saved_on_stack"] = True
                    function.info["lr_on_stack_offset"] = storing_addr - initial_sp
                    break

        if "lr_saved_on_stack" not in function.info:
            function.info["lr_saved_on_stack"] = False

    def _arm_track_read_lr_from_stack(self, irsb, function):  # pylint:disable=unused-argument
        """
        At the end of a basic block, simulate the very last instruction to see if the return address is read from the
        stack and written in PC. If so, the jumpkind of this IRSB will be set to Ijk_Ret. For detailed explanations,
        please see the documentation of _arm_track_lr_on_stack().

        :param pyvex.IRSB irsb: The basic block object.
        :param Function function: The function instance.
        :return: None
        """

        if "lr_saved_on_stack" not in function.info or not function.info["lr_saved_on_stack"]:
            return

        sp_offset = self.project.arch.sp_offset
        initial_sp = 0x7FFF0000
        last_sp = None
        tmps = {}
        tmp_irsb = self._lift(irsb.instruction_addresses[-1]).vex
        # pylint:disable=too-many-nested-blocks
        for stmt in tmp_irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.WrTmp):
                data = stmt.data
                if isinstance(data, pyvex.IRExpr.Get) and data.offset == sp_offset:
                    # t0 = GET:I32(sp)
                    tmps[stmt.tmp] = initial_sp
                elif isinstance(data, pyvex.IRExpr.Binop):
                    # only support Add
                    if data.op == "Iop_Add32":
                        arg0, arg1 = data.args
                        if (
                            isinstance(arg0, pyvex.IRExpr.RdTmp)
                            and isinstance(arg1, pyvex.IRExpr.Const)
                            and arg0.tmp in tmps
                        ):
                            tmps[stmt.tmp] = tmps[arg0.tmp] + arg1.con.value
                elif (
                    isinstance(data, pyvex.IRExpr.Load)
                    and isinstance(data.addr, pyvex.IRExpr.RdTmp)
                    and data.addr.tmp in tmps
                ):
                    tmps[stmt.tmp] = ("load", tmps[data.addr.tmp])
            elif (
                isinstance(stmt, pyvex.IRStmt.Put)
                and stmt.offset == sp_offset
                and isinstance(stmt.data, pyvex.IRExpr.RdTmp)
                and stmt.data.tmp in tmps
            ):
                # loading things into sp
                last_sp = tmps[stmt.data.tmp]

        if last_sp is not None and isinstance(tmp_irsb.next, pyvex.IRExpr.RdTmp):
            val = tmps.get(tmp_irsb.next.tmp)
            # val being None means there are statements that we do not handle
            if isinstance(val, tuple) and val[0] == "load":
                # the value comes from memory
                memory_addr = val[1]
                lr_on_stack_offset = memory_addr - last_sp if isinstance(last_sp, int) else memory_addr - last_sp[1]

                if lr_on_stack_offset == function.info["lr_on_stack_offset"]:
                    # the jumpkind should be Ret instead of boring
                    irsb.jumpkind = "Ijk_Ret"

    def _lifter_register_readonly_regions(self):
        deregister_all_readonly_regions()

        if self.project.arch.name in {"MIPS64", "MIPS32"} or is_arm_arch(self.project.arch):
            self._ro_region_cdata_cache = []
            # writable data is not constant, and a writable section may overlay unrelated file bytes (U-Boot maps
            # .bss over .rel.dyn). Code sections are kept for their literal pools; MIPS keeps everything because
            # the gp area is sometimes writable.
            holes: list[tuple[int, int]] = []
            if is_arm_arch(self.project.arch):
                holes = [
                    (sec.vaddr, sec.vaddr + sec.memsize)
                    for sec in self.project.loader.main_object.sections
                    if sec.is_writable and not sec.is_executable and sec.memsize > 0
                ]
            for segment in self.project.loader.main_object.segments:
                if segment.is_readable and segment.memsize >= 8:
                    # the gp area is sometimes writable, so we can't test for (not segment.is_writable)
                    for start, end in self._subtract_ranges(segment.vaddr, segment.vaddr + segment.memsize, holes):
                        if end - start < 8:
                            continue
                        try:
                            content = self.project.loader.memory.load(start, end - start)
                        except KeyError:
                            continue
                        self._ro_region_cdata_cache.append(content)
                        register_readonly_region(start, len(content), content)

            if self.project.arch.name in {"MIPS64", "MIPS32"}:
                # also map .got
                for section in self.project.loader.main_object.sections:
                    if section.name == ".got":
                        try:
                            content = self.project.loader.memory.load(section.vaddr, section.memsize)
                        except KeyError:
                            continue
                        self._ro_region_cdata_cache.append(content)
                        register_readonly_region(section.vaddr, len(content), content)

        elif self.project.arch.name in {"AMD64", "X86"} and isinstance(self.project.simos, SimWindows):
            # register sections that hold jump/call targets so that rip-relative import calls and jumps
            # (call/jmp qword ptr [rip+disp]) can be constant-folded at lift time and resolved without a re-lift
            # and resolver dispatch:
            #   - non-writable sections (e.g. .rdata, the bound IAT), and
            #   - the delay-load import table (.didat): although writable, its slots are static during CFG recovery
            #     and point to the delay-load thunks, which MemoryLoadResolver already resolves by reading them.
            # The folded value is only accepted when it is a valid jump target, so registering these regions cannot
            # introduce edges the timeless load resolvers would not also produce.
            self._ro_region_cdata_cache = []
            for section in self.project.loader.main_object.sections:
                register = (section.is_readable and not section.is_writable and section.memsize >= 8) or (
                    section.name == ".didat" and section.is_readable and section.memsize >= 8
                )
                if register:
                    try:
                        content = self.project.loader.memory.load(section.vaddr, section.memsize)
                    except KeyError:
                        continue
                    self._ro_region_cdata_cache.append(content)
                    register_readonly_region(section.vaddr, len(content), content)
            self._fold_ro_const_loads = bool(self._ro_region_cdata_cache)

    @staticmethod
    def _subtract_ranges(start: int, end: int, holes: list[tuple[int, int]]) -> list[tuple[int, int]]:
        result: list[tuple[int, int]] = []
        for hole_start, hole_end in sorted(holes):
            if hole_end <= start or hole_start >= end:
                continue
            if hole_start > start:
                result.append((start, hole_start))
            start = max(start, hole_end)
            if start >= end:
                break
        if start < end:
            result.append((start, end))
        return result

    def _lifter_deregister_readonly_regions(self):
        deregister_all_readonly_regions()
        self._ro_region_cdata_cache = None
        self._rust_lifter = None

    def _init_rust_lifter(self) -> VexLifter | None:
        """
        Set up direct libVEX lifting for the main scan, or return None when the Python lifting path must be used
        for every block: the Rust lifter reproduces exactly one configuration of ``Block.vex_nostmt`` (the default
        VEX engine lifting from the loader's read-only memory view with libVEX as the first registered lifter and no
        post-processors), and anything else (pcode, self-modifying code, patches/base state, extra lifters) keeps
        the Python path. A CFBlanket gets lazily lifted Blocks for the Rust-lifted blocks (_cfb_block).
        """
        engine = self.project.factory.default_engine
        if not isinstance(engine, VEXLifter) or engine.selfmodifying_code or engine._single_step:
            return None
        if self._base_state is not None or self.project.kb.patches.values():
            return None
        arch = self.project.arch
        arch_lifters = pyvex_lifters.get(arch.name)
        if not arch_lifters or arch_lifters[0] is not LibVEXLifter or pyvex_postprocessors.get(arch.name):
            return None
        if arch.vex_archinfo is None or not isinstance(arch.vex_arch, str):
            return None
        memory = self.project.loader.memory_ro_view
        if memory is None:
            return None
        try:
            return VexLifter(
                arch.vex_arch,
                arch.vex_archinfo,
                isinstance(arch, ArchARM),
                memory._flattened_backers,
                _libvex_lock,
            )
        except (RuntimeError, ValueError, TypeError) as ex:
            l.debug("Direct libVEX lifting unavailable: %s", ex)
            return None

    def _lift_jumpkind(self, addr: int) -> str:
        """
        ``self._lift(addr).vex.jumpkind``, through the Rust lifter when it can lift the block.
        """
        lifter = self._rust_lifter
        if lifter is not None and not self.project.is_hooked(addr):
            jumpkind = lifter.lift_jumpkind(addr)
            if jumpkind is not None:
                return jumpkind
        return self._lift(addr).vex.jumpkind

    def _lift_summary(self, addr: int, max_size: int, initial_regs) -> tuple[LiftSummary | None, bytes | None]:
        """
        The statement-less main-scan lift through the Rust lifter. Returns (None, None) when the block must take the
        Python lifting path; the second item holds the block bytes when they lie within one loader backer.
        """
        lifter = self._rust_lifter
        if lifter is None:
            return None, None
        result = lifter.lift(addr, max_size, initial_regs, self._fold_ro_const_loads)
        if result is None:
            self._lift_stats["python"] += 1
            self._lift_stats[f"fallback:{lifter.last_fallback}"] += 1
            return None, None
        self._lift_stats["rust"] += 1
        return result

    #
    # Initial registers
    #

    def _get_initial_registers(self, addr, cfg_job, current_function_addr) -> list[tuple[int, int, int]] | None:
        initial_regs = None
        if self.project.arch.name in {"MIPS64", "MIPS32"}:
            initial_regs = [
                (
                    self.project.arch.registers["t9"][0],
                    self.project.arch.registers["t9"][1],
                    current_function_addr,
                )
            ]
            if self.kb.functions.contains_addr(current_function_addr):
                func = self.kb.functions.get_by_addr(current_function_addr)
                if "gp" in func.info:
                    initial_regs.append(
                        (
                            self.project.arch.registers["gp"][0],
                            self.project.arch.registers["gp"][1],
                            func.info["gp"],
                        )
                    )
        elif self.project.arch.name == "X86":
            # for x86 GCC-generated PIE binaries, detect calls to __x86.get_pc_thunk
            if (
                cfg_job.jumpkind == "Ijk_FakeRet"
                and cfg_job.returning_source is not None
                and self.kb.functions.contains_addr(cfg_job.returning_source)
            ):
                return_from_func = self.kb.functions.get_by_addr(cfg_job.returning_source)
                if "get_pc" in return_from_func.info:
                    func = self.kb.functions.get_by_addr(current_function_addr)
                    pc_reg = return_from_func.info["get_pc"]
                    # the crazy thing is that GCC-generated code may adjust the register value accordingly after
                    # returning! we must take into account the added offset (in the following example, 0x8d36)
                    #
                    # e.g.
                    #  000011A1 call    __x86_get_pc_thunk_bx
                    #  000011A6 add     ebx, 8D36h
                    #
                    # this means, for the current block, the initial value of ebx is whatever __x86_get_pc_thunk_bx
                    # returns. for future blocks in this function, the initial value of ebx must be the returning
                    # value plus 0x8d36.
                    pc_reg_offset, pc_reg_size = self.project.arch.registers[pc_reg]
                    initial_regs = [(pc_reg_offset, pc_reg_size, addr)]
                    # find adjustment
                    adjustment = self._x86_gcc_pie_find_pc_register_adjustment(addr, pc_reg_offset)
                    if adjustment is not None:
                        func.info["pc_reg"] = {"reg": pc_reg, "value": addr + adjustment}
                    else:
                        func.info["pc_reg"] = {"reg": pc_reg, "value": addr}
            if self.kb.functions.contains_addr(current_function_addr):
                func = self.kb.functions.get_by_addr(current_function_addr)
                if not initial_regs and "pc_reg" in func.info:
                    pc_reg, pc_reg_value = func.info["pc_reg"]["reg"], func.info["pc_reg"]["value"]
                    initial_regs = [
                        (
                            self.project.arch.registers[pc_reg][0],
                            self.project.arch.registers[pc_reg][1],
                            pc_reg_value,
                        )
                    ]
        elif (
            is_arm_arch(self.project.arch)
            and addr != current_function_addr
            and self.kb.functions.contains_addr(current_function_addr)
        ):
            func = self.kb.functions.get_by_addr(current_function_addr)
            if "constant_r4" in func.info:
                initial_regs = [
                    (
                        self.project.arch.registers["r4"][0],
                        self.project.arch.registers["r4"][1],
                        func.info["constant_r4"],
                    )
                ]

        return initial_regs

    #
    # Other methods
    #

    def _generate_cfgnode(self, cfg_job, current_function_addr):
        """
        Generate a CFGNode that starts at `cfg_job.addr`.

        Since lifting machine code to IRSBs is slow, self._nodes is used as a cache of CFGNodes.

        If the current architecture is ARM, this method will try to lift the block in the mode specified by the address
        (determined by the parity of the address: even for ARM, odd for THUMB), and in case of decoding failures, try
        the other mode. If the basic block is successfully decoded in the other mode (different from the initial one),
         `addr` and `current_function_addr` are updated.

        :param CFGJob cfg_job: The CFGJob instance.
        :param int current_function_addr: Address of the current function.
        :return: A 4-tuple of (new address, new function address, CFGNode instance, IRSB object)
        :rtype: tuple
        """

        addr = cfg_job.addr

        try:
            if self.model.has_node_addr(addr):
                cfg_node = next(self.model.nodes_by_addr(addr))
                irsb = cfg_node.irsb

                if cfg_node.function_address != current_function_addr:
                    # the node has been assigned to another function before.
                    # we should update the function address.
                    current_function_addr = cfg_node.function_address

                return addr, current_function_addr, cfg_node, irsb

            is_x86_x64_arch = self.project.arch.name in ("X86", "AMD64")

            real_addr = addr & ~1 if is_arm_arch(self.project.arch) else addr

            # extra check for ARM
            if is_arm_arch(self.project.arch) and self._seg_list.occupied_by_sort(addr) == "code":
                existing_node = self.model.get_any_node(addr, anyaddr=True)
                if existing_node is not None and (addr & 1) != (existing_node.addr & 1):
                    # we are trying to break an existing ARM node with a THUMB node, or vice versa
                    # this is probably because our current node is unexpected
                    return None, None, None, None

            # A long run of one repeated byte is filler, never code. Many such runs decode cleanly (0x91 is
            # `xchg ecx, eax` on x86), so without this check linear disassembly walks the whole run and emits a
            # fall-through block every VEX_IRSB_MAX_INST instructions until the run ends. See issue #6968.
            if self._repeating_byte_run_threshold:
                run_length = self._repeating_byte_run_length(
                    real_addr, self._repeating_byte_run_threshold, ignore=self._nop_byte
                )
                if run_length:
                    # same distinction _next_code_addr_core makes: padding is alignment, anything else is data we
                    # cannot decode. only the latter may feed the smart scan's skip-a-window heuristic -- real code
                    # regularly starts right after a padding run.
                    is_padding = self._load_a_byte_as_int(real_addr) in self._padding_bytes
                    self._seg_list.occupy(real_addr, run_length, "alignment" if is_padding else "nodecode")
                    return None, None, None, None

            distance = VEX_IRSB_MAX_SIZE
            # if there is exception handling code, check the distance between `addr` and the closest ending address
            if self._exception_handling_by_endaddr:
                next_end = next(self._exception_handling_by_endaddr.irange(minimum=real_addr), None)
                if next_end is not None:
                    distance = min(distance, next_end - real_addr)

            # if possible, check the distance between `addr` and the end of this section
            obj = self.project.loader.find_object_containing(addr, membership_check=False)
            if obj:
                # is there a section?
                has_executable_section = self._object_has_executable_sections(obj)
                section = obj.find_section_containing(addr)
                # If section is None, is there a segment?
                segment = None
                has_executable_segment = None
                if section is None:
                    has_executable_segment = self._object_has_executable_segments(obj)
                    segment = obj.find_segment_containing(addr)
                if (
                    (has_executable_section and section is None)
                    and (section is None and has_executable_segment and segment is None)
                    and self._skip_unmapped_addrs
                ):
                    # the basic block should not exist here...
                    return None, None, None, None
                if section is not None:
                    if not section.is_executable:
                        # the section is not executable...
                        return None, None, None, None
                    distance_ = section.vaddr + section.memsize - real_addr
                    distance = min(distance_, VEX_IRSB_MAX_SIZE)
                elif segment is not None:
                    if not segment.is_executable:
                        # the segment is not executable...
                        return None, None, None, None
                    distance_segment = segment.vaddr + segment.memsize - real_addr
                    distance = min(distance_segment, VEX_IRSB_MAX_SIZE)

            # also check the distance between `addr` and the closest function.
            # we don't want to have a basic block that spans across function boundaries
            next_func_addr_adjustment = 0
            next_func_addr = self.functions.ceiling_addr(addr + 1)
            if next_func_addr is not None:
                next_func_addr_adjustment = 0
                if (
                    self.project.arch.instruction_alignment == 1
                    and next_func_addr in self._used_function_prologue_addrs
                ):
                    # the next function might be a false positive function created by function prolog scanning and may
                    # begin in the middle of an instruction
                    # so we leave enough room for a full instruction
                    next_func_addr_adjustment = 15
                distance_to_func = (
                    (next_func_addr & (~1) if is_arm_arch(self.project.arch) else next_func_addr)
                    + next_func_addr_adjustment
                    - real_addr
                )
                if distance_to_func != 0:
                    distance = distance_to_func if distance is None else min(distance, distance_to_func)

            # also stop at the next function start recorded in .eh_frame
            if self._eh_frame_boundary_addrs_sorted:
                idx = bisect.bisect_right(self._eh_frame_boundary_addrs_sorted, real_addr)
                if idx < len(self._eh_frame_boundary_addrs_sorted):
                    distance_to_boundary = self._eh_frame_boundary_addrs_sorted[idx] - real_addr
                    distance = distance_to_boundary if distance is None else min(distance, distance_to_boundary)

            # in the end, check the distance between `addr` and the closest occupied region in segment list
            next_noncode_addr = self._seg_list.next_pos_with_sort_not_in(addr, {"code"}, max_distance=distance)
            if next_noncode_addr is not None:
                distance_to_noncode_addr = next_noncode_addr - real_addr
                distance = min(distance, distance_to_noncode_addr)

            switch_mode_on_nodecode = False
            if is_arm_arch(self.project.arch):
                switch_mode_on_nodecode = self._arch_options.switch_mode_on_nodecode
                # We do not retry force-scan jobs in the decoding mode without evidence
                mode_not_retried = (
                    self._arm_mode_without_evidence if cfg_job.job_type == CFGJobType.COMPLETE_SCANNING else None
                )
                if mode_not_retried is not None:
                    switch_mode_on_nodecode = False
                if real_addr in self._decoding_assumptions:
                    # we have come across this address before
                    assumption = self._decoding_assumptions[real_addr]
                    if mode_not_retried == ARMDecodingMode.THUMB and assumption.attempted_arm:
                        assumption.attempted_thumb = True
                    elif mode_not_retried == ARMDecodingMode.ARM and assumption.attempted_thumb:
                        assumption.attempted_arm = True
                    if assumption.attempted_thumb and assumption.attempted_arm:
                        # unfortunately, we have attempted both, and it couldn't be decoded as any. time to give up
                        self._seg_list.occupy(real_addr, self.project.arch.instruction_alignment, "nodecode")
                        return None, None, None, None
                    if assumption.attempted_thumb:
                        switch_mode_on_nodecode = False
                        if addr % 2 == 1 and cfg_job.job_type == CFGJobType.COMPLETE_SCANNING:
                            # we have attempted THUMB mode. time to try ARM mode instead.
                            if current_function_addr == addr:
                                current_function_addr &= ~1
                            addr &= ~1
                        elif addr % 2 == 0:
                            # we are about to attempt ARM mode
                            pass
                        else:
                            # we have attempted THUMB mode and failed to decode.
                            if (
                                cfg_job.job_type == CFGJobType.NORMAL
                                and cfg_job.jumpkind in {"Ijk_Boring", "Ijk_FakeRet"}
                                and cfg_job.src_node is not None
                            ):
                                self._cascading_remove_lifted_blocks(cfg_job.src_node.addr & 0xFFFF_FFFE)
                            return None, None, None, None
                    elif assumption.attempted_arm:
                        switch_mode_on_nodecode = False
                        if addr % 2 == 0 and cfg_job.job_type == CFGJobType.COMPLETE_SCANNING:
                            # we have attempted ARM mode. time to try THUMB mode instead.
                            if current_function_addr == addr:
                                current_function_addr |= 1
                            addr |= 1
                        elif addr % 2 == 1:
                            # we are about to attempt THUMB mode
                            pass
                        else:
                            # we have attempted ARM mode and failed to decode.
                            if (
                                cfg_job.job_type == CFGJobType.NORMAL
                                and cfg_job.jumpkind == "Ijk_Boring"
                                and cfg_job.src_node is not None
                            ):
                                self._cascading_remove_lifted_blocks(cfg_job.src_node.addr & 0xFFFF_FFFE)
                            return None, None, None, None

                if not self._arch_options.has_arm_code and addr % 2 == 0:
                    # No ARM code for this architecture!
                    self._seg_list.occupy(real_addr, 2, "nodecode")
                    return None, None, None, None

            initial_regs = self._get_initial_registers(addr, cfg_job, current_function_addr)

            # Let's try to create the pyvex IRSB directly, since it's much faster
            nodecode = False
            irsb: LiftSummary | pyvex.IRSB | PcodeIRSB | None = None
            lifted_block: Block | None = None
            irsb_string: bytes = b""
            summary, summary_bytes = self._lift_summary(addr, distance, initial_regs)
            if summary is not None:
                irsb = summary
                irsb_string = (
                    summary_bytes
                    if summary_bytes is not None
                    else self.project.loader.memory_ro_view.load(real_addr, irsb.size)
                )
            else:
                try:
                    lifted_block = self._lift(
                        addr,
                        size=distance,
                        collect_data_refs=True,
                        strict_block_end=True,
                        load_from_ro_regions=True,
                        const_prop=self._fold_ro_const_loads,
                        initial_regs=initial_regs,
                    )
                    irsb = lifted_block.vex_nostmt  # may raise SimTranslationError
                except SimTranslationError:
                    nodecode = True

                lifted_block_bytes = lifted_block.bytes if lifted_block.bytes is not None else b""
                if lifted_block is not None:
                    irsb_string = lifted_block_bytes[: irsb.size] if irsb is not None else lifted_block_bytes

            # special logic during the complete scanning phase
            if cfg_job.job_type == CFGJobType.COMPLETE_SCANNING and is_arm_arch(self.project.arch) and irsb is not None:
                # it's way too easy to incorrectly disassemble THUMB code contains 0x4f as ARM code svc?? #????
                # if we get a single block that getting decoded to svc?? under ARM mode, we treat it as nodecode
                if addr % 4 == 0 and irsb.jumpkind == "Ijk_Sys_syscall":
                    # the Rust path has no Block; a size-bound Block disassembles the same bytes without lifting
                    capstone_block = lifted_block if lifted_block is not None else self._lift(addr, size=irsb.size)
                    if (
                        capstone_block.capstone.insns
                        and capstone_block.capstone.insns[-1].mnemonic.startswith("svc")
                        and capstone_block.capstone.insns[-1].operands[0].imm > 255
                    ):
                        nodecode = True

                if (nodecode or irsb.size == 0 or irsb.jumpkind == "Ijk_NoDecode") and switch_mode_on_nodecode:
                    # maybe the current mode is wrong?
                    nodecode = False
                    addr_0 = addr + 1 if addr % 2 == 0 else addr - 1

                    if self.model.has_node_addr(addr_0):
                        # it has been analyzed before
                        cfg_node = next(self.model.nodes_by_addr(addr_0))
                        irsb = cfg_node.irsb
                        return addr_0, cfg_node.function_address, cfg_node, irsb

                    summary, summary_bytes = self._lift_summary(addr_0, distance, initial_regs)
                    if summary is not None:
                        irsb = summary
                        lifted_block = None
                        irsb_string = (
                            summary_bytes
                            if summary_bytes is not None
                            else self.project.loader.memory_ro_view.load(real_addr, irsb.size)
                        )
                    else:
                        try:
                            lifted_block = self._lift(
                                addr_0,
                                size=distance,
                                collect_data_refs=True,
                                strict_block_end=True,
                                load_from_ro_regions=True,
                                const_prop=self._fold_ro_const_loads,
                                initial_regs=initial_regs,
                            )
                            irsb = lifted_block.vex_nostmt
                        except SimTranslationError:
                            nodecode = True

                        irsb_string = lifted_block.bytes[: irsb.size] if irsb is not None else lifted_block.bytes

                    if not (nodecode or irsb.size == 0 or irsb.jumpkind == "Ijk_NoDecode"):
                        # it is decodeable
                        if current_function_addr == addr:
                            current_function_addr = addr_0
                        addr = addr_0

            is_thumb = False
            if is_arm_arch(self.project.arch) and addr % 2 == 1:
                # thumb mode
                is_thumb = True

            if is_arm_arch(self.project.arch):
                # track decoding assumptions of ARM blocks
                if cfg_job.src_node is not None:
                    src_node_realaddr = cfg_job.src_node.addr & 0xFFFF_FFFE
                    if src_node_realaddr in self._decoding_assumptions:
                        assumption = DecodingAssumption(
                            real_addr,
                            max(irsb.size, 1) if irsb is not None else 1,
                            ARMDecodingMode.THUMB if is_thumb else ARMDecodingMode.ARM,
                        )
                        if cfg_job.jumpkind != "Ijk_Call":
                            self._decoding_assumption_relations.add_edge(src_node_realaddr, real_addr)
                        self._decoding_assumptions[real_addr] = assumption
                elif cfg_job.job_type in (CFGJobType.FUNCTION_PROLOGUE, CFGJobType.COMPLETE_SCANNING):
                    # this is the source of assumptions. it might be wrong!
                    if real_addr in self._decoding_assumptions:
                        # take the existing one and update it
                        assumption = self._decoding_assumptions[real_addr]
                        if assumption.attempted_thumb and assumption.attempted_arm:
                            l.error("Unreachable reached. Please report to GitHub.")
                            return None, None, None, None

                        assumption.mode = ARMDecodingMode.THUMB if is_thumb else ARMDecodingMode.ARM
                        if is_thumb:
                            assumption.attempted_thumb = True
                        else:
                            assumption.attempted_arm = True
                    else:
                        assumption = DecodingAssumption(
                            real_addr,
                            max(irsb.size, 1) if irsb is not None else 1,
                            ARMDecodingMode.THUMB if is_thumb else ARMDecodingMode.ARM,
                        )
                        self._decoding_assumptions[real_addr] = assumption

            if nodecode or irsb.size == 0 or irsb.jumpkind == "Ijk_NoDecode":
                # decoding error
                # is the current location already occupied and marked as non-code?
                # it happens in cases like the following:
                #
                #     BL a_nonreturning_func (but we don't know it does not return)
                #     alignment  (mov r8, r8)
                #  data_ref_0:
                #     DCD "type found!"
                #
                occupied_sort = self._seg_list.occupied_by_sort(real_addr)
                if occupied_sort and occupied_sort != "code":
                    # no wonder we cannot decode it
                    return None, None, None, None

                # we still occupy that location since it cannot be decoded anyways
                irsb_size = 0 if irsb is None else irsb.size

                # the default case
                valid_ins = False
                nodecode_size = 1

                # special handling for ud, ud1, and ud2 on x86 and x86-64
                if is_x86_x64_arch and irsb_string[-2:] == b"\x0f\x0b":
                    # VEX decodes ud2 on both x86 and AMD64 and counts it towards the block size.
                    valid_ins = True
                    nodecode_size = 0
                elif (
                    lifted_block is not None
                    and is_x86_x64_arch
                    and lifted_block.bytes is not None
                    and len(lifted_block.bytes) - irsb_size > 2
                    and lifted_block.bytes[irsb_size : irsb_size + 2]
                    in {
                        b"\x0f\xff",  # ud0
                        b"\x0f\xb9",  # ud1
                        b"\x0f\x0b",  # ud2
                    }
                ):
                    # ud0, ud1, and ud2 are actually valid instructions.
                    valid_ins = True
                    # VEX decodes none of ud0/ud1 here, so they are not part of the block size. ud2 only
                    # reaches this branch when it is not the instruction the block stopped on.
                    nodecode_size = 2
                elif is_arm_arch(self.project.arch):
                    # check for UND
                    # Ref: https://developer.arm.com/documentation/dui0489/c/arm-and-thumb-instructions/pseudo-instructions/und-pseudo-instruction
                    # load raw bytes
                    trailing = self.project.loader.memory.load((addr & 0xFFFF_FFFE) + irsb_size, 4)
                    trailing = trailing.ljust(4, b"\x00")
                    if is_thumb:
                        if self.project.arch.instruction_endness == Endness.LE:
                            # swap endianness
                            trailing = (
                                bytes([trailing[1]])
                                + bytes([trailing[0]])
                                + bytes([trailing[3]])
                                + bytes([trailing[2]])
                            )
                        if trailing[0] == 0xDE:
                            # UND xx for THUMB-16
                            valid_ins = True
                            nodecode_size = 2
                        elif (
                            trailing[0] == 0xF7
                            and (trailing[1] & 0xF0) == 0xF0
                            and (trailing[2] & 0xF0) == 0xA0
                            and (trailing[3] & 0xF0) == 0xF0
                        ):
                            # UND xxx for THUMB-32
                            valid_ins = True
                            nodecode_size = 4
                    else:
                        if self.project.arch.instruction_endness == Endness.LE:
                            # swap endianness
                            trailing = trailing[::-1]
                        if (trailing[0] & 0xF) == 7 and (trailing[1] & 0xF0) == 0xF0 and (trailing[3] & 0xF0) == 0xF0:
                            # UND xxxx for ARM
                            valid_ins = True
                            nodecode_size = 4

                if not valid_ins:
                    l.debug(
                        "Decoding error occurred at address %#x of function %#x.",
                        addr + irsb_size,
                        current_function_addr,
                    )

                    if is_arm_arch(self.project.arch):
                        if real_addr in self._decoding_assumptions:
                            # remove and re-lift all previous blocks that have the same assumption
                            self._cascading_remove_lifted_blocks(real_addr)
                        else:
                            # in ARM, we do not allow half-decoded blocks
                            self._seg_list.occupy(real_addr, irsb_size + nodecode_size, "nodecode")
                    else:
                        self._seg_list.occupy(real_addr, irsb_size, "code")
                        self._seg_list.occupy(real_addr + irsb_size, nodecode_size, "nodecode")

                    if irsb_size == 0:
                        return None, None, None, None

                self._seg_list.occupy(real_addr, irsb_size, "code")
                if nodecode_size > 0:
                    self._seg_list.occupy(real_addr + irsb_size, nodecode_size, "nodecode")

            # the CFB gets the block as lifted, before the shrink below
            cfb_block_size = irsb.size if irsb is not None else 0
            if (
                irsb is not None
                and next_func_addr is not None
                and next_func_addr_adjustment > 0
                and irsb.addr + irsb.size >= next_func_addr
                and next_func_addr in irsb.instruction_addresses
            ):
                # the next function address is not in the middle of an instruction of this block; we gotta shrink it
                new_size = (next_func_addr & (~1) if is_arm_arch(self.project.arch) else next_func_addr) - real_addr
                if isinstance(irsb, LiftSummary):
                    irsb.size = new_size
                    irsb.instruction_addresses = tuple(
                        ins_addr for ins_addr in irsb.instruction_addresses if ins_addr < next_func_addr
                    )
                    irsb.data_refs = [dr for dr in irsb.data_refs if dr.ins_addr < next_func_addr]
                    irsb.exits = [ex for ex in irsb.exits if ex.ins_addr < next_func_addr]
                    irsb.next = next_func_addr
                else:
                    irsb._size = new_size
                    irsb._instruction_addresses = tuple(
                        ins_addr for ins_addr in irsb.instruction_addresses if ins_addr < next_func_addr
                    )
                    if irsb.data_refs is not None:
                        irsb.data_refs = [dr for dr in irsb.data_refs if dr.ins_addr < next_func_addr]
                    irsb._exit_statements = tuple(x for x in irsb.exit_statements if x[0] < next_func_addr)
                    irsb.next = pyvex.expr.Const(
                        pyvex.const.U32(next_func_addr)
                        if self.project.arch.bits == 32
                        else pyvex.const.U64(next_func_addr)
                    )
                irsb_string = irsb_string[: irsb.size]

            if (
                cfg_job.job_type == CFGJobType.COMPLETE_SCANNING
                and addr == current_function_addr
                and irsb.jumpkind == "Ijk_NoDecode"
            ):
                # linear sweep decided that this block is undecodable. because drop_bad_functions() will remove this
                # function anyway, we bail out early and mark the whole block as nodecode for performance.
                self._seg_list.occupy(real_addr, max(irsb.size, 1), "nodecode")
                return None, None, None, None

            # Occupy the block in segment list
            if irsb is not None and irsb.size > 0:
                self._seg_list.occupy(real_addr, irsb.size, "code")

            # Create a CFG node, and add it to the graph
            cfg_node = CFGNode(
                addr,
                irsb.size,
                self.model,
                function_address=current_function_addr,
                block_id=addr,
                irsb=irsb,
                thumb=is_thumb,
                byte_string=irsb_string,
                uses_x87_stack=irsb.uses_x87_stack if isinstance(irsb, (pyvex.IRSB, LiftSummary)) else None,
            )
            if self._cfb is not None:
                if lifted_block is not None:
                    self._cfb.add_obj(real_addr, lifted_block)
                elif self._cfb_native_blocks:
                    self._cfb.add_scan_block(real_addr, addr, cfb_block_size, self._cfb_profile())
                else:
                    self._cfb.add_obj(real_addr, self._cfb_block(addr, cfb_block_size))

            self._model.add_node(addr, cfg_node)

            return addr, current_function_addr, cfg_node, irsb

        except (SimMemoryError, SimEngineError):
            return None, None, None, None

    def _process_block_arch_specific(
        self, addr: int, cfg_node: CFGNode, irsb: pyvex.IRSB, func_addr: int, caller_gp: int | None = None
    ) -> None:  # pylint: disable=unused-argument
        """
        According to arch types ['ARMEL', 'ARMHF', 'MIPS32', 'X86'] does different
        fixes

        For ARM deals with link register on the stack
        (see _arm_track_lr_on_stack)
        For MIPS32 simulates a new state where the global pointer is 0xffffffff
        from current address after three steps if the first successor does not
        adjust this value updates this function address (in function manager)
        to use a concrete global pointer

        :param addr: irsb address
        :param cfg_node:    The corresponding CFG node object.
        :param irsb: irsb
        :param func_addr: function address
        :param caller_gp:   The gp register value that the caller function has. MIPS-specific.
        """
        if is_arm_arch(self.project.arch):
            if self._arch_options.ret_jumpkind_heuristics:
                if addr == func_addr:
                    self._arm_track_lr_on_stack(addr, irsb, self.functions[func_addr])

                elif (
                    "lr_saved_on_stack" in self.functions[func_addr].info
                    and self.functions[func_addr].info["lr_saved_on_stack"]
                    and irsb.jumpkind == "Ijk_Boring"
                    and (
                        irsb.next_tmp is not None
                        if isinstance(irsb, LiftSummary)
                        else isinstance(irsb.next, pyvex.IRExpr.RdTmp)
                    )
                ):
                    # do a bunch of checks to avoid unnecessary simulation from happening
                    self._arm_track_read_lr_from_stack(irsb, self.functions[func_addr])

            # e.g.
            # memcpy_ifunc:
            #   tst.w   r0, #0x1000
            #   movw    r3, #0xe80
            #   movt    r3, #0x10   -> 0x100e80
            #   movw    r0, #0x1380
            #   movt    r0, #0x10   -> 0x101380
            #   it      ne
            #   movne   r0, r3
            #   bx      lr
            if (
                self._arch_options.pattern_match_ifuncs
                and addr % 2 == 1
                and len(cfg_node.byte_string) == 26
                and irsb.instructions == 8
                and irsb.jumpkind == "Ijk_Ret"
            ):
                block = self.project.factory.block(addr, opt_level=1, cross_insn_opt=True, collect_data_refs=True)
                insn_mnemonics = [insn.mnemonic for insn in block.capstone.insns]
                if insn_mnemonics == ["tst.w", "movw", "movt", "movw", "movt", "it", "movne", "bx"]:
                    # extract data refs with vex-optimization enabled
                    added_addrs = set()
                    for ref in block.vex_nostmt.data_refs:
                        if ref.data_addr not in added_addrs:
                            sec = self.project.loader.find_section_containing(ref.data_addr)
                            if sec is not None and sec.is_executable:
                                job = self._job_cls(
                                    ref.data_addr, ref.data_addr, "Ijk_Call", job_type=CFGJobType.IFUNC_HINTS
                                )
                                self._insert_job(job)
                                added_addrs.add(ref.data_addr)

            # detect if there are instructions that set r4 as a constant value
            if (addr & 1) == 0 and addr == func_addr and irsb.size > 0:
                # re-lift the block to get capstone access
                lifted_block = self._lift(irsb.addr, size=irsb.size, collect_data_refs=False, strict_block_end=True)
                for i in range(len(lifted_block.capstone.insns) - 1):
                    insn0 = lifted_block.capstone.insns[i]
                    insn1 = lifted_block.capstone.insns[i + 1]
                    matched_0 = False
                    matched_1 = False
                    reg_dst = None
                    pc_offset = None
                    if insn0.mnemonic == "ldr" and len(insn0.operands) == 2:
                        op0, op1 = insn0.operands
                        if (
                            op0.type == capstone.arm.ARM_OP_REG
                            and op0.value.reg == capstone.arm.ARM_REG_R4
                            and op1.type == capstone.arm.ARM_OP_MEM
                            and op1.mem.base == capstone.arm.ARM_REG_PC
                            and op1.mem.disp > 0
                            and op1.mem.index == 0
                        ):
                            # ldr r4, [pc, #N]
                            matched_0 = True
                            reg_dst = op0.value.reg
                            pc_offset = op1.value.mem.disp
                    if matched_0 and insn1.mnemonic == "add" and len(insn1.operands) == 3:
                        op0, op1, op2 = insn1.operands
                        if (
                            op0.type == capstone.arm.ARM_OP_REG
                            and op0.value.reg == reg_dst
                            and op1.type == capstone.arm.ARM_OP_REG
                            and op1.value.reg == capstone.arm.ARM_REG_PC
                            and op2.type == capstone.arm.ARM_OP_REG
                            and op2.value.reg == reg_dst
                        ):
                            # add r4, pc, r4
                            matched_1 = True

                    if matched_1:
                        r4 = self.project.loader.fast_memory_load_pointer(insn0.address + 4 * 2 + pc_offset, 4)
                        if r4 is not None:
                            r4 += insn1.address + 4 * 2
                            r4 &= 0xFFFF_FFFF
                            func = self.kb.functions.get_by_addr(func_addr)
                            func.info["constant_r4"] = r4
                            break

        elif self.project.arch.name in {"MIPS32", "MIPS64"}:
            func = self.kb.functions.get_by_addr(func_addr)
            if "gp" not in func.info and addr >= func_addr and addr - func_addr < 15 * 4:
                gp_value = self._mips_determine_function_gp(addr, irsb, func_addr)
                if gp_value is not None and self._gp_value is None:
                    self._gp_value = gp_value
                if gp_value is None:
                    gp_value = caller_gp  # fallback
                if gp_value is None:
                    gp_value = self._gp_value  # fallback to a previously found value
                if gp_value is not None:
                    func.info["gp"] = gp_value

        elif self.project.arch.name == "X86":
            # detect __x86.get_pc_thunk.bx
            # TODO: Handle __x86.get_pc_thunk.cx and __x86.get_pc_thunk.ax (but I haven't seen them yet)
            # this requires us to analyze function calls before analyzing the return sites, which is exactly we have
            # been doing for figuring out if a callee returns or not :)
            if cfg_node.addr == func_addr and cfg_node.byte_string == b"\x8b\x1c\x24\xc3":
                # mov ebx, dword ptr [esp]
                # ret
                func = self.kb.functions.get_by_addr(func_addr)
                func.info["get_pc"] = "ebx"

            # determine if the function uses ebp as a general purpose register or not
            if addr == func_addr or 0 < addr - func_addr <= 0x20:
                func = self.kb.functions.get_by_addr(func_addr)
                if "bp_as_gpr" not in func.info:
                    func.info["bp_as_gpr"] = self._bp_as_gpr_by_capstone(addr, cfg_node.size)

        elif self.project.arch.name == "AMD64" and (addr == func_addr or 0 < addr - func_addr <= 0x20):
            # determine if the function uses rbp as a general purpose register or not
            func = self.kb.functions.get_by_addr(func_addr)
            if "bp_as_gpr" not in func.info:
                func.info["bp_as_gpr"] = self._bp_as_gpr_by_capstone(addr, cfg_node.size)

    def _bp_as_gpr_by_capstone(self, addr: int, size: int) -> bool:
        """
        Does the block not set up the frame pointer (`mov ebp/rbp, esp/rsp` or `lea ebp/rbp, [esp/rsp ...]`)?
        """
        if self.project.arch.name == "AMD64":
            bp, sp = capstone.x86.X86_REG_RBP, capstone.x86.X86_REG_RSP
        else:
            bp, sp = capstone.x86.X86_REG_EBP, capstone.x86.X86_REG_ESP
        cap = self._lift(addr, size=size).capstone
        for insn in cap.insns:
            if (
                insn.mnemonic == "mov"
                and len(insn.operands) == 2
                and insn.operands[0].type == capstone.x86.X86_OP_REG
                and insn.operands[1].type == capstone.x86.X86_OP_REG
            ):
                if insn.operands[0].reg == bp and insn.operands[1].reg == sp:
                    return False
            elif (
                insn.mnemonic == "lea"
                and len(insn.operands) == 2
                and insn.operands[0].type == capstone.x86.X86_OP_REG
                and insn.operands[1].type == capstone.x86.X86_OP_MEM
            ) and (insn.operands[0].reg == bp and insn.operands[1].mem.base == sp):
                return False
        return True

    def _extract_node_cluster_by_dependency(self, addr, include_successors=False) -> set[int]:
        to_remove = {addr}
        queue = [addr]
        while queue:
            assumption_addr = queue.pop(0)
            # find parents of this assumption
            if assumption_addr in self._decoding_assumption_relations:
                for pred_addr in self._decoding_assumption_relations.predecessors(assumption_addr):
                    if pred_addr not in to_remove and pred_addr not in queue:
                        to_remove.add(pred_addr)
                        queue.append(pred_addr)
                # find children of this assumption
                if include_successors:
                    for succ_addr in self._decoding_assumption_relations.successors(assumption_addr):
                        if succ_addr not in to_remove and succ_addr not in queue:
                            to_remove.add(succ_addr)
                            queue.append(succ_addr)
        return to_remove

    def _is_branch_vex_artifact_only(self, irsb, branch_ins_addr: int, exit_stmt) -> bool:
        """
        Check if an exit is merely the result of VEX lifting. We should drop these exits.
        These exits point to the same instruction and do not terminate the block.

        Example block:

        1400061c2  lock or byte ptr [rsp], 0x0
        1400061c7  mov     r9, r8
        1400061ca  shr     r9, 0x5
        1400061ce  jne     0x1400060dc

        VEX block:

        00 | ------ IMark(0x1400061c2, 5, 0) ------
        01 | t3 = GET:I64(rsp)
        02 | t2 = LDle:I8(t3)
        03 | t(4,4294967295) = CASle(t3 :: (t2,None)->(t2,None))
        04 | t13 = CasCmpNE8(t4,t2)
        05 | if (t13) { PUT(rip) = 0x1400061c2; Ijk_Boring }
        06 | ------ IMark(0x1400061c7, 3, 0) ------
        07 | t15 = GET:I64(r8)
        08 | ------ IMark(0x1400061ca, 4, 0) ------
        09 | t9 = Shr64(t15,0x05)
        10 | t16 = Shr64(t15,0x04)
        11 | PUT(cc_op) = 0x0000000000000024
        12 | PUT(cc_dep1) = t9
        13 | PUT(cc_dep2) = t16
        14 | PUT(r9) = t9
        15 | PUT(rip) = 0x00000001400061ce
        16 | ------ IMark(0x1400061ce, 6, 0) ------
        17 | t29 = GET:I64(cc_ndep)
        18 | t30 = amd64g_calculate_condition(0x0000000000000004,0x0000000000000024,t9,t16,t29):Ity_I64
        19 | t25 = 64to1(t30)
        20 | if (t25) { PUT(rip) = 0x1400061d4; Ijk_Boring }
        NEXT: PUT(rip) = 0x00000001400060dc; Ijk_Boring

        Statement 5 should not introduce a new exit in the CFG.
        """

        return bool(
            not self.project.arch.branch_delay_slot
            and irsb.instruction_addresses
            and branch_ins_addr != irsb.instruction_addresses[-1]
            and isinstance(exit_stmt.dst, pyvex.const.IRConst)
            and exit_stmt.dst.value == branch_ins_addr
            and exit_stmt.jumpkind == "Ijk_Boring"
        )

    def _is_division_fault_exit(self, ins_addr: int, exit_stmt: pyvex.stmt.Exit) -> bool:
        """
        Check if an exit is the division-by-zero exit that pyvex adds before an integer division. Its target is the
        dividing instruction itself.
        """
        return exit_stmt.jumpkind == "Ijk_SigFPE_IntDiv" and exit_stmt.dst.value == get_real_address_if_arm(
            self.project.arch, ins_addr
        )

    def _remove_jobs_by_source_node_addr(self, addr: int):
        if self._scan is not None:
            self._scan.remove_jobs_by_src_addr(addr)
        else:
            self._remove_job(lambda j: j.src_node is not None and j.src_node.addr == addr)

    def _orphan_scan_node(self, node: CFGNode) -> None:
        """
        Call before removing a node from the graph during the scan: queued and pending jobs that reference it keep
        the (then detached) node object, as they did when jobs held CFGNode objects.
        """
        if self._scan is None:
            return
        idx = self.graph._id_of_node(node)
        if idx is not None:
            self._scan.orphan_node(idx, node)

    def _cascading_remove_lifted_blocks(self, addr: int):
        # first let's consider both predecessors and successors
        to_remove = self._extract_node_cluster_by_dependency(addr, include_successors=True)

        BLOCK_REMOVAL_LIMIT = 20
        if len(to_remove) > BLOCK_REMOVAL_LIMIT:
            # we are removing too many blocks, which means we are probably removing legitimate blocks
            # let's try only considering predecessors
            to_remove = self._extract_node_cluster_by_dependency(addr, include_successors=False)

            if len(to_remove) > BLOCK_REMOVAL_LIMIT:
                # still too many... give up
                return

        for assumption_addr in to_remove:
            # remove this assumption from the graph (since we may have new relationships formed later)
            assert self._decoding_assumption_relations is not None
            if assumption_addr in self._decoding_assumption_relations:
                self._decoding_assumption_relations.remove_node(assumption_addr)

            assumption = self._decoding_assumptions.get(assumption_addr)
            if assumption is None:
                continue

            self._seg_list.release(assumption.addr, assumption.size)
            if assumption.data_segs:
                for data_seg_addr, data_seg_size in assumption.data_segs:
                    self._seg_list.release(data_seg_addr, data_seg_size)
            self._update_unscanned_addr(assumption.addr)
            existing_node_arm = next(self.model.nodes_by_addr(assumption_addr), None)
            if existing_node_arm is not None:
                self._orphan_scan_node(existing_node_arm)
                self._model.remove_node(assumption_addr, existing_node_arm)
            existing_node_thumb = None
            if existing_node_arm is None:
                existing_node_thumb = next(self.model.nodes_by_addr(assumption_addr + 1), None)
                if existing_node_thumb is not None:
                    self._orphan_scan_node(existing_node_thumb)
                    self._model.remove_node(assumption_addr + 1, existing_node_thumb)

            for existing_node in [existing_node_arm, existing_node_thumb]:
                if existing_node is None:
                    continue
                # remove the node from the graph
                if existing_node in self.graph:
                    self.graph.remove_node(existing_node)
                # remove the function (if exists)
                if self.functions.contains_addr(existing_node.addr):
                    del self.functions[existing_node.addr]

                # update indirect_jumps_to_resolve
                self._indirect_jumps_to_resolve = {
                    ij: None for ij in self._indirect_jumps_to_resolve if ij.addr != existing_node.addr
                }

                self._remove_jobs_by_source_node_addr(existing_node.addr)

            if self._cfb is not None:
                # remove the block from the control-flow blanket as well, so that stale blocks are not displayed
                # (the blanket key is the real address; already-carved entries hit the no-op path)
                self._cfb.remove_obj(assumption_addr)

            if not self.model.has_node_addr(assumption_addr) and not self.model.has_node_addr(assumption_addr + 1):
                # remove the address (the real address) from the traced addresses set. only remove this address if both
                # the ARM node and the THUMB node no longer exist.
                self._traced_addresses.discard(assumption.addr)

    def _mips_determine_function_gp(self, addr: int, irsb: pyvex.IRSB, func_addr: int) -> int | None:
        # check if gp is being written to
        last_gp_setting_insn_id = None
        insn_ctr = 0

        if not irsb.statements:
            # Get an IRSB with statements
            irsb = self.project.factory.block(irsb.addr, size=irsb.size, opt_level=1, cross_insn_opt=False).vex

        # the lui/daddu/daddiu sequence may be interleaved with other prologue instructions, so scan the whole block
        gp_offset = self.project.arch.registers["gp"][0]
        insn_addr = irsb.addr
        last_gp_setting_insn_addr = None
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.IMark):
                insn_ctr += 1
                insn_addr = stmt.addr
            elif isinstance(stmt, pyvex.IRStmt.Put) and stmt.offset == gp_offset:
                last_gp_setting_insn_id = insn_ctr
                last_gp_setting_insn_addr = insn_addr

        if last_gp_setting_insn_id is None or last_gp_setting_insn_addr is None:
            return None
        # a block that ends right after lui only yields the upper half of $gp
        if self.project.arch.bits == 32:
            # capstone decodes opcode 0x0f as lui only when rs is 0
            word = self.project.loader.memory.unpack_word(last_gp_setting_insn_addr, size=4)
            if word & 0xFFE0_0000 == 0x3C00_0000:
                return None
            decided, gp_value = self._mips_gp_from_statements(irsb, last_gp_setting_insn_id, insn_ctr, func_addr)
            if decided:
                return gp_value
        else:
            insns = self.project.factory.block(last_gp_setting_insn_addr, size=4).capstone.insns
            if insns and insns[0].mnemonic == "lui":
                return None

        # Prudently search for $gp values
        state = self.project.factory.blank_state(
            addr=addr,
            mode="fastpath",
            remove_options=o.refs,
            add_options={
                o.NO_CROSS_INSN_OPT,
                o.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
                o.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
            },
        )
        state.regs._t9 = func_addr
        state.regs._gp = 0xFFFFFFFF
        try:
            succ = self.project.factory.successors(state, num_inst=last_gp_setting_insn_id + 1)
        except SimIRSBNoDecodeError:
            # if last_gp_setting_insn_id is the last instruction, a SimIRSBNoDecodeError will be raised since
            # there is no instruction left in the current block
            return None

        if not succ.flat_successors:
            return None

        state = succ.flat_successors[0]
        gp = state.regs._gp
        if not gp.symbolic and state.solver.is_false(gp == 0xFFFFFFFF):
            return gp.concrete_value
        return None

    def _mips_gp_from_statements(
        self, irsb: pyvex.IRSB, last_gp_insn: int, insn_count: int, func_addr: int
    ) -> tuple[bool, int | None]:
        """
        Run instructions 1..last_gp_insn+1 of a MIPS32 block over $gp = 0xffffffff and $t9 = func_addr, like the
        symbolic stepping in _mips_determine_function_gp. Returns (False, None) when only symbolic stepping can
        decide.
        """
        # instruction last_gp_insn+1 must exist and must not be a branch whose delay slot would run with it
        if insn_count < last_gp_insn + 3:
            return False, None
        arch = self.project.arch
        gp_offset = arch.registers["gp"][0]
        t9_offset = arch.registers["t9"][0]
        regs: dict[int, int | None] = {gp_offset: 0xFFFF_FFFF, t9_offset: func_addr}
        tmps: dict[int, int | None] = {}

        def ev(e: pyvex.IRExpr) -> int | None:
            if isinstance(e, pyvex.IRExpr.Const):
                return e.con.value
            if isinstance(e, pyvex.IRExpr.RdTmp):
                return tmps.get(e.tmp)
            if isinstance(e, pyvex.IRExpr.Get):
                return regs.get(e.offset) if e.ty == "Ity_I32" else None
            if isinstance(e, pyvex.IRExpr.Binop) and e.op == "Iop_Add32":
                a = ev(e.args[0])
                b = ev(e.args[1])
                return None if a is None or b is None else (a + b) & 0xFFFF_FFFF
            return None

        insn_ctr = 0
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.IMark):
                insn_ctr += 1
                if insn_ctr > last_gp_insn + 1:
                    break
            elif isinstance(stmt, pyvex.IRStmt.WrTmp):
                tmps[stmt.tmp] = ev(stmt.data)
            elif isinstance(stmt, pyvex.IRStmt.Put):
                if stmt.offset in regs:
                    regs[stmt.offset] = ev(stmt.data)
            elif not isinstance(stmt, (pyvex.IRStmt.NoOp, pyvex.IRStmt.AbiHint)):
                return False, None
        gp = regs[gp_offset]
        if gp is None:
            return False, None
        return True, (None if gp == 0xFFFF_FFFF else gp)

    def _find_thunks(self):
        if self.project.arch.name not in self.SPECIAL_THUNKS:
            return {}
        result = {}
        for code, meaning in self.SPECIAL_THUNKS[self.project.arch.name].items():
            for addr in self.project.loader.memory.find(code):
                if self._addr_in_exec_memory_regions(addr):
                    result[addr] = meaning

        return result

    def _is_go_binary(self) -> bool:
        # LanguageDetector is the authority, but it costs seconds on binaries with large symbol
        # tables, so only consult it once a cheap marker suggests Go.
        return has_go_hint(self.project) and "go" in self.project.languages()

    def _apply_go_noreturn_funcs(self, create: bool = False) -> None:
        """
        Apply the returning status of the identified Go runtime functions, and tag the stack-growth stubs.

        This runs twice: once before recovery starts, so the verdicts steer it, and once after
        make_functions() has rebuilt the function manager from scratch. The second pass also picks up
        jump thunks that inherited the marker from a Go non-returning function.
        """
        if not (self._go_noreturn_funcs or self._go_resuming_funcs or self._go_stack_growth_funcs):
            return

        verdicts = dict(self._go_noreturn_funcs)
        for addr in self.kb.functions.get_key_func_addrs("go_noreturn"):
            verdicts.setdefault(addr, "jump thunk to a non-returning Go runtime function")

        for addr, evidence in verdicts.items():
            func = self._go_runtime_function(addr, create)
            if func is None:
                continue
            func.returning = False
            func.info["is_go_noreturn"] = True
            func.info["go_noreturn_evidence"] = evidence
            self.kb.functions.add_key_func_addr("go_noreturn", addr)

        for addr, evidence in self._go_resuming_funcs.items():
            func = self._go_runtime_function(addr, create)
            if func is None:
                continue
            # the body never executes a ret (and looks non-returning), but gogo resumes the caller after the call
            func.returning = True
            func.info["is_go_resuming"] = True
            func.info["go_resuming_evidence"] = evidence

        for addr in self._go_stack_growth_funcs:
            func = self._go_runtime_function(addr, create)
            if func is None:
                continue
            func.info["is_go_stack_growth"] = True
            self.kb.functions.add_key_func_addr("go_stack_growth", addr)

    def _function_tail_end(self, function, end: int) -> int:
        # Go: the stack-growth trampoline (call morestack; reload the arguments; jmp entry) is appended after the body
        if not self._go_stack_growth_funcs:
            return end
        tail_end = end
        for callsite in function.get_call_sites():
            if function.get_call_target(callsite) not in self._go_stack_growth_funcs:
                continue
            for addr in (callsite, function.get_call_return(callsite)):
                if addr is None or addr not in function.block_addrs_set:
                    continue
                node = self.model.get_any_node(addr)
                if node is not None and node.addr + node.size > tail_end:
                    tail_end = node.addr + node.size
        return tail_end

    def _go_runtime_function(self, addr: int, create: bool) -> Function | None:
        if not self._inside_regions(addr):
            return None
        if create:
            func = self.kb.functions.function(addr, create=True)
        elif self.kb.functions.contains_addr(addr):
            func = self.kb.functions.get_by_addr(addr)
        else:
            return None
        if func is None or func.is_simprocedure:
            return None
        return func

    def _x86_gcc_pie_find_pc_register_adjustment(self, addr: int, reg_offset: int) -> int | None:
        """
        Match against a single instruction that adds or subtracts a constant from a specified register.

        :param addr:        Address of the instruction.
        :param reg_offset:  Offset of the PC-storing register.
        :return:            The adjustment, or None if matching fails.
        """

        try:
            lifted_block = self._lift(addr, num_inst=1)
        except SimTranslationError:
            return None
        # Expected:
        #
        # IRSB {
        #    t0:Ity_I32 t1:Ity_I32 t2:Ity_I32 t3:Ity_I32
        #
        #    00 | ------ IMark(0x405b1d, 6, 0) ------
        #    01 | t2 = GET:I32(ebx)
        #    02 | t0 = Add32(t2,0x000043bf)
        #    03 | PUT(cc_op) = 0x00000003
        #    04 | PUT(cc_dep1) = t2
        #    05 | PUT(cc_dep2) = 0x000043bf
        #    06 | PUT(cc_ndep) = 0x00000000
        #    07 | PUT(ebx) = t0
        #    NEXT: PUT(eip) = 0x00405b23; Ijk_Boring
        # }
        if len(lifted_block.vex.statements) > 4:
            stmt1 = lifted_block.vex.statements[1]
            stmt2 = lifted_block.vex.statements[2]
            stmt_last = lifted_block.vex.statements[-1]
            if (
                isinstance(stmt1, pyvex.IRStmt.WrTmp)
                and isinstance(stmt1.data, pyvex.IRExpr.Get)
                and stmt1.data.offset == reg_offset
                and stmt1.data.result_size(lifted_block.vex.tyenv) == 32
            ):
                tmp_0 = stmt1.tmp
                if (
                    isinstance(stmt2, pyvex.IRStmt.WrTmp)
                    and isinstance(stmt2.data, pyvex.IRExpr.Binop)
                    and stmt2.data.op == "Iop_Add32"
                    and isinstance(stmt2.data.args[0], pyvex.IRExpr.RdTmp)
                    and stmt2.data.args[0].tmp == tmp_0
                    and isinstance(stmt2.data.args[1], pyvex.IRExpr.Const)
                ):
                    tmp_1 = stmt2.tmp
                    if (
                        isinstance(stmt_last, pyvex.IRStmt.Put)
                        and stmt_last.offset == reg_offset
                        and isinstance(stmt_last.data, pyvex.IRExpr.RdTmp)
                        and stmt_last.data.tmp == tmp_1
                    ):
                        # found it!
                        return stmt2.data.args[1].con.value
        return None

    def _is_call_returning(self, callsite_cfgnode: CFGNode, callee_func_addr: int) -> bool | None:
        """
        Determine if a function call is returning or not, with a special care for DYNAMIC_RET functions.

        :param callsite_cfgnode:    The CFG node at the call site.
        :param callee_func_addr:    Address of the function to be called.
        :return:                    True if the call must return, False if the call never returns, or None if it cannot
                                    be determined at this moment.
        """

        if self.kb.functions.contains_addr(callee_func_addr):
            callee_func = self.kb.functions.get_by_addr(callee_func_addr)
        else:
            callee_func = None
        if callee_func is not None:
            if callee_func.returning is False:
                return False

            if callee_func.is_plt:
                # get the SimProcedure (if there is one)
                edges = list(callee_func.transition_graph.edges())
                if len(edges) == 1:
                    target_func = edges[0][1]
                    if isinstance(target_func, (HookNode, FuncNode)) and self.project.is_hooked(target_func.addr):
                        hooker = self.project.hooked_by(target_func.addr)
                        assert hooker is not None
                        if hooker.DYNAMIC_RET:
                            return self._is_call_returning(callsite_cfgnode, target_func.addr)

        if self.project.is_hooked(callee_func_addr):
            hooker = self.project.hooked_by(callee_func_addr)
            if hooker is not None and hooker.DYNAMIC_RET:
                parent_nodes = list(self.graph.predecessors(callsite_cfgnode))
                parent_node = parent_nodes[0] if parent_nodes else None
                blocks_ahead = []
                if parent_node is not None:
                    blocks_ahead.append(self._lift(parent_node.addr).vex)
                blocks_ahead.append(self._lift(callsite_cfgnode.addr).vex)
                hooker.project = self.project
                hooker.arch = self.project.arch
                return hooker.dynamic_returns(blocks_ahead)

        if callee_func is not None:
            return callee_func.returning
        return None

    def _lift(self, addr, *args, opt_level=1, cross_insn_opt=False, **kwargs):  # pylint:disable=arguments-differ
        kwargs["extra_stop_points"] = self._known_thunk_addrs
        return super()._lift(addr, *args, opt_level=opt_level, cross_insn_opt=cross_insn_opt, **kwargs)

    #
    # Public methods
    #

    def copy(self):
        n = CFGFast.__new__(CFGFast)

        for attr, value in self.__dict__.items():
            if attr.startswith("__") and attr.endswith("__"):
                continue
            setattr(n, attr, value)

        n._exec_mem_regions = self._exec_mem_regions[::]
        n._seg_list = self._seg_list.copy()
        n._function_addresses_from_symbols = self._function_addresses_from_symbols.copy()
        n._function_prologue_addrs = self._function_prologue_addrs.copy()
        n._eh_frame_boundary_addrs = self._eh_frame_boundary_addrs.copy()
        n._eh_frame_boundary_addrs_sorted = self._eh_frame_boundary_addrs_sorted[::]

        n._model = self._model.copy()

        return n

    def output(self):
        return f"{self._graph.edges(data=True)}"


AnalysesHub.register_default("CFGFast", CFGFast)
