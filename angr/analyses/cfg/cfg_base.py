# pylint:disable=line-too-long,multiple-statements
from __future__ import annotations

import json
import logging
from collections import defaultdict
from collections.abc import Callable, Iterator, Sequence
from typing import TYPE_CHECKING, Any, Literal, overload

import archinfo
import networkx
import pyvex
from archinfo.arch_arm import get_real_address_if_arm, is_arm_arch
from archinfo.arch_soot import SootAddressDescriptor, SootMethodDescriptor
from cle import (
    ELF,
    PE,
    XBE,
    Blob,
    Coff,
    ExternObject,
    FunctionHintSource,
    Hex,
    KernelObject,
    MachO,
    PEStubs,
    SRec,
    TLSObject,
)
from cle.backends import NamedRegion
from sortedcontainers import SortedDict

from angr.analyses.analysis import Analysis
from angr.analyses.stack_pointer_tracker import StackPointerTracker
from angr.codenode import BlockNode, FuncNode, HookNode
from angr.engines.vex.lifter import VEX_IRSB_MAX_INST, VEX_IRSB_MAX_SIZE
from angr.errors import (
    AngrCFGError,
    AngrUnsupportedSyscallError,
    SimEngineError,
    SimError,
    SimIRSBError,
    SimMemoryError,
    SimTranslationError,
)
from angr.knowledge_plugins.cfg import CFGENode, CFGModel, CFGNode, IndirectJump  # pylint:disable=unused-import
from angr.knowledge_plugins.cfg.spilling_cfg import block_key_to_addr, block_key_to_size, get_block_key
from angr.knowledge_plugins.functions.function import Function, FunctionRecord
from angr.knowledge_plugins.functions.function_manager import FunctionManager
from angr.knowledge_plugins.functions.recovery import RecoveryFunctionManager
from angr.knowledge_plugins.functions.soot_function import SootFunction
from angr.procedures.procedure_dict import SIM_PROCEDURES
from angr.protos import function_pb2
from angr.rustylib.cfg.funcs import FunctionsBuilder
from angr.rustylib.cfg.post import release_freed_heap  # pylint:disable=import-error,no-name-in-module
from angr.rustylib.function_core import FunctionIndex  # pylint:disable=import-error,no-name-in-module
from angr.rustylib.function_graph import (  # pylint:disable=import-error,no-name-in-module
    EdgeKind,
    FunctionGraph,
    NodeKind,
    SiteKind,
)
from angr.utils.constants import DEFAULT_STATEMENT
from angr.utils.orderedset import OrderedSet
from angr.utils.vex import block_branch_ins_addr, block_ends_with_branch, block_is_single_instruction

from .indirect_jump_resolvers.default_resolvers import default_indirect_jump_resolvers
from .indirect_jump_resolvers.mips_elf_fast import MipsElfFastResolver

if TYPE_CHECKING:
    from angr.codenode import CodeNode
    from angr.knowledge_plugins.cfg.spilling_cfg import SpillingCFG
    from angr.knowledge_plugins.cfg.types import K
    from angr.rustylib.ijr import FcpService, ResolverChain
    from angr.rustylib.vexlift import LiftSummary
    from angr.sim_state import SimState

    AddressType = int | SootAddressDescriptor
    MethodType = int | SootMethodDescriptor
    BlockAddrToFuncAddr = dict[Any, Any] | FunctionsBuilder


l = logging.getLogger(name=__name__)


class _NodeIdentity:
    """
    The address, the size and the SimProcedure name of a CFGNode. It hashes and compares like the CFGNode, so a set of
    node identities has the iteration order of the same set of CFGNodes.
    """

    __slots__ = ("_hash", "addr", "simprocedure_name", "size")

    def __init__(self, addr: int, size: int, simprocedure_name: str | None):
        self.addr = addr
        self.size = size
        self.simprocedure_name = simprocedure_name
        self._hash = hash((addr, simprocedure_name))

    @classmethod
    def of(cls, node: CFGNode) -> _NodeIdentity:
        return cls(node.addr, get_block_key(node)[1], node.simprocedure_name)

    @property
    def key(self) -> tuple[int, int]:
        return self.addr, self.size

    def __hash__(self):
        return self._hash

    def __eq__(self, other):
        if type(other) is not _NodeIdentity:
            return False
        return self.addr == other.addr and self.size == other.size and self.simprocedure_name == other.simprocedure_name


class CFGBase(Analysis):
    """
    The base class for control flow graphs.
    """

    if TYPE_CHECKING:
        # provided by ForwardAnalysis, which every concrete CFG analysis also derives from

        @property
        def should_abort(self) -> bool: ...

    tag: str = None  # type:ignore
    addr_type: Literal["int", "block_id", "soot"] = None  # type: ignore
    _cle_pseudo_objects = (ExternObject, KernelObject, TLSObject)

    def __init__(
        self,
        sort,
        context_sensitivity_level,
        normalize=False,
        binary=None,
        objects=None,
        regions=None,
        exclude_sparse_regions=True,
        skip_specific_regions=True,
        force_segment=False,
        base_state=None,
        resolve_indirect_jumps=True,
        indirect_jump_resolvers=None,
        indirect_jump_target_limit=100000,
        detect_tail_calls=False,
        low_priority=False,
        skip_unmapped_addrs=True,
        sp_tracking_track_memory=True,
        model=None,
    ):
        """
        :param str sort:                            'fast' or 'emulated'.
        :param int context_sensitivity_level:       The level of context-sensitivity of this CFG (see documentation for
                                                    further details). It ranges from 0 to infinity.
        :param bool normalize:                      Whether the CFG as well as all Function graphs should be normalized.
        :param cle.backends.Backend binary:         The binary to recover CFG on. By default, the main binary is used.
        :param objects:                             A list of objects to recover the CFG on. By default, it will recover
                                                    the CFG of all loaded objects.
        :param iterable regions:                    A list of tuples in the form of (start address, end address)
                                                    describing memory regions that the CFG should cover.
        :param bool force_segment:                  Force CFGFast to rely on binary segments instead of sections.
        :param angr.SimState base_state:            A state to use as a backer for all memory loads.
        :param bool resolve_indirect_jumps:         Whether to try to resolve indirect jumps.
                                                    This is necessary to resolve jump targets from jump tables, etc.
        :param list indirect_jump_resolvers:        A custom list of indirect jump resolvers.
                                                    If this list is None or empty, default indirect jump resolvers
                                                    specific to this architecture and binary types will be loaded.
        :param int indirect_jump_target_limit:      Maximum indirect jump targets to be recovered.
        :param skip_unmapped_addrs:                 Ignore all branches into unmapped regions. True by default. You may
                                                    want to set it to False if you are analyzing manually patched
                                                    binaries or malware samples.
        :param bool detect_tail_calls:              Aggressive tail-call optimization detection. This option is only
                                                    respected in make_functions().
        :param bool sp_tracking_track_memory:       Whether or not to track memory writes if tracking the stack pointer.
                                                    This increases the accuracy of stack pointer tracking,
                                                    especially for architectures without a base pointer.
                                                    Only used if detect_tail_calls is enabled.
        :param None or CFGModel model:              The CFGModel instance to write to. A new CFGModel instance will be
                                                    created and registered with the knowledge base if `model` is None.

        :return: None
        """

        self.sort = sort
        self._context_sensitivity_level = context_sensitivity_level

        # Sanity checks
        if context_sensitivity_level < 0:
            raise ValueError(f"Unsupported context sensitivity level {context_sensitivity_level}")

        self._binary = binary if binary is not None else self.project.loader.main_object
        if self._binary.is_outer:
            # this is an "outer" object (e.g., an archive); we switch to the inner object automatically
            if not self._binary.child_objects:
                raise ValueError(f"{self._binary} is an outer object without any child object.")
            if len(self._binary.child_objects) > 1:
                l.warning(
                    "%r has multiple child objects; CFG recovery will be performed on the first child object %r "
                    "by default.",
                    self._binary,
                    self._binary.child_objects[0],
                )
            self._binary = self._binary.child_objects[0]
        self._force_segment = force_segment
        self._base_state = base_state
        self._detect_tail_calls = detect_tail_calls
        self._low_priority = low_priority
        self._skip_unmapped_addrs = skip_unmapped_addrs

        # Initialization
        self._edge_map = None
        self._loop_back_edges = []
        self._overlapped_loop_headers = None
        self._thumb_addrs = set()
        self._tail_calls = set()

        # Store all the functions analyzed before the set is cleared
        # Used for performance optimization
        self._updated_nonreturning_functions: set[int | SootMethodDescriptor] | None = None

        self._normalize = normalize
        # functions that the Rust make_functions path created already normalized
        self._prenormalized_func_addrs: set[int] = set()

        # Flag, whether to track memory writes in stack pointer tracking
        self._sp_tracking_track_memory = sp_tracking_track_memory

        # IndirectJump object that describe all indirect exits found in the binary
        # stores as a map between addresses and IndirectJump objects
        self.indirect_jumps: dict[int, IndirectJump] = {}
        # insertion-ordered; IndirectJump hashes by identity, so a set would order by memory layout
        self._indirect_jumps_to_resolve: dict[IndirectJump, None] = {}
        # indirect jumps whose resolution was postponed because the data references that bound an unbounded jump
        # table were not collected yet. only used when _defer_unbounded_jumptables is enabled (CFGFast).
        self._deferred_indirect_jumps: set[IndirectJump] = set()
        self._defer_unbounded_jumptables = False
        self._unbounded_jumptable_final_pass = False

        # Indirect jump resolvers
        self._indirect_jump_target_limit = indirect_jump_target_limit
        self._resolve_indirect_jumps = resolve_indirect_jumps
        self.timeless_indirect_jump_resolvers = []
        self.indirect_jump_resolvers = []
        # the Rust resolver chain (angr.rustylib.ijr) that dispatches both lists during a CFGFast run, and the Rust
        # FCP that ConstantValueManager uses
        self._ijr_chain: ResolverChain | None = None
        self._ijr_fcp: FcpService | None = None
        if not indirect_jump_resolvers:
            indirect_jump_resolvers = default_indirect_jump_resolvers(self._binary, self.project)
        if self._resolve_indirect_jumps and indirect_jump_resolvers:
            # split them into different groups for the sake of speed
            for ijr in indirect_jump_resolvers:
                if ijr.timeless:
                    self.timeless_indirect_jump_resolvers.append(ijr)
                else:
                    self.indirect_jump_resolvers.append(ijr)

        l.info(
            "Loaded %d indirect jump resolvers (%d timeless, %d generic).",
            len(self.timeless_indirect_jump_resolvers) + len(self.indirect_jump_resolvers),
            len(self.timeless_indirect_jump_resolvers),
            len(self.indirect_jump_resolvers),
        )

        # Get all executable memory regions
        if not objects:
            objects = self.project.loader.all_objects
        self._exec_mem_regions = self._executable_memory_regions(objects=objects, force_segment=self._force_segment)
        self._exec_mem_region_size = sum((end - start) for start, end in self._exec_mem_regions)

        # initialize UnresolvableJumpTarget and UnresolvableCallTarget SimProcedure
        # but we do not want to hook the same symbol multiple times
        ut_jump_addr = self.project.loader.extern_object.get_pseudo_addr("UnresolvableJumpTarget")
        if not self.project.is_hooked(ut_jump_addr):
            self.project.hook(ut_jump_addr, SIM_PROCEDURES["stubs"]["UnresolvableJumpTarget"]())
        self._unresolvable_jump_target_addr = ut_jump_addr
        ut_call_addr = self.project.loader.extern_object.get_pseudo_addr("UnresolvableCallTarget")
        if not self.project.is_hooked(ut_call_addr):
            self.project.hook(ut_call_addr, SIM_PROCEDURES["stubs"]["UnresolvableCallTarget"]())
        self._unresolvable_call_target_addr = ut_call_addr
        # A dict of node addresses -> the jump targets that each node had before it took the jump tables of other blocks
        self._own_jump_targets: dict[int, set[int]] = {}

        # partially and fully analyzed functions
        # this is implemented as a state machine: jobs (CFGJob instances) of each function are put into
        # _jobs_to_analyze_per_function, which essentially makes the keys of this dict being all partially analyzed
        # functions so far. And then when a function does not have any more job to analyze in the future, it will be
        # put in to _completed_functions.

        # a dict of mapping between function addresses and sets of jobs (include both future jobs and pending jobs)
        # a set is used to speed up the job removal procedure
        self._jobs_to_analyze_per_function: defaultdict[int | SootMethodDescriptor, set] = defaultdict(set)
        # functions whose job set is currently empty.
        # incrementally updated.
        self._functions_without_jobs: dict[int | SootMethodDescriptor, None] = {}
        # addresses of functions that have been completely recovered (i.e. all of its blocks are identified) so far
        self._completed_functions = set()

        # TODO: A segment tree to speed up CFG node lookups
        self._node_lookup_index = None
        self._node_lookup_index_warned = False

        self._function_addresses_from_symbols = self._load_func_addrs_from_symbols()
        self._function_addresses_from_eh_frame = self._load_func_addrs_from_eh_frame()
        self._function_addr_and_names_from_hints = self._load_func_addr_and_names_from_hints()

        # Cache if an object has executable sections or not
        self._object_to_executable_sections = {}
        # Cache if an object has executable segments or not
        self._object_to_executable_segments = {}

        # record addresses of memory data objects that are newly added during CFG recovery.
        self._new_memory_data_addrs: set[int] = set()

        if model is not None:
            self._model = model
        else:
            self._model: CFGModel = self.kb.cfgs.new_model(self.tag, self.addr_type)

        # necessary warnings
        regions_not_specified = regions is None and binary is None and not objects
        if regions_not_specified and self.project.loader._auto_load_libs and len(self.project.loader.all_objects) > 3:
            l.warning(
                '"auto_load_libs" is enabled. With libraries loaded in project, CFG will cover libraries, '
                "which may take significantly more time than expected. You may reload the binary with "
                '"auto_load_libs" disabled, or specify "regions" to limit the scope of CFG recovery.'
            )

        regions_derived_from_objects = regions is None
        if regions is None:
            regions = self._exec_mem_regions
            if not self._skip_unmapped_addrs and not regions:
                # fall back to using min and max addresses of all objects
                regions = [(obj.min_addr, obj.max_addr) for obj in objects]

        for start, end in regions:
            if end < start:
                raise AngrCFGError("Invalid region bounds (end precedes start)")

        # Block factory returns patched state by default, so ensure we are also analyzing the patched state
        if self._base_state is None and self.project.kb.patches.values():
            self._base_state = self.project.kb.patches.patched_entry_state

        if exclude_sparse_regions:
            regions = [r for r in regions if not self._is_region_extremely_sparse(*r, base_state=self._base_state)]

        if skip_specific_regions:
            if base_state is not None:
                l.warning("You specified both base_state and skip_specific_regions. They may conflict with each other.")
            regions = [r for r in regions if not self._should_skip_region(r[0])]

        self._regions_size = sum((end - start) for start, end in regions) if regions else 0
        self._regions: SortedDict = SortedDict(regions)

        l.debug("CFG recovery covers %d regions:", len(self._regions))
        for start, end in self._regions.items():
            l.debug("... %#x - %#x", start, end)

        if regions_derived_from_objects and not self._regions_size:
            l.warning(
                "CFG recovery has nothing to scan: the regions to analyze cover 0 bytes. If %s does contain code, "
                'pass the address ranges that hold it in "regions", or set "force_segment" to derive regions from '
                "segments instead of sections.",
                self._binary,
            )

    def __contains__(self, cfg_node):
        return cfg_node in self.graph

    #
    # Properties
    #

    @property
    def _nodes(self):
        return self._model._nodes

    @property
    def model(self) -> CFGModel:
        """
        Get the CFGModel instance.
        :return:    The CFGModel instance that this analysis currently uses.
        """
        return self._model

    @property
    def normalized(self):
        return self._model.normalized

    @normalized.setter
    def normalized(self, v):
        self._model.normalized = v

    @property
    def context_sensitivity_level(self):
        return self._context_sensitivity_level

    @property
    def functions(self):
        """
        A reference to the FunctionManager in the current knowledge base.

        :return: FunctionManager with all functions
        :rtype: angr.knowledge_plugins.FunctionManager
        """
        return self.kb.functions

    @property
    def regions(self) -> list[tuple[int, int]]:
        """
        The memory regions that this analysis covers. An empty list means it had nothing to scan.

        :return: A sorted list of (start address, end address) tuples.
        """
        return list(self._regions.items())

    #
    # Methods
    #

    def _initialize_cfg(self):
        """
        Re-create the DiGraph
        """

        self._jobs_to_analyze_per_function = defaultdict(set)
        self._functions_without_jobs = {}
        self._completed_functions = set()

    def _function_completed(self, func_addr: int):
        pass

    def _post_analysis(self):
        if self._normalize:
            if not self.normalized:
                self.normalize()

            # Call normalize() on each function
            prenormalized = self._prenormalized_func_addrs
            for f_addr in self.kb.functions:
                if f_addr in prenormalized or self.project.is_hooked(f_addr):
                    continue
                self.kb.functions[f_addr].normalize()

        # drop all propagation results that start with "cfg_intermediate"
        self.kb.propagations.discard_by_prefix("cfg_intermediate")
        # drop the propagation results that ConstantResolver cached for functions that were never completed
        self.kb.propagations.discard_by_prefix("FCP")

    def make_copy(self, copy_to):
        """
        Copy self attributes to the new object.

        :param CFGBase copy_to: The target to copy to.
        :return: None
        """

        for attr, value in self.__dict__.items():
            if attr.startswith("__") and attr.endswith("__"):
                continue
            setattr(copy_to, attr, value)

    # pylint: disable=no-self-use
    def copy(self):
        raise NotImplementedError

    def output(self):
        raise NotImplementedError

    def generate_index(self):
        """
        Generate an index of all nodes in the graph in order to speed up get_any_node() with anyaddr=True.

        :return: None
        """

        raise NotImplementedError("I'm too lazy to implement it right now")

    def get_loop_back_edges(self):
        return self._loop_back_edges

    @property
    def graph(self) -> SpillingCFG:
        raise NotImplementedError

    def remove_edge(self, block_from, block_to):
        if self.graph is None:
            raise TypeError("self.graph does not exist.")

        if block_from not in self.graph:
            raise ValueError(f"{block_from!r} is not in CFG.")

        if block_to not in self.graph:
            raise ValueError(f"{block_to!r} is not in CFG.")

        if block_to not in self.graph[block_from]:
            raise ValueError(f"Edge {block_from!r}->{block_to!r} does not exist.")

        self.graph.remove_edge(block_from, block_to)

    def _merge_cfgnodes(self, cfgnode_0, cfgnode_1):
        """
        Merge two adjacent CFGNodes into one.

        :param CFGNode cfgnode_0:   The first CFGNode.
        :param CFGNode cfgnode_1:   The second CFGNode.
        :return:                    None
        """

        assert cfgnode_0.addr + cfgnode_0.size == cfgnode_1.addr
        new_node = cfgnode_0.merge(cfgnode_1)

        # Update the graph accordingly
        in_edges = list(self.graph.in_edges(cfgnode_0, data=True))
        out_edges = list(self.graph.out_edges(cfgnode_1, data=True))

        self._model.remove_node(cfgnode_1.block_id, cfgnode_1)
        self._model.remove_node(cfgnode_0.block_id, cfgnode_0)

        self.graph.remove_node(cfgnode_0)
        self.graph.remove_node(cfgnode_1)

        self.graph.add_node(new_node)
        for src, _, data in in_edges:
            self.graph.add_edge(src, new_node, **data)
        for _, dst, data in out_edges:
            self.graph.add_edge(new_node, dst, **data)

        # Put the new node into node dicts
        self._model.add_node(new_node.block_id, new_node)

    def _to_snippet(
        self, cfg_node: CFGNode | None = None, addr=None, size=None, thumb=False, jumpkind=None, base_state=None
    ):
        """
        Convert a CFGNode instance to a CodeNode object.

        :param angr.analyses.CFGNode cfg_node: The CFGNode instance.
        :param int addr: Address of the node. Only used when `cfg_node` is None.
        :param bool thumb: Whether this is in THUMB mode or not. Only used for ARM code and when `cfg_node` is None.
        :param str or None jumpkind: Jumpkind of this node.
        :param SimState or None base_state: The state where BlockNode should be created from.
        :return: A converted CodeNode instance.
        :rtype: CodeNode
        """

        if cfg_node is not None:
            addr = cfg_node.addr
            size = cfg_node.size
            thumb = cfg_node.thumb

        if addr is None:
            raise ValueError("_to_snippet(): Either cfg_node or addr must be provided.")

        if self.project.is_hooked(addr) and jumpkind != "Ijk_NoHook":
            hooker = self.project._sim_procedures[addr]
            size = hooker.kwargs.get("length", 0)
            return HookNode(addr, size, hooker)

        if cfg_node is not None and not cfg_node.is_simprocedure and not cfg_node.is_syscall:
            return BlockNode(addr, size, thumb=thumb)
        # fall back to using the factory to create a snippet
        return self.project.factory.snippet(addr, size=size, jumpkind=jumpkind, thumb=thumb, backup_state=base_state)

    def _node_key_to_snippet(self, node_key: K, jumpkind: str | None = None, base_state=None) -> BlockNode:
        addr = block_key_to_addr(node_key)
        size = block_key_to_size(node_key)
        thumb = is_arm_arch(self.project.arch) and addr % 2 == 1
        return self._to_snippet(addr=addr, size=size, thumb=thumb, jumpkind=jumpkind, base_state=base_state)

    def is_thumb_addr(self, addr):
        return addr in self._thumb_addrs

    def _arm_thumb_filter_jump_successors(self, irsb, successors, get_ins_addr, get_exit_stmt_idx, get_jumpkind):
        """
        Filter successors for THUMB mode basic blocks, and remove those successors that won't be taken normally.

        :param irsb:            The IRSB object.
        :param list successors: A list of successors.
        :param func get_ins_addr: A callable that returns the source instruction address for a successor.
        :param func get_exit_stmt_idx: A callable that returns the source statement ID for a successor.
        :param func get_jumpkind:      A callable that returns the jumpkind of a successor.
        :return: A new list of successors after filtering.
        :rtype: list
        """

        if not successors:
            return []

        if len(successors) == 1 and get_exit_stmt_idx(successors[0]) == DEFAULT_STATEMENT:
            # only have a default exit. no need to filter
            return successors

        if irsb.instruction_addresses and all(
            get_ins_addr(suc) == irsb.instruction_addresses[-1] for suc in successors
        ):
            # check if all exits are produced by the last instruction
            # only takes the following jump kinds: Boring, FakeRet, Call, Syscall, Ret
            allowed_jumpkinds = {"Ijk_Boring", "Ijk_FakeRet", "Ijk_Call", "Ijk_Ret"}
            successors = [
                suc
                for suc in successors
                if get_jumpkind(suc) in allowed_jumpkinds or get_jumpkind(suc).startswith("Ijk_Sys")
            ]
            if len(successors) == 1:
                return successors

        can_produce_exits = set()  # addresses of instructions that can produce exits
        bb = self._lift(irsb.addr, size=irsb.size, thumb=True)

        # step A: filter exits using capstone (since it's faster than re-lifting the entire block to VEX)
        THUMB_BRANCH_INSTRUCTIONS = {
            "beq",
            "bne",
            "bcs",
            "bhs",
            "bcc",
            "blo",
            "bmi",
            "bpl",
            "bvs",
            "bvc",
            "bhi",
            "bls",
            "bge",
            "blt",
            "bgt",
            "ble",
            "cbz",
            "cbnz",
        }
        for cs_insn in bb.capstone.insns:
            if cs_insn.mnemonic.split(".")[0] in THUMB_BRANCH_INSTRUCTIONS:
                can_produce_exits.add(cs_insn.address)

        if all(
            get_ins_addr(suc) in can_produce_exits or get_exit_stmt_idx(suc) == DEFAULT_STATEMENT for suc in successors
        ):
            # nothing will be filtered.
            return successors

        # step B: consider VEX statements
        it_counter = 0
        conc_temps = {}

        for stmt in bb.vex.statements:
            if stmt.tag == "Ist_IMark":
                if it_counter > 0:
                    it_counter -= 1
                    can_produce_exits.add(stmt.addr + stmt.delta)
            elif stmt.tag == "Ist_WrTmp":
                val = stmt.data
                if val.tag == "Iex_Const":
                    conc_temps[stmt.tmp] = val.con.value
            elif stmt.tag == "Ist_Put" and stmt.offset == self.project.arch.registers["itstate"][0]:
                val = stmt.data
                if val.tag == "Iex_RdTmp":
                    if val.tmp in conc_temps:
                        # We found an IT instruction!!
                        # Determine how many instructions are conditional
                        it_counter = 0
                        itstate = conc_temps[val.tmp]
                        while itstate != 0:
                            it_counter += 1
                            itstate >>= 8
                elif val.tag == "Iex_Const":
                    it_counter = 0
                    itstate = val.con.value
                    while itstate != 0:
                        it_counter += 1
                        itstate >>= 8

        if it_counter != 0:
            l.debug("Basic block ends before calculated IT block (%#x)", irsb.addr)

        return [
            suc
            for suc in successors
            if get_ins_addr(suc) in can_produce_exits or get_exit_stmt_idx(suc) == DEFAULT_STATEMENT
        ]

    def record_memory_data_addr(self, addr: int) -> None:
        """
        Record the address of a newly added memory data object.
        """
        self._new_memory_data_addrs.add(addr)

    def reset_memory_data_addrs(self) -> None:
        """
        Reset the set of addresses of newly added memory data objects.
        """
        self._new_memory_data_addrs = set()

    # Methods for determining scanning scope

    def _inside_regions(self, address: int | None) -> bool:
        """
        Check if the address is inside any existing region.

        :param int address: Address to check.
        :return:            True if the address is within one of the memory regions, False otherwise.
        """

        try:
            start_addr = next(self._regions.irange(maximum=address, reverse=True))
        except StopIteration:
            return False
        else:
            return address < self._regions[start_addr]

    def _is_region_extremely_sparse(self, start: int, end: int, base_state: SimState | None = None) -> bool:
        """
        Check whether the given memory region is extremely sparse, i.e., all bytes are the same value.

        :param start:      The beginning of the region.
        :param end:        The end of the region (exclusive).
        :param base_state: The base state (optional).
        :return:           True if the region is extremely sparse, False otherwise.
        """

        all_bytes = None

        if base_state is not None:
            all_bytes = base_state.memory.load(start, end - start)
            try:
                all_bytes = base_state.solver.eval(all_bytes, cast_to=bytes)
            except SimError:
                all_bytes = None

        size = end - start
        if size <= 16:
            # small regions are never considered sparse
            return False

        if all_bytes is None:
            # load from the binary
            all_bytes = self._fast_memory_load_bytes(start, size)

        if all_bytes is None:
            # failed to load bytes in this region. it might be because the region is not fully mapped (i.e., there are
            # holes). we assume this region is good for analysis.
            return False

        if len(all_bytes) < size:
            l.warning(
                "_is_region_extremely_sparse: The given region %#x-%#x is not a continuous memory region in the "
                "memory space. Only the first %d bytes (%#x-%#x) are processed.",
                start,
                end,
                len(all_bytes),
                start,
                start + len(all_bytes),
            )

        the_byte_value = None
        for b in all_bytes:
            if the_byte_value is None:
                the_byte_value = b
            else:
                if the_byte_value != b:
                    return False

        return True

    def _should_skip_region(self, region_start):
        """
        Some regions usually do not contain any executable code, but are still marked as executable. We should skip
        those regions by default.

        :param int region_start: Address of the beginning of the region.
        :return:                 True/False
        :rtype:                  bool
        """

        obj = self.project.loader.find_object_containing(region_start, membership_check=False)
        if obj is None:
            return False
        if isinstance(obj, PE):
            section = obj.find_section_containing(region_start)
            if section is None:
                return False
            if section.name == ".textbss":
                return True

        return False

    def _executable_memory_regions(self, objects=None, force_segment=False):
        """
        Get all executable memory regions from the binaries

        :param objects: A collection of binary objects to collect regions from. If None, regions from all project
                        binary objects are used.
        :param bool force_segment: Rely on binary segments instead of sections.
        :return: A sorted list of tuples (beginning_address, end_address)
        """

        binaries = self.project.loader.all_objects if objects is None else objects

        memory_regions = []
        examined_any_object = False

        for b in binaries:
            if not b.has_memory:
                continue
            examined_any_object = True

            if isinstance(b, ELF):
                # If we have sections, we get result from sections
                sections = []
                if not force_segment and b.sections:
                    # Get all executable sections
                    for section in b.sections:
                        if section.is_executable:
                            max_mapped_addr = section.min_addr + min(section.memsize, section.filesize)
                            tpl = (section.min_addr, max_mapped_addr)
                            sections.append(tpl)
                    memory_regions += sections

                segments = []
                # Get all executable segments
                for segment in b.segments:
                    if segment.is_executable:
                        max_mapped_addr = segment.min_addr + min(segment.memsize, segment.filesize)
                        tpl = (segment.min_addr, max_mapped_addr)
                        segments.append(tpl)
                if (not b.sections and segments) or force_segment:
                    # Use segments directly when force_segment is True or when the ELF has no section headers
                    # at all.
                    memory_regions += segments
                elif sections and segments:
                    # are there executable segments with no sections inside?
                    for segment in segments:
                        for section in sections:
                            if segment[0] <= section[0] < segment[1]:
                                break
                        else:
                            memory_regions.append(segment)

            elif isinstance(b, (Coff, PE)):
                for section in b.sections:
                    if section.is_executable:
                        max_mapped_addr = section.min_addr + min(section.memsize, section.filesize)
                        tpl = (section.min_addr, max_mapped_addr)
                        memory_regions.append(tpl)

            elif isinstance(b, XBE):
                # some XBE files will mark the data sections as executable
                for section in b.sections:
                    if (
                        section.is_executable
                        and not section.is_writable
                        and section.name not in {".data", ".rdata", ".rodata"}
                    ):
                        tpl = (section.min_addr, section.max_addr)
                        memory_regions.append(tpl)

            elif isinstance(b, MachO):
                if b.segments:
                    # Get all executable segments
                    for seg in b.segments:
                        if seg.is_executable:
                            # The whole of __TEXT is r-x, so this segment covers its constant pools and string
                            # literals as well as its code.
                            for section in seg.sections:
                                if section.is_executable:
                                    max_mapped_addr = section.min_addr + min(section.memsize, section.filesize)
                                    tpl = (section.min_addr, max_mapped_addr)
                                    memory_regions.append(tpl)

            elif isinstance(b, (Hex, SRec)):
                if b.regions:
                    for region_addr, region_size in b.regions:
                        memory_regions.append((region_addr, region_addr + region_size))

            elif isinstance(b, Blob):
                # a blob is entirely executable
                tpl = (b.min_addr, b.max_addr + 1)
                memory_regions.append(tpl)

            elif isinstance(b, NamedRegion):
                # NamedRegions have no content! Ignore
                pass

            elif isinstance(b, PEStubs):
                # no code here
                pass

            elif isinstance(b, self._cle_pseudo_objects):
                pass

            elif hasattr(b, "sections") and b.sections:
                sections = []
                # Get all executable sections
                for section in b.sections:
                    if section.is_executable:
                        max_mapped_addr = section.min_addr + min(section.memsize, section.filesize)
                        tpl = (section.min_addr, max_mapped_addr)
                        sections.append(tpl)
                memory_regions += sections

            elif hasattr(b, "segments") and b.segments:
                segments = []
                for segment in b.segments:
                    if segment.is_executable:
                        max_mapped_addr = segment.min_addr + min(segment.memsize, segment.filesize)
                        tpl = (segment.min_addr, max_mapped_addr)
                        segments.append(tpl)
                memory_regions += segments

            else:
                l.warning('Unsupported object format "%s". Treat it as an executable.', b.__class__.__name__)

                tpl = (b.min_addr, b.max_addr + 1)
                memory_regions.append(tpl)

        if not memory_regions and not examined_any_object:
            memory_regions = [(start, start + len(backer)) for start, backer in self.project.loader.memory.backers()]

        # A section or segment that maps no bytes, such as the empty .text of a data-only relocatable, is not a region.
        memory_regions = [(start, end) for start, end in memory_regions if end > start]

        return sorted(memory_regions, key=lambda x: x[0])

    def _addr_in_exec_memory_regions(self, addr):
        """
        Test if the address belongs to an executable memory region.

        :param int addr: The address to test
        :return: True if the address belongs to an exectubale memory region, False otherwise
        :rtype: bool
        """

        return any(start <= addr < end for start, end in self._exec_mem_regions)

    def _addrs_belong_to_same_section(self, addr_a, addr_b):
        """
        Test if two addresses belong to the same section.

        :param int addr_a:  The first address to test.
        :param int addr_b:  The second address to test.
        :return:            True if the two addresses belong to the same section or both of them do not belong to any
                            section, False otherwise.
        :rtype:             bool
        """

        obj = self.project.loader.find_object_containing(addr_a, membership_check=False)

        if obj is None:
            # test if addr_b also does not belong to any object
            obj_b = self.project.loader.find_object_containing(addr_b, membership_check=False)
            return obj_b is None

        src_section = obj.find_section_containing(addr_a)
        if src_section is None:
            # test if addr_b also does not belong to any section
            dst_section = obj.find_section_containing(addr_b)
            if dst_section is None:
                return self._addrs_belong_to_same_segment(addr_a, addr_b)
            return False

        return src_section.contains_addr(addr_b)

    def _addrs_belong_to_same_segment(self, addr_a, addr_b):
        """
        Test if two addresses belong to the same segment.

        :param int addr_a:  The first address to test.
        :param int addr_b:  The second address to test.
        :return:            True if the two addresses belong to the same segment or both of them do not belong to any
                            section, False otherwise.
        :rtype:             bool
        """

        obj = self.project.loader.find_object_containing(addr_a, membership_check=False)

        if obj is None:
            # test if addr_b also does not belong to any object
            obj_b = self.project.loader.find_object_containing(addr_b, membership_check=False)
            return obj_b is None

        src_segment = obj.find_segment_containing(addr_a)
        if src_segment is None:
            # test if addr_b also does not belong to any section
            dst_segment = obj.find_segment_containing(addr_b)
            return dst_segment is None

        return src_segment.contains_addr(addr_b)

    def _object_has_executable_sections(self, obj):
        """
        Check whether an object has at least one executable section.

        :param cle.Backend obj: The object to test.
        :return:                None
        """

        if obj in self._object_to_executable_sections:
            return self._object_to_executable_sections[obj]
        r = any(sec.is_executable for sec in obj.sections)
        self._object_to_executable_sections[obj] = r
        return r

    def _object_has_executable_segments(self, obj):
        """
        Check whether an object has at least one executable segment.

        :param cle.Backend obj: The object to test.
        :return:                None
        """

        if obj in self._object_to_executable_segments:
            return self._object_to_executable_segments[obj]
        r = any(seg.is_executable for seg in obj.segments)
        self._object_to_executable_segments[obj] = r
        return r

    def _addr_hooked_or_syscall(self, addr):
        """
        Check whether the address belongs to a hook or a syscall.

        :param int addr:    The address to check.
        :return:            True if the address is hooked or belongs to a syscall. False otherwise.
        :rtype:             bool
        """

        return self.project.is_hooked(addr) or self.project.simos.is_syscall_addr(addr)

    def _fast_memory_load_bytes(self, addr, length):
        """
        Perform a fast memory loading of some data.

        :param int addr: Address to read from.
        :param int length: Size of the string to load.
        :return:         A string or None if the address does not exist.
        :rtype:          bytes or None
        """

        try:
            return self.project.loader.memory.load(addr, length)
        except KeyError:
            return None

    def _fast_memory_load_pointer(self, addr, size=None) -> int | None:
        """
        Perform a fast memory loading of a pointer.

        :param int addr: Address to read from.
        :param int size: Size of the pointer. Default to machine-word size.
        :return:         A pointer or None if the address does not exist.
        :rtype:          int
        """

        try:
            return self.project.loader.memory.unpack_word(addr, size=size)
        except KeyError:
            return None

    def _load_func_addrs_from_symbols(self):
        """
        Get all possible function addresses that are specified by the symbols in the binary

        :return: A set of addresses that are probably functions
        :rtype:  set
        """

        return {sym.rebased_addr for sym in self._binary.symbols if sym.is_function}

    def _load_func_addrs_from_eh_frame(self):
        """
        Get possible function addresses from  .eh_frame.

        :return:    A set of addresses that are probably functions.
        :rtype:     set
        """

        addrs = set()
        if (isinstance(self._binary, ELF) and self._binary.has_dwarf_info) or isinstance(self._binary, PE):
            for function_hint in self._binary.function_hints:
                if function_hint.source == FunctionHintSource.EH_FRAME:
                    addrs.add(function_hint.addr)
        return addrs

    def _load_func_addr_and_names_from_hints(self) -> set[tuple[int, str | None]]:
        """
        Get possible function addresses from CLE's function hints.

        :return:    A set of tuples of addresses and function names that are probably functions.
        """

        addrs_and_names = set()
        for function_hint in self._binary.function_hints:
            if function_hint.source != FunctionHintSource.EH_FRAME:
                addrs_and_names.add((function_hint.addr, function_hint.name))
        return addrs_and_names

    #
    # Analyze function features
    #

    def _determine_function_returning(self, func, all_funcs_completed=False):
        """
        Determine if a function returns or not.

        A function does not return if
        a) it is a SimProcedure that has NO_RET being True,
        or
        b) it is completely recovered (i.e. every block of this function has been recovered, and no future block will
           be added to it), and it does not have a ret or any equivalent instruction.

        A function returns if any of its block contains a ret instruction or any equivalence.

        :param Function func:   The function to work on.
        :param bool all_funcs_completed:    Whether we treat all functions as completed functions or not.
        :return:                True if the function returns, False if the function does not return, or None if it is
                                not yet determinable with the information available at the moment.
        :rtype:                 bool or None
        """

        if not self._inside_regions(func.addr):
            # we don't have a full view of this function. assume it returns
            return True

        # If there is at least one return site, then this function is definitely returning
        if func.has_return:
            return True

        # Let's first see if it's a known SimProcedure that does not return
        if self.project.is_hooked(func.addr):
            procedure = self.project.hooked_by(func.addr)
        else:
            try:
                procedure = self.project.simos.syscall_from_addr(func.addr, allow_unsupported=False)
            except AngrUnsupportedSyscallError:
                procedure = None

        if procedure is not None and hasattr(procedure, "NO_RET"):
            return not procedure.NO_RET

        # did we finish analyzing this function?
        if not all_funcs_completed and func.addr not in self._completed_functions:
            return None

        if (func.local_block_count() if self._graph_backed(func) else len(func.block_addrs_set)) == 0:
            # there is no block inside this function
            # it might happen if the function has been incorrectly identified as part of another function
            # the error will be corrected during post-processing. In fact at this moment we cannot say anything
            # about whether this function returns or not. We always assume it returns.
            return True

        bail_out = False

        goout_sites = list(self._goout_site_successors(func))
        reached_nodes = self._nodes_reached_by_startpoint(func) if goout_sites else None

        # if this function has jump-out sites or ret-out sites, it returns as long as any of the target function
        # returns
        for goout_site, is_retout, goout_site_successors in goout_sites:
            if reached_nodes is not None:
                reached, undecided = reached_nodes
                if goout_site not in reached:
                    # This site is behind a call that is not known to return, so it does not prove that this function
                    # returns. We only ignore the site when all functions are completed and the call does not return.
                    if not all_funcs_completed or goout_site in undecided:
                        bail_out = True
                    continue

            known_successors = [
                succ for succ in goout_site_successors if succ[1] != self._unresolvable_jump_target_addr
            ]
            if len(known_successors) != len(goout_site_successors):
                # An unresolvable jump may lead to code that returns, so it never makes this function non-returning
                bail_out = True
            if not known_successors:
                # not sure where it jumps to. bail out
                bail_out = True
                continue

            # for ret-out sites, determine what function it calls
            if is_retout:
                # see whether the function being called returns or not
                func_successors = [addr for is_func, addr in known_successors if is_func]
                if func_successors and all(
                    self.functions.is_func_nonreturning(addr) or self.functions.is_func_returning_unknown(addr)
                    for addr in func_successors
                ):
                    # the returning of all possible function calls are undetermined, or they do not return
                    # ignore this site
                    continue

            if is_retout:
                goout_target = next((addr for is_func, addr in known_successors if not is_func), None)
            else:
                goout_target = known_successors[0][1]
            if goout_target is None:
                # there is no jumpout site, which is weird, but what can we do...
                continue
            if goout_target == func.addr:
                # A jump to the start of this function does not tell whether this function returns
                continue
            if not self.kb.functions.contains_addr(goout_target):
                # wait it does not jump to a function?
                bail_out = True
                continue

            target_func = self.kb.functions[goout_target]
            if target_func.returning is True:
                return True
            if target_func.returning is None:
                # the returning status of at least one of the target functions is not decided yet.
                bail_out = True

        if not bail_out and self._ends_with_unresolvable_call(func, all_funcs_completed):
            # The callee may return, so the call never makes this function non-returning
            return None

        if bail_out:
            # We cannot determine at this point. bail out
            return None

        # well this function does not return then
        return False

    @staticmethod
    def _graph_backed(func) -> bool:
        return not isinstance(func, SootFunction)

    def _ends_with_unresolvable_call(self, func, all_funcs_completed: bool) -> bool:
        """
        Test if a function has an unresolvable call without a return site. For example, pthread_exit in
        armhf/libc.so.6 calls a function pointer in the block at 0x49cb31.

        :param func:                The function to work on.
        :param all_funcs_completed: Whether we treat all functions as completed functions or not.
        :return:                    True if the function has such a call that its start point may reach. False otherwise.
        """
        if not self._graph_backed(func):
            return False
        graph = func._graph
        sites = {
            src
            for src, dst in graph.edges_of_kind(EdgeKind.CALL)
            if graph.node_addr(dst) == self._unresolvable_call_target_addr
        }
        sites = {
            site
            for site in sites
            if all(graph.edge_kind(site, dst) != EdgeKind.FAKE_RETURN for dst in graph.successors(site))
        }
        if not sites:
            return False
        reached_nodes = self._nodes_reached_by_startpoint(func)
        if reached_nodes is None or not all_funcs_completed:
            return True
        reached, undecided = reached_nodes
        return any(site in reached or site in undecided for site in sites)

    def _goout_site_successors(self, func) -> Iterator[tuple[CodeNode | int, bool, list[tuple[bool, int]]]]:
        """
        The jump-out sites, then the ret-out sites of a function, as (site, is ret-out, successors). Each successor is
        (is a FuncNode, address). Function graphs are read by node ID, so no CodeNode objects are created, and each site
        is a node ID.
        """
        if not self._graph_backed(func):
            for is_retout, sites in ((False, func.jumpout_sites), (True, func.retout_sites)):
                for site in sites:
                    yield (
                        site,
                        is_retout,
                        [(isinstance(n, FuncNode), n.addr) for n in site.successors()],
                    )
            return

        graph = func._graph
        site_lists = [(False, graph.sites(SiteKind.JUMPOUT)), (True, graph.sites(SiteKind.RETOUT))]
        for is_retout, sites in site_lists:
            for site in sites:
                if not graph.contains_node(site):
                    raise networkx.NetworkXError(f"The node {func._node_obj(site)} is not in the graph.")
                nodes = [graph.node(idx) for idx in graph.successors(site)]
                yield site, is_retout, [(kind == NodeKind.FUNC, addr) for kind, addr, _, _ in nodes]

    def _nodes_reached_by_startpoint(
        self, func
    ) -> tuple[set[CodeNode], set[CodeNode]] | tuple[set[int], set[int]] | None:
        """
        Find the nodes of a function that its start point reaches. A call site only leads to its return site when one
        of the callees returns.

        :param func:    The function to work on.
        :return:        A tuple of two sets of nodes, or None if the function does not have a start point. The first
                        set has the nodes that the start point reaches. The second set has the nodes that the start
                        point only reaches if callees with unknown returning status return. The nodes of a function
                        graph are node IDs.
        """

        functions = self.kb.functions

        if self._graph_backed(func):
            graph = func._graph
            callees = {graph.node_addr(dst) for _, dst in graph.edges_of_kind(EdgeKind.CALL)}
            nonreturning = {callee for callee in callees if functions.is_func_nonreturning(callee)}
            unknown = {
                callee
                for callee in callees
                if not functions.contains_addr(callee) or functions.is_func_returning_unknown(callee)
            }
            return graph.nodes_reached_by_startpoint(nonreturning, unknown)

        if func.startpoint is None:
            return None

        reached: set[CodeNode] = set()
        undecided: set[CodeNode] = set()
        undecided_return_sites: list[CodeNode] = []

        for nodes, queue in ((reached, [func.startpoint]), (undecided, undecided_return_sites)):
            while queue:
                node = queue.pop()
                if node in reached or node in undecided:
                    continue
                nodes.add(node)
                if isinstance(node, FuncNode):
                    continue

                out_edges = func.transition_out_edges(node)
                callees = [dst.addr for dst, data in out_edges if data.get("type") == "call"]
                all_nonreturning = bool(callees) and all(functions.is_func_nonreturning(callee) for callee in callees)
                any_returning = not callees or any(
                    functions.contains_addr(callee)
                    and not functions.is_func_nonreturning(callee)
                    and not functions.is_func_returning_unknown(callee)
                    for callee in callees
                )
                for dst, data in out_edges:
                    if data.get("type") == "call":
                        continue
                    if data.get("type") != "fake_return" or any_returning:
                        queue.append(dst)
                    elif not all_nonreturning:
                        undecided_return_sites.append(dst)

        return reached, undecided

    def _analyze_function_features(self, all_funcs_completed=False):
        """
        For each function in the function_manager, try to determine if it returns or not. A function does not return if
        it calls another function that is known to be not returning, and this function does not have other exits.

        We might as well analyze other features of functions in the future.

        :param bool all_funcs_completed:    Ignore _completed_functions set and treat all functions as completed. This
                                            can be set to True after the entire CFG is built and _post_analysis() is
                                            called (at which point analysis on all functions must be completed).
        """

        changes = {"functions_return": [], "functions_do_not_return": []}
        # short-hand
        functions: FunctionManager = self.kb.functions

        if self._updated_nonreturning_functions is not None:
            all_func_addrs = sorted(self._updated_nonreturning_functions)
        else:
            all_func_addrs = sorted(functions.function_addrs_set)

        analyzed_functions = set()
        read_count = 0

        while all_func_addrs:
            func_addr: int | SootMethodDescriptor = all_func_addrs.pop(-1)
            analyzed_functions.add(func_addr)

            if not functions.is_func_returning_unknown(func_addr):
                # It has been determined before. Skip it
                continue

            read_count += 1
            if read_count % self._RTDB_RELEASE_READS == 0:
                self.kb.rtdb.release_mapped_pages()

            func = functions.get_by_addr(func_addr)
            returning = self._determine_function_returning(func, all_funcs_completed=all_funcs_completed)

            if returning is not None:
                # _determine_function_returning() may have evicted func from a SpillingFunctionDict; write to a
                # fresh instance
                functions.get_by_addr(func_addr).returning = returning
            if returning:
                changes["functions_return"].append(func.addr)
            elif returning is False:
                changes["functions_do_not_return"].append(func.addr)

            if returning is not None and func.addr in functions.callgraph:
                # Add all callers of this function to all_functions list
                callers = functions.callgraph.predecessors(func.addr)
                for caller in callers:
                    if caller in analyzed_functions:
                        continue
                    if functions.contains_addr(caller):
                        all_func_addrs.append(caller)

        return changes

    def _iteratively_analyze_function_features(self, all_funcs_completed=False) -> dict[str, set[int]]:
        """
        Iteratively analyze function features until a fixed point is reached.

        :return: the "changes" dict
        """

        changes = {"functions_do_not_return": set(), "functions_return": set()}

        while True:
            new_changes = self._analyze_function_features(all_funcs_completed=all_funcs_completed)

            changes["functions_do_not_return"] |= set(new_changes["functions_do_not_return"])
            changes["functions_return"] |= set(new_changes["functions_return"])

            if not new_changes["functions_do_not_return"] and not new_changes["functions_return"]:
                # a fixed point is reached
                break

        return changes

    def normalize(self):
        """
        Normalize the CFG, making sure that there are no overlapping basic blocks.

        Note that this method will not alter transition graphs of each function in self.kb.functions. You may call
        normalize() on each Function object to normalize their transition graphs.

        :return: None
        """

        if self._normalize_with_rust():
            return

        graph = self.graph

        smallest_nodes = {}  # indexed by end address of the node
        end_addr_to_node = {}  # a dictionary from node key to node *if* only one node exists for the key
        end_addr_to_nodes = defaultdict(list)  # a dictionary from node key to nodes *if* more than one node exist

        for n in graph.nodes():
            if n.is_simprocedure:
                continue
            if n.size == 0:
                # An empty node does not cover any byte, so we do not treat it as an overlapping block
                continue
            end_addr = n.addr + n.size
            key = (end_addr, n.callstack_key)
            # add the new item
            if key not in end_addr_to_node:
                # this is the first node of this key
                end_addr_to_node[key] = n
            else:
                # this is the 2nd+ node of this key
                if key not in end_addr_to_nodes:
                    end_addr_to_nodes[key].append(end_addr_to_node[key])
                end_addr_to_nodes[key].append(n)

        # update smallest_nodes
        for key, node in end_addr_to_node.items():
            if key in end_addr_to_nodes:
                continue
            smallest_nodes[key] = node
        del end_addr_to_node  # micro memory optimization

        while end_addr_to_nodes:
            key_to_find = (None, None)
            for tpl in list(end_addr_to_nodes):
                x = end_addr_to_nodes[tpl]
                if len(x) <= 1:
                    continue
                key_to_find = tpl

                end_addr, callstack_key = key_to_find
                all_nodes = end_addr_to_nodes[key_to_find]

                all_nodes = sorted(all_nodes, key=lambda node: node.addr, reverse=True)
                smallest_node = all_nodes[0]  # take the one that has the highest address
                other_nodes = all_nodes[1:]

                # sanity check: there are cases where a node starts in the middle of an instruction of another node.
                # in such cases, we do not want to break the other node by limiting its size to cut into the middle of
                # a legitimate instruction. so we further drop any nodes from other_nodes whose last instruction
                # address does not exist in the smallest_node's instruction_addrs list.
                # example: 1817a5bf9c01035bcf8a975c9f1d94b0ce7f6a200339485d8f93859f8f6d730c, 0x21514B6908 and
                # 0x21514B690C (the source of this jump is at 0x21514B3A67)
                # A delay slot can also be a jump target. We do not break a node between a branch and its delay slot. For
                # example, the node at 0x400970 in mips/longinit ends with a `jr $t9` at 0x40097c, and its delay slot at
                # 0x400980 is the first instruction of the next PLT stub. These nodes can still overlap each other.
                delay_slot_nodes = [
                    n
                    for n in other_nodes
                    if n.instruction_addrs
                    and n.instruction_addrs[-1] == smallest_node.addr
                    and self._ends_with_delay_slot(n.addr, n.size)
                ]
                if smallest_node.instruction_addrs:
                    other_nodes = [
                        n
                        for n in other_nodes
                        if (last := self._last_decoded_ins_addr(n)) is not None
                        and last in smallest_node.instruction_addrs
                        and n not in delay_slot_nodes
                    ]
                if not other_nodes:
                    if len(delay_slot_nodes) > 1:
                        end_addr_to_nodes[key_to_find] = delay_slot_nodes
                    else:
                        del end_addr_to_nodes[key_to_find]
                    continue

                self._normalize_core(
                    graph, callstack_key, smallest_node, other_nodes, smallest_nodes, end_addr_to_nodes
                )

                if len(delay_slot_nodes) > 1:
                    end_addr_to_nodes[key_to_find] = delay_slot_nodes
                else:
                    del end_addr_to_nodes[key_to_find]
                late_node = smallest_nodes.get(key_to_find)
                # make sure the smallest node is stored in end_addresses
                smallest_nodes[key_to_find] = smallest_node
                if late_node is not None and late_node not in all_nodes and late_node.instruction_addrs:
                    # We made another node with the same end address before we normalized all_nodes, and it can overlap the
                    # smallest node. For example, we split the node at 0x4ede60 in mips64/libc.so.6 at 0x4ede68 before we
                    # compare the nodes at 0x4ede5c and 0x4ede64, which also end at 0x4ede68.
                    end_addr_to_nodes[key_to_find] += [late_node, smallest_node]

                # corner case
                # sometimes two overlapping blocks may not end at the instruction. this might happen when one of the
                # blocks (the bigger one) hits the instruction count limit or bytes limit before reaching the end
                # address of the smaller block. in this case we manually pick up those blocks.
                if not end_addr_to_nodes:
                    # find if there are still overlapping blocks
                    sorted_smallest_nodes = defaultdict(list)  # callstack_key is the key of this dict
                    for k, node in smallest_nodes.items():
                        _, callstack_key = k
                        sorted_smallest_nodes[callstack_key].append(node)
                    for k in sorted_smallest_nodes:
                        sorted_smallest_nodes[k] = sorted(sorted_smallest_nodes[k], key=lambda node: node.addr)

                    for callstack_key, lst in sorted_smallest_nodes.items():
                        lst_len = len(lst)
                        for i, node in enumerate(lst):
                            if i == lst_len - 1:
                                break
                            next_node = lst[i + 1]
                            if node is not next_node and node.addr <= next_node.addr < node.addr + node.size:
                                # umm, those nodes are overlapping, but they must have different end addresses
                                nodekey_a = node.addr + node.size, callstack_key
                                nodekey_b = next_node.addr + next_node.size, callstack_key
                                if nodekey_a == nodekey_b:
                                    # error handling: this will only happen if we have completely overlapping nodes
                                    # caused by different jumps (one of the jumps is probably incorrect), which usually
                                    # indicates an error in CFG recovery. we print a warning and skip this node
                                    l.warning(
                                        "Found completely overlapping nodes %s. It usually indicates an error in CFG "
                                        "recovery. Skip.",
                                        node,
                                    )
                                    continue

                                if nodekey_a in smallest_nodes and nodekey_b in smallest_nodes:
                                    # misuse end_addresses_to_nodes
                                    key = node.addr + node.size, callstack_key
                                    if node not in end_addr_to_nodes[key]:
                                        end_addr_to_nodes[key].append(node)
                                    if next_node not in end_addr_to_nodes[key]:
                                        end_addr_to_nodes[key].append(next_node)

                                smallest_nodes.pop(nodekey_a, None)
                                smallest_nodes.pop(nodekey_b, None)

        self.normalized = True

    @staticmethod
    def _last_decoded_ins_addr(node: CFGNode) -> int | None:
        """
        The last instruction address of `node`, skipping the IMark that VEX emits at the end of a NoDecode block for the
        instruction it failed to decode.
        """
        addrs = node.instruction_addrs
        if not addrs:
            return None
        if addrs[-1] >= node.addr + node.size:
            return addrs[-2] if len(addrs) > 1 else None
        return addrs[-1]

    def _ends_with_delay_slot(self, addr: int, size: int) -> bool:
        """
        Test if the last instruction of a block is the delay slot of a branch.

        :param addr:    Address of the block.
        :param size:    Size of the block in bytes.
        :return:        True if the block ends with a branch and its delay slot. False otherwise.
        """
        return self.project.arch.branch_delay_slot and block_ends_with_branch(self._lift(addr, size=size).vex)

    def _normalize_core(
        self,
        graph: networkx.DiGraph[CFGNode] | SpillingCFG,
        callstack_key,
        smallest_node,
        other_nodes,
        smallest_nodes,
        end_addr_to_nodes,
    ):
        # Break other nodes
        for n in other_nodes:
            new_size = get_real_address_if_arm(self.project.arch, smallest_node.addr) - get_real_address_if_arm(
                self.project.arch, n.addr
            )
            if new_size == 0:
                # This node has the same size as the smallest one. Don't touch it.
                continue

            new_end_addr = n.addr + new_size

            # Does it already exist?
            new_node = None
            key = (new_end_addr, n.callstack_key)
            # the logic below is a little convoluted. we check if key exists in either end_address_to_nodes or
            # smallest_nodes, since we don't always add the new node back to end_addresses_to_nodes dict - we only do so
            # when there are more than one node with that key.
            if key in end_addr_to_nodes:
                new_node = next((i for i in end_addr_to_nodes[key] if i.addr == n.addr), None)
            if new_node is None and key in smallest_nodes and smallest_nodes[key].addr == n.addr:
                new_node = smallest_nodes[key]

            if new_node is None:
                # Create a new one

                instruction_addrs = []
                for ins_addr in n.instruction_addrs:
                    if n.addr <= ins_addr < n.addr + new_size:
                        instruction_addrs.append(ins_addr)
                    elif ins_addr == n.addr + new_size:
                        break
                    elif ins_addr > n.addr + new_size:
                        # the immediate next instruction does not start right after the new node. this means we break
                        # an existing instruction in the middle! we need to drop the last instruction address from
                        # instruction_addrs.
                        instruction_addrs.pop()
                        break
                    else:
                        # should not happen if the instruction_addrs list is normal...
                        break

                if self.tag == "CFGFast":
                    # The new node takes `uses_x87_stack` of the node that we split. When the x87 instructions of the
                    # node are all after the split point, the new node is marked True although it does not use the
                    # x87 register stack. Most of these nodes are alignment padding that was lifted together with the
                    # block after it, and each of them becomes a single-block function that is marked True.
                    # We do not lift the new node again to get the exact flag. A True flag only makes X87StackModel
                    # lift the blocks of the function, which gives the same scan result, and lifting each new node
                    # here would cost more than lifting these few small functions later.
                    new_node = CFGNode(
                        n.addr,
                        new_size,
                        self.model,
                        function_address=n.function_address,
                        block_id=n.block_id,
                        instruction_addrs=instruction_addrs,
                        thumb=n.thumb,
                        uses_x87_stack=n.uses_x87_stack,
                    )
                elif self.tag == "CFGEmulated":
                    new_node = CFGENode(
                        n.addr,
                        new_size,
                        self.model,
                        callstack_key=callstack_key,
                        function_address=n.function_address,
                        block_id=n.block_id,
                        instruction_addrs=instruction_addrs,
                        thumb=n.thumb,
                    )
                else:
                    raise ValueError(f"Unknown tag {self.tag}.")

                # Put the new node into end_addresses list
                if key in smallest_nodes:
                    if smallest_nodes[key] not in end_addr_to_nodes[key]:
                        end_addr_to_nodes[key].append(smallest_nodes[key])
                    if new_node not in end_addr_to_nodes[key]:
                        end_addr_to_nodes[key].append(new_node)
                else:
                    smallest_nodes[key] = new_node

            # Modify the CFG
            original_predecessors = list(graph.in_edges([n], data=True))
            original_successors = list(graph.out_edges([n], data=True))

            if smallest_node not in graph:
                continue

            for _s, d, data in original_successors:
                ins_addr = data.get("ins_addr", None)  # ins_addr might be None for FakeRet edges
                if ins_addr is None and data.get("jumpkind", None) != "Ijk_FakeRet":
                    l.warning(
                        "Unexpected edge with ins_addr being None: %s -> %s, data = %s.",
                        _s,
                        d,
                        str(data),
                    )
                if ins_addr is not None and ins_addr < smallest_node.addr:
                    continue
                if d not in graph[smallest_node]:
                    if d is n:
                        graph.add_edge(smallest_node, new_node, **data)
                    else:
                        graph.add_edge(smallest_node, d, **data)

            for p, _, _ in original_predecessors:
                graph.remove_edge(p, n)
            if n in graph:
                graph.remove_node(n)

            # Update nodes dict
            self._model.remove_node(n.block_id, n)
            self._model.add_node(n.block_id, new_node)

            # Update block_addrs_with_return
            self._model.mark_node_addr_has_return(new_node.addr, has_return=False)

            for p, _, data in original_predecessors:
                # Consider the following case: two basic blocks ending at the same position, where A is larger, and
                # B is smaller. Suppose there is an edge going from the end of A to A itself, and apparently there
                # is another edge from B to A as well. After splitting A into A' and B, we DO NOT want to add A back
                # in, otherwise there will be an edge from A to A`, while A should totally be got rid of in the new
                # graph.
                if p not in other_nodes:
                    graph.add_edge(p, new_node, **data)

            # We should find the correct successor
            new_successors = [i for i in [smallest_node, *other_nodes] if i.addr == smallest_node.addr]
            if new_successors:
                new_successor = new_successors[0]
                graph.add_edge(
                    new_node,
                    new_successor,
                    jumpkind="Ijk_Boring",
                    ins_addr=new_node.instruction_addrs[-1] if new_node.instruction_addrs else new_node.addr,
                )
            else:
                # We gotta create a new one
                l.error("normalize(): Please report it to Fish.")

        self._normalize_jump_tables(smallest_node.addr, [n.addr for n in other_nodes])

    def _normalize_jump_tables(self, smallest_addr, other_addrs: list) -> None:
        """
        Merge the jump tables and the indirect jumps of the blocks that end at the same jump into the remaining node.

        We drop the targets of a padded block when a real block was resolved, because a padded block does not have
        the predecessors that bound the jump.

        We only merge jump tables. We move the records of indirect calls to the remaining node without merging them.

        :param smallest_addr:   Address of the remaining node.
        :param other_addrs:     Addresses of the other blocks that end at the same jump.
        """
        jump_tables = self.model.jump_tables
        indirect_jumps = self.indirect_jumps
        addrs = [smallest_addr, *other_addrs]

        jumps: dict[int, IndirectJump] = {}
        for addr in addrs:
            jump = indirect_jumps.get(addr)
            if jump is None:
                jump = jump_tables.get(addr)
            if jump is not None:
                jumps[addr] = jump
        if not jumps:
            return
        if any(jump.jumpkind != "Ijk_Boring" for jump in jumps.values()):
            self._move_indirect_jump_records(smallest_addr, other_addrs)
            return

        # We do not count the unresolvable targets as targets of a jump
        unresolvable = {self._unresolvable_jump_target_addr, self._unresolvable_call_target_addr}
        targets = {addr: set(jump.resolved_targets) - unresolvable for addr, jump in jumps.items()}

        padded = self._padded_jump_blocks(smallest_addr, other_addrs, jumps, targets)
        real = [addr for addr in jumps if addr not in padded]
        real_resolved = any(targets[addr] for addr in real)
        if padded and real_resolved:
            self._drop_padded_jump_targets(smallest_addr, targets, padded)
            for addr in padded:
                del jumps[addr]
        # We keep the jump unresolved when a real block was not resolved. When only padded blocks were resolved, the
        # remaining node takes the targets of the padded blocks.
        unresolved = any(not targets[addr] for addr in real) if real_resolved else not any(targets.values())

        merged: IndirectJump | None = None
        merged_addr = smallest_addr
        for addr, jump in jumps.items():
            if merged is None or (not targets[merged_addr] and targets[addr]):
                # We prefer a resolved jump to an unresolved jump
                merged, merged_addr = jump, addr
            elif targets[addr] and jump is not merged:
                for table in jump.jumptables:
                    if not any(
                        table.addr == t.addr and table.entry_size == t.entry_size and table.entries == t.entries
                        for t in merged.jumptables
                    ):
                        merged.jumptables.append(table)
        assert merged is not None

        # The remaining node keeps its own targets. From the other blocks, the remaining node only takes the targets
        # that it jumps to.
        kept = targets[smallest_addr] if smallest_addr in jumps else set()
        kept &= self._own_jump_targets.get(smallest_addr, kept)
        for addr in other_addrs:
            self._own_jump_targets.pop(addr, None)
        self._own_jump_targets[smallest_addr] = kept
        taken = set().union(*(targets[addr] for addr in jumps)) - kept
        node = self.model.get_any_node(smallest_addr)
        if node is not None:
            taken &= {
                successor.addr
                for _, successor, data in self.graph.out_edges(node, data=True)
                if data.get("jumpkind") == "Ijk_Boring"
            }
        resolved_targets = kept | taken
        if isinstance(merged.resolved_targets, set):
            merged.resolved_targets = resolved_targets
        else:
            merged.resolved_targets = [t for t in merged.resolved_targets if t in resolved_targets] + sorted(
                resolved_targets.difference(merged.resolved_targets)
            )

        in_jump_tables = any(addr in jump_tables for addr in jumps)
        in_indirect_jumps = any(addr in indirect_jumps for addr in jumps)
        for addr in other_addrs:
            jump_tables.pop(addr, None)
            indirect_jumps.pop(addr, None)
            self.kb.unresolved_indirect_jumps.discard(addr)
        merged.addr = smallest_addr
        if in_jump_tables:
            jump_tables[smallest_addr] = merged
        if in_indirect_jumps:
            indirect_jumps[smallest_addr] = merged

        if unresolved or not resolved_targets:
            self.kb.unresolved_indirect_jumps.add(smallest_addr)
        else:
            self.kb.unresolved_indirect_jumps.discard(smallest_addr)
            self._remove_unresolvable_jump_edge(smallest_addr)

    def _prune_taken_jump_targets(self) -> None:
        """
        Remove the jump targets that a node took from other blocks and no longer jumps to.
        """
        for addr, kept in self._own_jump_targets.items():
            jump = self.indirect_jumps.get(addr)
            if jump is None:
                jump = self.model.jump_tables.get(addr)
            node = self.model.get_any_node(addr)
            if jump is None or node is None:
                continue
            successors = {
                successor.addr
                for _, successor, data in self.graph.out_edges(node, data=True)
                if data.get("jumpkind") == "Ijk_Boring"
            }
            gone = {t for t in jump.resolved_targets if t not in kept and t not in successors}
            if not gone:
                continue
            if isinstance(jump.resolved_targets, set):
                jump.resolved_targets -= gone
            else:
                jump.resolved_targets = [t for t in jump.resolved_targets if t not in gone]

    def _move_indirect_jump_records(self, smallest_addr, other_addrs: list) -> None:
        """
        Move the jump table and the indirect jump of the first block that has them to the remaining node.
        """
        for records in (self.model.jump_tables, self.indirect_jumps):
            if smallest_addr not in records:
                for addr in other_addrs:
                    if addr in records:
                        records[addr].addr = smallest_addr
                        records[smallest_addr] = records[addr]
                        break
            if smallest_addr in records:
                for addr in other_addrs:
                    records.pop(addr, None)

    def _padded_jump_blocks(
        self, smallest_addr: int, other_addrs: list, jumps: dict[int, IndirectJump], targets: dict[int, set[int]]
    ) -> set[int]:
        """
        Find the padded blocks among the blocks that end at the same jump. A padded block is a block without
        predecessors that only has no-op instructions in front of the next block.

        :return: Addresses of the padded blocks.
        """
        if not self.project.arch.capstone_support:
            return set()
        if len({frozenset(t) for t in targets.values()}) <= 1:
            # All blocks have the same targets
            return set()

        is_arm = is_arm_arch(self.project.arch)
        sorted_addrs = sorted({smallest_addr, *other_addrs}, key=lambda a: a & ~1 if is_arm else a)
        padded = set()
        for addr, next_addr in zip(sorted_addrs, sorted_addrs[1:], strict=False):
            jump = jumps.get(addr)
            if jump is None or jump.jumpkind != "Ijk_Boring":
                continue
            node = self.model.get_any_node(addr)
            if node is None or self.graph.in_degree(node) != 0:
                continue
            size = (next_addr & ~1) - (addr & ~1) if is_arm else next_addr - addr
            try:
                insns = self.project.factory.block(addr, size=size).capstone.insns
            except (SimTranslationError, SimMemoryError, SimEngineError):
                continue
            if insns and all(self._is_noop_insn(insn) for insn in insns):
                padded.add(addr)
        return padded

    def _drop_padded_jump_targets(self, smallest_addr: int, targets: dict[int, set[int]], padded: set[int]) -> None:
        """
        Remove the successors that the remaining node only has because of padded blocks.
        """
        node = self.model.get_any_node(smallest_addr)
        if node is None:
            return
        real_targets: set[int] = set()
        padded_targets: set[int] = set()
        real_unresolved = False
        for addr, block_targets in targets.items():
            if addr in padded:
                padded_targets.update(block_targets)
            elif block_targets:
                real_targets.update(block_targets)
            else:
                real_unresolved = True
        if not real_unresolved:
            padded_targets.add(self._unresolvable_jump_target_addr)
        for _, successor, data in list(self.graph.out_edges(node, data=True)):
            if (
                data.get("jumpkind") == "Ijk_Boring"
                and successor.addr in padded_targets
                and successor.addr not in real_targets
            ):
                self.graph.remove_edge(node, successor)

    def _remove_unresolvable_jump_edge(self, addr: int) -> None:
        node = self.model.get_any_node(addr)
        if node is None:
            return
        for successor in list(self.graph.successors(node)):
            if successor.addr == self._unresolvable_jump_target_addr:
                self.graph.remove_edge(node, successor)

    #
    # Job management
    #

    def _normalize_with_rust(self) -> bool:
        """
        Run normalize() in Rust if this CFG supports it; returns False to run the Python code.
        """
        return False

    def _register_analysis_job(self, func_addr, job):
        """
        Register an analysis job of a function to job manager. This allows us to track whether we have finished
        analyzing/recovering a function or not.

        :param int func_addr: Address of the function that this job belongs to.
        :param job:           The job to register. Note that it does not necessarily be the a CFGJob instance. There
                              can be PendingJob or PendingJob or other instances, too.
        :return:              None
        """

        jobs = self._jobs_to_analyze_per_function[func_addr]
        if not jobs:
            self._functions_without_jobs.pop(func_addr, None)
        jobs.add(job)

    def _deregister_analysis_job(self, func_addr, job):
        """
        Deregister/Remove an analysis job of a function from job manager.

        :param int func_addr: Address of the function that this job belongs to.
        :param job:           The job to deregister.
        :return:              None
        """

        jobs = self._jobs_to_analyze_per_function[func_addr]
        jobs.discard(job)
        if not jobs:
            self._functions_without_jobs[func_addr] = None

    def _get_finished_functions(self) -> Sequence[int | SootMethodDescriptor]:
        """
        Obtain all functions of which we have finished analyzing. As _jobs_to_analyze_per_function is a defaultdict(),
        if a function address shows up in it with an empty job list, we consider we have exhausted all jobs of this
        function (both current jobs and pending jobs), thus the analysis of this function is done.

        :return: a list of function addresses of that we have finished analysis.
        """

        return list(self._functions_without_jobs)

    def _cleanup_analysis_jobs(self, finished_func_addrs=None):
        """
        From job manager, remove all functions of which we have finished analysis.

        :param list or None finished_func_addrs: A list of addresses of functions of which we have finished analysis.
                                                 A new list of function addresses will be obtained by calling
                                                 _get_finished_functions() if this parameter is None.
        :return:                                 None
        """

        if finished_func_addrs is None:
            finished_func_addrs = self._get_finished_functions()

        for func_addr in finished_func_addrs:
            self._jobs_to_analyze_per_function.pop(func_addr, None)
            self._functions_without_jobs.pop(func_addr, None)

    def _make_completed_functions(self):
        """
        Fill in self._completed_functions list and clean up job manager.

        :return: None
        """

        finished = self._get_finished_functions()
        for func_addr in finished:
            if func_addr not in self._completed_functions:
                self._function_completed(func_addr)
                self._completed_functions.add(func_addr)
        self._cleanup_analysis_jobs(finished_func_addrs=finished)

    #
    # Function identification and such
    #

    def mark_function_alignments(self):
        """
        Find all potential function alignments and mark them.

        Note that it is not always correct to simply remove them, because these functions may not be actual alignments
        but part of an actual function, and is incorrectly marked as an individual function because of failures in
        resolving indirect jumps. An example is in the test binary ``x86_64/dir_gcc_-O0`` 0x40541d (indirect jump at
        0x4051b0). If the indirect jump cannot be correctly resolved, removing function 0x40541d will cause a missing
        label failure in reassembler.

        :return: None
        """

        # This function requires Capstone engine support
        if not self.project.arch.capstone_support:
            return

        fm = self.kb.functions
        single_block_funcs = [func_addr for func_addr in fm if fm.get_func_block_count(func_addr) == 1]
        # We work in chunks that fit in the function cache, so that each function is loaded from the spill only once.
        cache_limit = fm.cache_limit
        chunk_size = max(1, len(single_block_funcs) if cache_limit is None else cache_limit // 4)
        for start in range(0, len(single_block_funcs), chunk_size):
            chunk = single_block_funcs[start : start + chunk_size]
            if not self._mark_function_alignments_from_graphs(chunk):
                candidates = []
                for func_addr in chunk:
                    func = fm.get_by_addr(func_addr)
                    if func.is_simprocedure or func.is_syscall or func.is_plt:
                        continue
                    candidates.append(func_addr)
                self._mark_function_alignments_in(candidates)
            self.kb.rtdb.release_mapped_pages()

    def _mark_function_alignments_from_graphs(self, func_addrs: list[int]) -> bool:
        """
        Mark the alignments among the given single-block functions without loading spilled functions.

        :return: True if the functions were checked. False if all of them must be checked in Python.
        """
        if self._alignment_verdicts([]) is None:
            return False
        fm = self.kb.functions
        candidates = []
        graphs = []
        for func_addr, (graph, special) in zip(func_addrs, fm.read_graphs(func_addrs), strict=True):
            if not special:
                candidates.append(func_addr)
                graphs.append(graph)
        verdicts = self._alignment_verdicts_from_graphs(graphs)
        if verdicts is None:
            return False
        fm.mark_alignments([func_addr for func_addr, verdict in zip(candidates, verdicts, strict=True) if verdict])
        undecided = [func_addr for func_addr, verdict in zip(candidates, verdicts, strict=True) if verdict is None]
        if undecided:
            self._mark_function_alignments_in(undecided)
        return True

    def _mark_function_alignments_in(self, candidates: list[int]) -> None:
        """
        Mark the alignments among the given single-block functions.
        """
        verdicts = self._alignment_verdicts(candidates)
        for i, func_addr in enumerate(candidates):
            if verdicts is not None and verdicts[i] is not None:
                if verdicts[i]:
                    self.kb.functions[func_addr].is_alignment = True
                continue
            function = self.kb.functions.get_by_addr(func_addr)
            block = next((b for b in function.blocks), None)
            if block is None:
                continue
            if self._is_noop_block(self.project.arch, block) or all(
                self._is_noop_insn(insn) for insn in block.capstone.insns
            ):
                # all nops. mark this function as a function alignment
                l.debug("Function chunk %#x is probably used as a function alignment (all nops).", func_addr)
                self.kb.functions[func_addr].is_alignment = True
                continue
            node = function.get_node(block.addr)
            assert node is not None
            successors = list(function.graph.successors(node))
            if len(successors) == 1 and successors[0].addr == node.addr:
                # self loop. mark this function as a function alignment
                l.debug("Function chunk %#x is probably used as a function alignment (self-loop).", func_addr)
                self.kb.functions[func_addr].is_alignment = True
                continue

    def _alignment_verdicts(self, func_addrs: list[int]) -> list[bool | None] | None:  # pylint:disable=unused-argument
        """
        For each single-block function in func_addrs: True if mark_function_alignments() marks it as an alignment,
        False if it does not, None if it must be checked in Python. None to check all of them in Python.
        """
        return None

    def _alignment_verdicts_from_graphs(self, graphs: list[FunctionGraph]) -> list[bool | None] | None:  # pylint:disable=unused-argument
        """
        _alignment_verdicts() for single-block functions with the given graphs.
        """
        return None

    def make_functions(self):
        """
        Revisit the entire control flow graph, create Function instances accordingly, and correctly put blocks into
        each function.

        Although Function objects are created during the CFG recovery, they are neither sound nor accurate. With a
        pre-constructed CFG, this method rebuilds all functions bearing the following rules:

            - A block may only belong to one function.
            - Small functions lying inside the startpoint and the endpoint of another function will be merged with the
              other function
            - Tail call optimizations are detected.
            - PLT stubs are aligned by 16.

        :return: None
        """

        # TODO: Is it required that PLT stubs are always aligned by 16? If so, on what architectures and platforms is it
        # TODO:  enforced?

        tmp_functions = self.kb.functions
        non_return_func_callers: set[int] = set()

        for non_return_func_addr in tmp_functions.nonreturning_func_addrs():
            # remove all FakeRet edges that are related to this function
            func_node = self.model.get_any_node(non_return_func_addr, force_fastpath=True)
            if func_node is not None:
                callsite_nodes = [
                    src
                    for src, _, data in self.graph.in_edges(func_node, data=True)
                    if data.get("jumpkind", None) == "Ijk_Call"
                ]
                for callsite_node in callsite_nodes:
                    out_edges = list(self.graph.out_edges(callsite_node, data=True))
                    if any(
                        data.get("jumpkind", None) == "Ijk_Call" and not tmp_functions.is_func_nonreturning(dst.addr)
                        for _, dst, data in out_edges
                    ):
                        # We keep the FakeRet edges of a call site with another callee that may return
                        continue
                    for _, dst, data in out_edges:
                        if data.get("jumpkind", None) == "Ijk_FakeRet":
                            self.graph.remove_edge(callsite_node, dst)

            # check its callers
            for caller_addr in set(tmp_functions.callgraph.predecessors(non_return_func_addr)):
                if caller_addr == non_return_func_addr:
                    continue
                non_return_func_callers.add(caller_addr)

        for func_addr in non_return_func_callers:
            caller = tmp_functions.get_by_addr(func_addr)
            caller.mark_nonreturning_calls_endpoints()

        # Clear old functions dict by creating a new function manager
        self.kb.functions = FunctionManager(self.kb)

        # We drop the views of the old functions here. Only read what the store of the old functions holds after
        # this point.
        if isinstance(tmp_functions, RecoveryFunctionManager):
            tmp_functions.release_views()

        # the Rust builder, when available, holds blockaddr_to_funcaddr, the traversed nodes and the new functions
        builder = self._functions_builder(tmp_functions)
        blockaddr_to_funcaddr: BlockAddrToFuncAddr = {} if builder is None else builder
        traversed_cfg_node_keys = set()

        # with a builder, the set holds node identities in place of the nodes
        function_nodes: set = set()

        # Find nodes for beginnings of all functions
        if builder is None:
            for node in self.graph.call_destination_nodes():
                function_nodes.add(node)
        else:
            for addr, size, simprocedure_name in builder.call_destination_keys():
                function_nodes.add(_NodeIdentity(addr, size, simprocedure_name))

        entry_node = self.model.get_any_node(self._binary.entry, force_fastpath=True)
        if entry_node is not None:
            function_nodes.add(entry_node if builder is None else _NodeIdentity.of(entry_node))

        # aggressively remove and merge functions
        # For any function, if there is a call to it, it won't be removed
        called_function_addrs = {n.addr for n in function_nodes}
        # Any function addresses that appear as symbols won't be removed
        predetermined_function_addrs = called_function_addrs
        model = self.model
        for saddr in self._function_addresses_from_symbols:
            if saddr in predetermined_function_addrs:
                continue
            if model.has_node_addr(saddr):
                predetermined_function_addrs.add(saddr)

        removed_functions_a = self._process_irrational_functions(
            tmp_functions, predetermined_function_addrs, blockaddr_to_funcaddr
        )
        removed_functions_b, adjusted_cfgnodes = self._process_irrational_function_starts(
            tmp_functions, predetermined_function_addrs, blockaddr_to_funcaddr
        )
        self._process_jump_table_targeted_functions(
            tmp_functions,
            predetermined_function_addrs,
            blockaddr_to_funcaddr,
        )
        removed_functions = removed_functions_a | removed_functions_b
        if isinstance(tmp_functions, RecoveryFunctionManager):
            tmp_functions.release_views()

        # Remove all nodes that are adjusted
        if builder is not None:
            function_nodes.difference_update(_NodeIdentity.of(node) for node in adjusted_cfgnodes)
            for node_addr, node_size, simprocedure_name in builder.function_node_keys(removed_functions):
                function_nodes.add(_NodeIdentity(node_addr, node_size, simprocedure_name))
        else:
            function_nodes.difference_update(adjusted_cfgnodes)
            for node_key in self.graph.node_keys:
                node_addr = block_key_to_addr(node_key)
                if node_addr in tmp_functions or node_addr in removed_functions:
                    function_nodes.add(self.graph.get_node_by_key(node_key))

        # ensure all function nodes are mapped to their function addresses
        if builder is not None:
            builder.add_predetermined_all(list(predetermined_function_addrs))
        else:
            for func_addr in predetermined_function_addrs:
                self.kb.functions.function(func_addr, create=True)
                func = self.kb.functions.get_by_addr(func_addr)
                # copy over existing metadata if any
                if tmp_functions.contains_addr(func_addr):
                    kf_meta = tmp_functions.get_by_addr(func_addr, meta_only=True)
                    func.is_plt = kf_meta.is_plt
                    func.info = kf_meta.info.copy(func)
                    self._clear_function_x87_info(func)
                    if kf_meta.returning:
                        func.returning = True
                blockaddr_to_funcaddr[func_addr] = func_addr
                # update self._update_nonreturning_functions so that function feature analysis can pick it up later
                if func.returning is not True and self._updated_nonreturning_functions is not None:
                    self._updated_nonreturning_functions.add(func_addr)

        # Pre-identify thunk targets: for each function node that is a single-instruction thunk (jmp <target>),
        # register the target as a separate function BEFORE BFS so that it won't be incorrectly absorbed into
        # another function during traversal.
        thunk_targets: set = set()
        if builder is not None and type(self)._is_likely_function_thunk is CFGBase._is_likely_function_thunk:
            for addr, size, simprocedure_name in builder.map_thunk_targets([fn.key for fn in function_nodes]):
                thunk_targets.add(_NodeIdentity(addr, size, simprocedure_name))
        else:
            for fn in function_nodes:
                if isinstance(fn, _NodeIdentity):
                    fn = self.graph.get_node_by_key(fn.key)
                if self._is_likely_function_thunk(fn, fn.addr, list(self.graph.out_edges(fn, data=True))):
                    for _, dst, data in self.graph.out_edges(fn, data=True):
                        if data.get("jumpkind", "") != "Ijk_FakeRet":
                            if dst.addr not in blockaddr_to_funcaddr and dst.addr in tmp_functions:
                                self._addr_to_funcaddr(dst.addr, blockaddr_to_funcaddr, tmp_functions)
                                thunk_targets.add(dst if builder is None else _NodeIdentity.of(dst))
                            break
        function_nodes |= thunk_targets

        # traverse the graph starting from each node, not following call edges
        # it's important that we traverse all functions in order so that we have a greater chance to come across
        # rational functions before its irrational counterparts (e.g. due to failed jump table resolution)

        min_stage_2_progress = 50.0
        max_stage_2_progress = 90.0
        nodes_count = len(function_nodes)
        if isinstance(blockaddr_to_funcaddr, FunctionsBuilder):
            self._make_functions_in_rust(blockaddr_to_funcaddr, tmp_functions, function_nodes)
            return
        for i, fn in enumerate(sorted(function_nodes, key=lambda n: n.addr)):
            if self._low_priority:
                self._release_gil(i, 800, 0.000001)

            if self._show_progressbar or self._progress_callback:
                progress = min_stage_2_progress + (max_stage_2_progress - min_stage_2_progress) * (
                    i * 1.0 / nodes_count
                )
                self._update_progress(progress)

            self._graph_bfs_custom(
                self.graph,
                [get_block_key(fn)],
                self._graph_traversal_handler,
                blockaddr_to_funcaddr,
                tmp_functions,
                traversed_cfg_node_keys,
            )

        # Don't forget those small function chunks that are not called by anything.
        # There might be references to them from data, or simply references that we cannot find via static analysis

        secondary_function_nodes = set()
        # add all function chunks ("functions" that are not called from anywhere)
        for func_addr in tmp_functions:
            node = self.model.get_any_node(func_addr, force_fastpath=True)
            if node is None:
                continue
            if node.addr not in blockaddr_to_funcaddr:
                secondary_function_nodes.add(node)

        missing_cfg_node_keys = set(self.graph.node_keys) - traversed_cfg_node_keys
        missing_cfg_nodes = {
            self.graph.get_node_by_key(node_key)
            for node_key in missing_cfg_node_keys
            if self.graph.get_node_by_key(node_key).function_address is not None
        }
        if missing_cfg_nodes:
            l.debug("%d CFGNodes are missing in the first traversal.", len(missing_cfg_nodes))
            secondary_function_nodes |= missing_cfg_nodes

        min_stage_3_progress = 90.0
        max_stage_3_progress = 99.9

        nodes_count = len(secondary_function_nodes)
        for i, fn in enumerate(sorted(secondary_function_nodes, key=lambda n: n.addr)):
            if self._show_progressbar or self._progress_callback:
                progress = min_stage_3_progress + (max_stage_3_progress - min_stage_3_progress) * (
                    i * 1.0 / nodes_count
                )
                self._update_progress(progress)

            self._graph_bfs_custom(
                self.graph,
                [get_block_key(fn)],
                self._graph_traversal_handler,
                blockaddr_to_funcaddr,
                tmp_functions,
                traversed_cfg_node_keys,
            )

        self._remove_stub_and_empty_functions()

        # Update CFGNode.function_address
        tracks_x87 = "ftop" in self.project.arch.registers
        x87_funcs: dict[int, bool] = {}
        for node in self._nodes.values():
            if node.addr in blockaddr_to_funcaddr:
                func_addr = blockaddr_to_funcaddr[node.addr]
                node.function_address = func_addr
                if tracks_x87:
                    x87_funcs[func_addr] = x87_funcs.get(func_addr, False) or node.uses_x87_stack is not False
        for func_addr, uses_x87_stack in x87_funcs.items():
            if self.kb.functions.contains_addr(func_addr):
                self.kb.functions.get_by_addr(func_addr).info["uses_x87_stack"] = uses_x87_stack

    # how many functions _make_functions_in_rust() moves into the function manager at a time
    _FUNCTION_CHUNK_SIZE = 4096
    # after how many of these chunks _make_functions_in_rust() releases the mapped pages of the RuntimeDb
    _RTDB_RELEASE_CHUNKS = 4
    # after how many functions read from the RuntimeDb a pass over the functions releases its mapped pages
    _RTDB_RELEASE_READS = 1024
    # after how many starts a traversal of _make_functions_in_rust() reports its progress and may release the GIL
    _TRAVERSAL_PROGRESS_STARTS = 800

    def _functions_builder(self, tmp_functions: FunctionManager) -> FunctionsBuilder | None:  # pylint:disable=unused-argument
        """
        The Rust builder that make_functions() uses for blockaddr_to_funcaddr and the traversal, or None to run the
        Python traversal.
        """
        return None

    def _make_functions_in_rust(
        self, builder: FunctionsBuilder, tmp_functions: FunctionManager, function_nodes: set[_NodeIdentity]
    ) -> None:
        """
        The traversals of make_functions() and everything after them, with a FunctionsBuilder.
        This method empties `function_nodes`.
        """
        progress_on = self._show_progressbar or self._progress_callback is not None
        low_priority = self._low_priority
        progress_starts = self._TRAVERSAL_PROGRESS_STARTS

        def _progress(lo: float, hi: float, count: int):
            if not progress_on and not low_priority:
                return None

            def _on_start(i: int) -> None:
                if i % progress_starts:
                    return
                if low_priority:
                    self._release_gil(i, progress_starts, 0.000001)
                if progress_on:
                    self._update_progress(lo + (hi - lo) * (i * 1.0 / count))

            return _on_start

        # the builder reads only addresses, flags and info of the old functions
        if isinstance(tmp_functions, RecoveryFunctionManager):
            tmp_functions.release_graphs()

        has_return = self.model._block_addrs_with_return
        start_keys = [fn.key for fn in sorted(function_nodes, key=lambda n: n.addr)]
        function_nodes.clear()
        builder.traverse(start_keys, has_return, _progress(50.0, 90.0, len(start_keys)))
        del start_keys

        keys, ambiguous = builder.secondary_starts()
        if ambiguous:
            # nodes sharing an address are ordered by Python's set order; build the set as the Python path does
            secondary_function_nodes = set()
            for func_addr in tmp_functions:
                node = self.model.get_any_node(func_addr, force_fastpath=True)
                if node is None:
                    continue
                if node.addr not in builder:
                    secondary_function_nodes.add(node)
            missing_cfg_node_keys = set(self.graph.node_keys) - set(builder.traversed_keys())
            secondary_function_nodes |= {
                self.graph.get_node_by_key(node_key)
                for node_key in missing_cfg_node_keys
                if self.graph.get_node_by_key(node_key).function_address is not None
            }
            keys = [get_block_key(n) for n in sorted(secondary_function_nodes, key=lambda n: n.addr)]
        builder.traverse(keys, has_return, _progress(90.0, 99.9, len(keys)))

        if self._updated_nonreturning_functions is not None:
            self._updated_nonreturning_functions.update(builder.updated_nonreturning())
        self._tail_calls.update(builder.tail_calls())

        # create the Function objects and the callgraph
        fm = self.kb.functions
        if len(fm.callgraph) > 0:
            raise ValueError("the callgraph is not empty")
        fm.callgraph = builder.take_callgraph()
        # Update CFGNode.function_address. The functions are not stored yet, so their x87 flags go into their records.
        x87_funcs = dict(builder.update_node_functions("ftop" in self.project.arch.registers))
        empty_functions = builder.empty_functions()
        # _post_analysis normalizes each function; one without blocks sharing an end address only gets the flag
        prenormalize = self._normalize and self.normalized
        index = fm._index
        if fm.cache_limit is not None and isinstance(index, FunctionIndex):
            func_count, plt_addrs = self._store_functions_of_builder(builder, index, x87_funcs, prenormalize)
        else:
            func_count, plt_addrs = self._create_functions_of_builder(builder, x87_funcs, prenormalize)

        # the PLT addresses are complete only if every function comes from the builder
        self._remove_stub_and_empty_functions(empty_functions, plt_addrs if len(fm) == func_count else None)

    def _function_records_of_builder(
        self, funcs: list[tuple], x87_funcs: dict[int, bool], prenormalize: bool, plt_addrs: set[int]
    ) -> list[FunctionRecord]:
        """
        The records of the functions that a FunctionsBuilder gave up. This method adds the PLT functions to
        `plt_addrs`.
        """
        fm = self.kb.functions
        project = self.project
        records = []
        for addr, graph, syscall, simproc, plt, ret, info in funcs:
            if fm.is_plt_stub_addr(addr) if plt is None else plt:
                plt_addrs.add(addr)
            normalized = (
                prenormalize
                and graph.startpoint is not None
                and not graph.has_same_end_blocks()
                and not project.is_hooked(addr)
            )
            if normalized:
                self._prenormalized_func_addrs.add(addr)
            if addr in x87_funcs:
                if info is None:
                    info = {}
                info["uses_x87_stack"] = x87_funcs[addr]
            records.append(
                FunctionRecord(
                    addr,
                    graph=graph,
                    syscall=syscall,
                    is_simprocedure=simproc,
                    is_plt=plt,
                    returning=ret,
                    info=info,
                    normalized=normalized,
                )
            )
        return records

    def _create_functions_of_builder(
        self, builder: FunctionsBuilder, x87_funcs: dict[int, bool], prenormalize: bool
    ) -> tuple[int, set[int]]:
        """
        Create the Function objects of a FunctionsBuilder.

        :return: The number of functions and the addresses of the PLT functions.
        """
        fm = self.kb.functions
        # a later copy replaces the info; key functions are indexed in the order the copies were made
        info_count = 0
        while infos := builder.function_infos(info_count, self._FUNCTION_CHUNK_SIZE):
            for addr, info in infos:
                fm.index_key_func_info(addr, info)
            info_count += len(infos)
        plt_addrs: set[int] = set()
        func_count = 0
        chunk_count = 0
        # the builder gives up the functions in chunks, so that the function manager can spill them as they come
        while funcs := builder.take_functions(self._FUNCTION_CHUNK_SIZE):
            records = self._function_records_of_builder(funcs, x87_funcs, prenormalize, plt_addrs)
            func_count += len(records)
            del funcs
            fm.bulk_add_functions(records)
            chunk_count += 1
            if chunk_count % self._RTDB_RELEASE_CHUNKS == 0:
                self.kb.rtdb.release_mapped_pages()
        return func_count, plt_addrs

    def _store_functions_of_builder(
        self, builder: FunctionsBuilder, index: FunctionIndex, x87_funcs: dict[int, bool], prenormalize: bool
    ) -> tuple[int, set[int]]:
        """
        Store the functions of a FunctionsBuilder in the function manager as serialized records, so that a Function
        object is only created when the function is accessed. Hooked functions, syscalls and functions with info
        values that are not plain are created as Function objects.

        :return: The number of functions and the addresses of the PLT functions.
        """
        fm = self.kb.functions
        labels = dict(self.kb.labels.items())
        plt_addrs: set[int] = set()
        func_count = 0
        chunk_count = 0
        while (
            chunk := builder.take_records(
                self._FUNCTION_CHUNK_SIZE,
                index,
                labels,
                x87_funcs,
                prenormalize,
                fm.get_binary_name_cached,
                fm.is_plt_stub_addr,
            )
        ) is not None:
            plain_funcs, funcs = chunk
            del chunk
            records = self._function_records_of_builder(funcs, x87_funcs, prenormalize, plt_addrs)
            del funcs
            items = []
            addrs = []
            for addr, name, default_name, is_plt, returning, binary_name, normalized, info, graph_blob in plain_funcs:
                # the same message as FunctionParser.serialize() builds; the other fields have their default values
                cmsg = function_pb2.Function(
                    ea=addr,
                    name=name,
                    is_default_name=default_name,
                    is_plt=is_plt,
                    returning=returning,
                    binary_name=binary_name,
                    normalized=normalized,
                    info=json.dumps(info).encode("utf-8") if info else b"",
                    graph_blob=graph_blob,
                )
                items.append((str(addr).encode("utf-8"), cmsg.SerializeToString()))
                addrs.append(addr)
                if normalized:
                    self._prenormalized_func_addrs.add(addr)
                if is_plt:
                    plt_addrs.add(addr)
            del plain_funcs
            func_count += len(addrs) + len(records)
            fm.bulk_add_stored_functions(
                items, addrs, records, lambda created: builder.register_records(index, created)
            )
            chunk_count += 1
            self.kb.rtdb.release_mapped_pages()
            if chunk_count % self._RTDB_RELEASE_CHUNKS == 0:
                # the FunctionsBuilder frees the graph of every stored function, and glibc keeps freed memory
                release_freed_heap()
        return func_count, plt_addrs

    def _remove_stub_and_empty_functions(
        self, empty_functions: list[int] | None = None, plt_addrs: set[int] | None = None
    ) -> None:
        """
        Remove the dummy PLT stubs and the functions without a startpoint (``empty_functions`` when the caller knows
        them). ``plt_addrs`` are the addresses of all PLT functions when the caller knows them.
        """
        to_remove = set()

        # Remove all stubs after PLT entries
        if not is_arm_arch(self.project.arch):
            to_remove |= self._remove_dummy_plt_stubs(self.kb.functions, plt_addrs)

        # remove empty functions
        if empty_functions is not None:
            to_remove.update(empty_functions)
        else:
            for func in self.kb.functions.values():
                if func.startpoint is None:
                    to_remove.add(func.addr)
                    continue

        for addr in to_remove:
            del self.kb.functions[addr]

    @staticmethod
    def _clear_function_x87_info(func: Function) -> None:
        func.info.pop("uses_x87_stack", None)
        func.info.pop("x87_ret_ftops", None)

    def _function_add_x87_node(self, func_addr: int, cfg_node: CFGNode) -> None:
        """
        Update `uses_x87_stack` in the info of a function with a node of the function. It is True when a block of the
        function reads or updates the x87 register stack, or when we do not know whether a block does.
        """
        if "ftop" not in self.project.arch.registers or not self.kb.functions.contains_addr(func_addr):
            return
        info = self.kb.functions.get_by_addr(func_addr).info
        if cfg_node.uses_x87_stack is not False:
            if info.get("uses_x87_stack") is not True:
                info["uses_x87_stack"] = True
        elif "uses_x87_stack" not in info:
            info["uses_x87_stack"] = False

    def _remove_dummy_plt_stubs(self, functions, plt_addrs: set[int] | None = None):
        def _is_function_a_plt_stub(arch_, func):
            if len(func.block_addrs_set) != 1:
                # multiple blocks? no idea what this is...
                return False
            block = next(func.blocks)
            if self._is_noop_block(arch_, block):
                # alignments
                return False

            # note that the size of block may change after calling _is_noop_block, because _is_noop_block attempts to
            # lift the block at the end of the method!

            # TODO: We may want to add support for filtering dummy PLT stubs for other architectures, but I haven't
            # TODO: seen any need for those.
            try:
                return not (
                    arch_.name in {"X86", "AMD64"}
                    and block.size > 0
                    and len(block.instruction_addrs) == 2
                    and block.vex.jumpkind == "Ijk_Boring"
                )
            except SimError:
                # catch any exceptions that may raise during VEX block lifting
                return False

        def _is_plt(addr: int) -> bool:
            # we do not load the function when the caller knows which functions are PLT functions
            if plt_addrs is not None:
                return addr in plt_addrs
            return functions.get_by_addr(addr, meta_only=True).is_plt

        to_remove = set()

        met_plts = False
        non_plt_funcs = 0
        sorted_func_addrs = sorted(functions.keys())
        arch = self.project.arch

        # we assume all PLT entries are all located at the same region. the moment we come across the end of it, we
        # stop looping.
        for fn_addr in sorted_func_addrs:
            addr = fn_addr - (fn_addr % 16)
            if (
                addr != fn_addr
                and addr in functions
                and functions.get_func_block_count(fn_addr) == 1
                and self.functions.callgraph.in_degree[fn_addr] <= 1
                and _is_plt(addr)
            ):
                fn = functions.get_by_addr(fn_addr, meta_only=False)
                if not _is_function_a_plt_stub(arch, fn):
                    to_remove.add(fn.addr)
                    continue

            fn_is_plt = _is_plt(fn_addr)
            if fn_is_plt:
                met_plts = True
                non_plt_funcs = 0
            if met_plts and not fn_is_plt:
                non_plt_funcs += 1
            if non_plt_funcs >= 2:
                break

        return to_remove

    def _process_irrational_functions(self, functions, predetermined_function_addrs, blockaddr_to_funcaddr):
        """
        When force_complete_scan is enabled, for unresolveable indirect jumps, angr will find jump targets and mark
        them as individual functions. For example, usually the following pattern is seen:

        sub_0x400010:
            push ebp
            mov esp, ebp
            ...
            cmp eax, 10
            ja end
            mov eax, jumptable[eax]
            jmp eax

        sub_0x400080:
            # do something here
            jmp end

        end (0x400e00):
            pop ebp
            ret

        In the example above, `process_irrational_functions` will remove function 0x400080, and merge it with function
        0x400010.

        :param angr.knowledge_plugins.FunctionManager functions: all functions that angr recovers, including those ones
            that are misidentified as functions.
        :param dict blockaddr_to_funcaddr: A mapping between block addresses and their function addresses.
        :return: A set of addresses of all removed functions
        :rtype: set
        """

        functions_to_remove = {}

        all_func_addrs = sorted(set(functions.keys()))
        ij_by_funcaddr = defaultdict(list)  # unresolved indirect jumps indexed by function address
        for ij in self.indirect_jumps.values():
            if ij.jumpkind == "Ijk_Boring" and not ij.resolved_targets:
                ij_by_funcaddr[ij.func_addr].append(ij)

        for func_pos, func_addr in enumerate(all_func_addrs):
            if func_addr in functions_to_remove or func_addr not in ij_by_funcaddr:
                continue

            function = functions.get_by_addr(func_addr)

            # the functions to merge with must be locating between the unresolved basic block address and the endpoint
            # of the current function
            max_unresolved_jump_addr = 0
            for ij in ij_by_funcaddr[func_addr]:
                # it's not resolved
                # we should also make sure it's a jump, not a call
                max_unresolved_jump_addr = max(max_unresolved_jump_addr, ij.addr)

            if function.startpoint is None:
                continue

            startpoint_addr = function.startpoint.addr
            if not function.endpoints:
                # Function should have at least one endpoint
                continue
            endpoint_addr = max(a.addr for a in function.endpoints)
            the_endpoint = next(a for a in function.endpoints if a.addr == endpoint_addr)
            endpoint_addr += the_endpoint.size
            endpoint_addr = self._function_tail_end(function, endpoint_addr)

            # sanity check: startpoint of the function should not be greater than its endpoint
            if startpoint_addr >= endpoint_addr:
                continue
            if max_unresolved_jump_addr <= startpoint_addr or max_unresolved_jump_addr >= endpoint_addr:
                continue

            # scan forward from the endpoint to include any function-tail jumps
            # Here is an example:
            # loc_8049562:
            #       mov eax, ebp
            #       add esp, 3ch
            #       ...
            #       ret
            # loc_804956c:
            #       mov ebp, 3
            #       jmp loc_8049562
            # loc_8049573:
            #       mov ebp, 4
            #       jmp loc_8049562
            #
            last_addr = endpoint_addr
            while True:
                try:
                    # do not follow hooked addresses (such as SimProcedures)
                    if self.project.is_hooked(last_addr):
                        break

                    next_block = self._lift(last_addr)
                    next_block_irsb = next_block.vex_nostmt
                    if next_block_irsb.jumpkind not in ("Ijk_Boring", "Ijk_InvalICache"):
                        break
                    if not isinstance(next_block_irsb.next, pyvex.IRExpr.Const):
                        break
                    suc_addr = next_block_irsb.next.con.value
                    if (
                        max(startpoint_addr, the_endpoint.addr - 0x40)
                        <= suc_addr
                        < the_endpoint.addr + the_endpoint.size
                    ):
                        # increment the endpoint_addr
                        endpoint_addr = next_block.addr + next_block.size
                    else:
                        break

                    last_addr = next_block.addr + next_block.size

                except (SimTranslationError, SimMemoryError, SimIRSBError, SimEngineError):
                    break

            # find all functions that are between [ startpoint, endpoint ]

            should_merge = True
            functions_to_merge = set()
            i = func_pos + 1
            while i < len(all_func_addrs) and all_func_addrs[i] < endpoint_addr:
                f_addr = all_func_addrs[i]
                i += 1
                if f_addr == func_addr:
                    continue
                if f_addr in functions_to_remove:
                    # this function has already been merged with other functions before... it cannot be merged with
                    # this function anymore
                    should_merge = False
                    break
                if f_addr in predetermined_function_addrs:
                    # this function is a legit one. it shouldn't be removed/merged
                    should_merge = False
                    break
                # check all blocks in this function and make sure they are within the range
                f = functions[f_addr]
                if max_unresolved_jump_addr < f_addr < endpoint_addr and all(
                    max_unresolved_jump_addr < b_addr < endpoint_addr for b_addr in f.block_addrs
                ):
                    functions_to_merge.add(f_addr)
                else:
                    should_merge = False
                    break

            if not should_merge:
                # we shouldn't merge...
                continue

            for f_addr in functions_to_merge:
                functions_to_remove[f_addr] = func_addr

        # merge all functions
        for to_remove, merge_with in functions_to_remove.items():
            func_merge_with_addr = self._addr_to_funcaddr(merge_with, blockaddr_to_funcaddr, functions)

            for block_addr in functions[to_remove].block_addrs:
                blockaddr_to_funcaddr[block_addr] = func_merge_with_addr

            del functions[to_remove]

        return set(functions_to_remove.keys())

    def _function_tail_end(self, function, end: int) -> int:  # pylint:disable=unused-argument,no-self-use
        """
        The end of the code that belongs to ``function``, given ``end``, the end of its last endpoint: larger when a
        toolchain-specific rule knows of code past that endpoint. It delimits the function when the targets of its
        unresolved indirect jumps are merged into it.
        """
        return end

    def _is_mips_jump_through_t9(self, irsb: pyvex.IRSB) -> bool:
        """
        Test if a block ends with a MIPS jump through t9. Such a jump is a tail call, because PIC code computes gp from
        the address of the function in t9. For example, malloc in mips/libc.so.6 ends with a jump through t9 to the
        function at 0x484e00.

        :param irsb:    The block to test.
        :return:        True if the block ends with a jump through t9. False otherwise.
        """
        arch = self.project.arch
        return (
            isinstance(arch, (archinfo.ArchMIPS32, archinfo.ArchMIPS64))
            and irsb.jumpkind == "Ijk_Boring"
            and MipsElfFastResolver.jump_target_reg(irsb) == arch.registers["t9"][0]
        )

    def _process_irrational_function_starts(
        self, functions, predetermined_function_addrs, blockaddr_to_funcaddr: BlockAddrToFuncAddr
    ):
        """
        Functions that are identified via function prologues can be starting after the actual beginning of the function.
        For example, the following function (with an incorrect start) might exist after a CFG recovery:

        sub_8049f70:
          push    esi

        sub_8049f71:
          sub     esp, 0A8h
          mov     esi, [esp+0ACh+arg_0]
          mov     [esp+0ACh+var_88], 0

        If the following conditions are met, we will remove the second function and merge it into the first function:
        - The second function is not called by other code.
        - The first function has only one jumpout site, which points to the second function.
        - The jumpout site is not empty (e.g., the first function contains more than just nops and jumps), or it jumps
          over a loop body that belongs to the second function.

        :param FunctionManager functions:   All functions that angr recovers.
        :return:                            A set of addresses of all removed functions.
        :rtype:                             set
        """

        if isinstance(blockaddr_to_funcaddr, FunctionsBuilder):
            addr_pairs = self._irrational_start_candidates(blockaddr_to_funcaddr, predetermined_function_addrs)
        else:
            addrs = sorted(
                k for k in functions if not self.project.is_hooked(k) and not self.project.simos.is_syscall_addr(k)
            )
            addr_pairs = zip(addrs[:-1], addrs[1:])
        functions_to_remove = set()
        adjusted_cfgnodes = set()

        for addr_0, addr_1 in addr_pairs:
            if addr_1 in predetermined_function_addrs:
                continue
            if addr_0 in functions_to_remove:
                continue

            # first check: if there are no incoming edges to addr_1 or any non-boring edges to addr_1, skip
            cfgnode_1 = self.model.get_any_node(addr_1, force_fastpath=True)
            if cfgnode_1 is None:
                continue
            cfgnode_1_preds = self.model.get_predecessors_and_jumpkinds(cfgnode_1, excluding_fakeret=True)
            if not cfgnode_1_preds:
                continue
            abort = False
            for _, jumpkind in cfgnode_1_preds:
                if jumpkind != "Ijk_Boring":
                    abort = True
                    break
            if abort:
                continue

            if isinstance(functions, RecoveryFunctionManager):
                # the checks on the blocks and the jumpout sites of the function below, without a function view
                graph_0 = functions.store.graph(addr_0)
                if graph_0.local_count() == 0 or len(graph_0.sites(SiteKind.JUMPOUT)) != 1:
                    continue

            func_0 = functions.get_by_addr(addr_0)

            if len(func_0.block_addrs_set) >= 1:
                if len(func_0.jumpout_sites) != 1:
                    continue
                block_node = func_0.jumpout_sites[0]
                if block_node is None:
                    continue
                if block_node.size == 0:
                    # skip empty blocks (that are usually caused by lifting failures)
                    continue
                block = func_0.get_block(block_node.addr, block_node.size)
                # Skip alignment blocks
                if self._is_noop_block(self.project.arch, block):
                    continue
                if (
                    self.project.arch.capstone_support
                    and block.capstone.insns
                    and all(self._is_noop_insn(insn) for insn in block.capstone.insns)
                ):
                    continue
                if block.vex_nostmt.jumpkind not in ("Ijk_Boring", "Ijk_InvalICache"):
                    continue
                irsb = self._lift(block_node.addr, size=block_node.size).vex
                if self._is_mips_jump_through_t9(irsb):
                    # The first function ends with a tail call to the second function
                    continue
                # When the code right after the first function belongs to the second function, the first function is
                # the entry of a loop and jumps over the loop body to the loop condition. For example, skip_whitespace
                # in mips/busybox starts at 0x43a5fc with a jump to the loop condition at 0x43a608, which jumps back to
                # the loop body at 0x43a604.
                block_end = block_node.addr + block_node.size
                jumps_over_loop_body = (
                    len(func_0.block_addrs_set) == 1
                    and block_end < addr_1
                    and block_end in functions.get_by_addr(addr_1).block_addrs_set
                )
                if not jumps_over_loop_body and all(isinstance(stmt, pyvex.stmt.IMark) for stmt in irsb.statements):
                    # the first block is empty
                    continue

                # does the first block transition to the next function?
                transition_found = False
                out_edges = list(func_0.transition_graph.out_edges(block_node, data=True))
                for _, dst_node, data in out_edges:
                    if (
                        dst_node.addr == addr_1
                        and data.get("type", None) == "transition"
                        and data.get("outside", False) is True
                    ):
                        transition_found = True
                        break

                if not transition_found:
                    continue

                cfgnode_0 = self.model.get_any_node(block_node.addr, force_fastpath=True)
                if cfgnode_0 is None:
                    continue

                # who's jumping to or calling cfgnode_1?
                func_1 = functions[addr_1]
                abort = False
                for pred, jumpkind in cfgnode_1_preds:
                    if pred.addr in func_0.block_addrs_set and jumpkind == "Ijk_Boring":
                        # this is the transition from function 0
                        continue
                    if pred.addr in func_1.block_addrs_set:
                        # this is a transition from function 1 itself
                        continue
                    # found an unexpected edge. give up
                    abort = True
                    break
                if abort:
                    continue

                # Merge functions addr_0 and addr_1
                l.debug("Merging function %#x into %#x.", addr_1, addr_0)

                cfgnode_1_merged = False
                # we only merge two CFG nodes if the first one does not end with a branch instruction and there are no
                # other predecessors to CFG node addr_1
                if len(func_0.block_addrs_set) == 1 and len(out_edges) == 1 and len(cfgnode_1_preds) <= 1:
                    outedge_src, outedge_dst, outedge_data = out_edges[0]
                    if (
                        outedge_src.addr == cfgnode_0.addr
                        and outedge_src.size == cfgnode_0.size
                        and outedge_dst.addr == cfgnode_1.addr
                        and cfgnode_0.addr + cfgnode_0.size == cfgnode_1.addr
                        and outedge_data.get("type", None) == "transition"
                        and outedge_data.get("stmt_idx", None) == DEFAULT_STATEMENT
                    ):
                        cfgnode_1_merged = True
                        self._merge_cfgnodes(cfgnode_0, cfgnode_1)
                        adjusted_cfgnodes.add(cfgnode_0)
                        adjusted_cfgnodes.add(cfgnode_1)

                # Merge the two functions
                func_1 = functions[addr_1]
                for block_addr in func_1.block_addrs:
                    if block_addr == addr_1 and cfgnode_1_merged:
                        # Skip addr_1 (since it has been merged to the preceding block)
                        continue
                    func_merge_with_addr = self._addr_to_funcaddr(addr_0, blockaddr_to_funcaddr, functions)
                    blockaddr_to_funcaddr[block_addr] = func_merge_with_addr

                functions_to_remove.add(addr_1)

        for to_remove in functions_to_remove:
            del functions[to_remove]

        return functions_to_remove, adjusted_cfgnodes

    @staticmethod
    def _irrational_start_candidates(
        builder: FunctionsBuilder, predetermined_function_addrs: set[int]
    ) -> Iterator[tuple[int, int]]:
        """
        The pairs of adjacent functions that _process_irrational_function_starts() must look at. The FunctionsBuilder
        runs the checks on the CFG nodes and on the graph of the first function for each pair when the pair is
        reached, because merging two CFG nodes updates the CFG.
        """
        builder.begin_irrational_starts(predetermined_function_addrs)
        pos = 0
        while (candidate := builder.next_irrational_start(pos)) is not None:
            idx, addr_0, addr_1 = candidate
            yield addr_0, addr_1
            pos = idx + 1

    def _process_jump_table_targeted_functions(
        self, functions, predetermined_function_addrs, blockaddr_to_funcaddr
    ) -> set[int]:
        """
        Sometimes compilers will optimize "cold" code regions, make them separate functions, mark them as cold, which
        conflicts with how angr handles jumps to these functions (because they weren't functions to start with). Here
        is an example (in function version_etc_arn() from gllib)::

        switch (n_authors) {
          case 0:
            abort();
          case 1:
            ...
        }

        GCC may decide to move the `abort();` block under case 0 into a separate function (usually named
        "version_etc_arn_cold") and mark it as "cold." When loading function hints from eh frame is enabled, this
        function will be identified, and the recovered switch-case structure will have a jump to a function. It's
        usually not a problem until we need to decompile this function, where (at least for now) angr decompiler
        requires all switch-case entry blocks must belong to the same function.

        The temporary solution is identifying functions that (a) have no call predecessors, and (b) are used as
        jump targets for identified jump tables. Remove these functions so that they can be treated as part of the
        source function where the corresponding jump table belongs.

        A jump table may also be a table of function pointers that is dispatched with a tail call, such as a decoder
        that ends every handler in `return table[byte](d)`. Its targets are ordinary functions: they return on their
        own and never jump back into the body of the function that owns the table, while a cold part either does not
        return or jumps back into that body. Two kinds of evidence say a table holds such functions, and its targets
        are then kept as function starts, or created when tracing folded them into the dispatcher:

        - .eh_frame: once one target of a table is such a function, every target that .eh_frame records as a function
          start is one too, even one that never returns, unless it evidently continues another function (it jumps
          into the body of an owner of the table, or has blocks inside another function's FDE). Targets without an FDE
          are left alone: they are blocks, such as the cases of a switch. A target that was absorbed as a cold part is
          such a function when a jump through the table explains why it was absorbed, as it does when only one
          function dispatches through the table.
        - The table itself, without unwind data: a compiler writes a switch table as offsets, or as pointers that are
          not relocated; an array of function pointers written by the program is a table of pointers that the loader
          relocates. Its targets must also start where functions start: aligned, entered the way a function is (see
          _entered_like_a_function), not inside a function that trusted .eh_frame records, and none of them may
          evidently continue another function.

        The labels of a computed goto are a relocated pointer table too. Most of them use the state of their function
        and fail the entry check, and with trusted .eh_frame all of them lie inside their function's FDE. Without
        unwind data, a label that is aligned like a function and uses no state of its function (`op: return 10;`) is
        indistinguishable from a function, and is made one.
        """

        jumptable_entries: set[int] = set()
        jumptable_owners: dict[int, set[int]] = defaultdict(set)
        for jt in self.model.jump_tables.values():
            assert jt.jumptable_entries is not None
            jumptable_entries |= set(jt.jumptable_entries)
            for entry in jt.jumptable_entries:
                jumptable_owners[entry].add(jt.func_addr)

        if not jumptable_entries:
            return set()

        dispatched_entries: set[int] = set()
        entered: dict[int, bool] = {}
        continues_another: dict[int, bool] = {}

        def continues_another_function(entry: int) -> bool:
            # evidence against a target, which the other targets of its table do not outweigh
            if entry not in continues_another:
                # a target that is not a function (folded into its dispatcher, or an FDE start absorbed as a cold part
                # and retaken only because the table explains why it was absorbed) has nothing recorded against it
                continues_another[entry] = functions.contains_addr(entry) and self._continues_another_function(
                    functions, entry, jumptable_owners[entry]
                )
            return continues_another[entry]

        # with unwind data: only .eh_frame function starts can be function pointers dispatched through a table
        fde_starts = self._eh_frame_function_starts(jumptable_entries, entered, functions)
        if fde_starts:
            is_tail_dispatched: dict[int, bool] = {}

            def tail_dispatched(entry: int) -> bool:
                if entry not in is_tail_dispatched:
                    if functions.contains_addr(entry):
                        is_tail_dispatched[entry] = self._is_tail_dispatched_function(
                            functions, entry, jumptable_owners[entry]
                        )
                    else:
                        # when only one function jumps through the table, every target was absorbed as a cold part
                        # of it; the reasons recorded then say whether it returns and stays out of its owner
                        is_tail_dispatched[entry] = self._eh_frame_chunk_explained_by_table(entry, functions)
                return is_tail_dispatched[entry]

            for jt in self.model.jump_tables.values():
                assert jt.jumptable_entries is not None
                entries = set(jt.jumptable_entries) & fde_starts
                if any(tail_dispatched(entry) for entry in entries):
                    # the other targets are functions too, even those that never return, unless they continue
                    # another function
                    dispatched_entries |= {entry for entry in entries if not continues_another_function(entry)}

        # without unwind data: a relocated table of pointers to function entries is an array of function pointers
        relocated_addrs: dict[Any, set[int]] = {}
        checked_tables: set[tuple] = set()
        for ij in self.model.jump_tables.values():
            for info in ij.jumptables:
                if info.addr is None or info.entries_guessed:
                    continue
                entries = frozenset(info.entries)
                # the same table may be resolved with different bounds at different jump sites
                table_key = (info.addr, info.size, info.entry_size, entries)
                if table_key in checked_tables:
                    continue
                checked_tables.add(table_key)
                if (
                    len(entries) >= 2
                    and not entries <= dispatched_entries
                    and self._is_relocated_pointer_table(info, relocated_addrs)
                    and all(entry % self.FUNCTION_POINTER_TABLE_ALIGNMENT == 0 for entry in entries)
                    and not any(self._eh_frame_denies_function_start(entry, functions) for entry in entries)
                    and not any(continues_another_function(entry) for entry in entries)
                    and all(self._entered_like_a_function(entry, entered) for entry in entries)
                ):
                    dispatched_entries |= entries

        # a target that tracing folded into its dispatcher becomes a function start
        for entry in dispatched_entries:
            if not functions.contains_addr(entry) and self.model.get_any_node(entry, force_fastpath=True):
                functions.function(addr=entry, create=True)

        functions_to_remove = set()

        for func_addr in functions:
            if func_addr in predetermined_function_addrs or func_addr in dispatched_entries:
                continue
            if func_addr in jumptable_entries:
                # is there any call edge pointing to it?
                func_node = self.model.get_any_node(func_addr, force_fastpath=True)
                if func_node is not None:
                    in_edges = self.graph.in_edges(func_node, data=True)
                    has_transition_pred = None
                    has_non_transition_pred = None
                    for _, _, data in in_edges:
                        if data.get("jumpkind", None) == "Ijk_Boring":
                            has_transition_pred = True
                        else:
                            has_non_transition_pred = True
                    if has_transition_pred is True and not has_non_transition_pred:
                        # all predecessors are transition-only
                        # remove this function
                        functions_to_remove.add(func_addr)

        for to_remove in functions_to_remove:
            del functions[to_remove]
            if to_remove in blockaddr_to_funcaddr:
                del blockaddr_to_funcaddr[to_remove]

        return functions_to_remove

    # Function starts in an array of function pointers are at least this aligned; GCC and Clang align functions to 16
    # bytes by default. This requirement only removes candidates, costing some recall (e.g., -Os); it does not make the
    # rule exact, since labels can be aligned too (-falign-labels).
    FUNCTION_POINTER_TABLE_ALIGNMENT = 16

    def _is_relocated_pointer_table(self, info, relocated_addrs: dict) -> bool:
        """
        Checks if a jump table is a table of pointers that the loader relocates. A compiler writes a switch table as
        offsets, or, in code that is not position-independent, as pointers that are not relocated; a relocated table of
        pointers is an array written by the program.

        :param info:            The JumptableInfo to check.
        :param relocated_addrs: A cache of relocated addresses per loaded object.
        :return:                True if the table holds pointer-sized entries and every entry is relocated.
        """

        if info.addr is None or info.entry_size != self.project.arch.bytes:
            return False
        slots = info.size // info.entry_size
        if slots < 1:
            return False
        obj = self.project.loader.find_object_containing(info.addr)
        if obj is None or not obj.pic:
            return False
        if obj not in relocated_addrs:
            relocated_addrs[obj] = {reloc.rebased_addr for reloc in obj.relocs}
        addrs = relocated_addrs[obj]
        return all(info.addr + i * info.entry_size in addrs for i in range(slots))

    def _entered_like_a_function(self, addr: int, cache: dict[int, bool] | None = None) -> bool:
        """
        Checks if the block at `addr` is entered the way a function is, rather than continuing the code that jumped to
        it. At its entry a function holds meaningful values only in its argument registers, the stack pointer and the
        return address. Before writing all of it, it uses no other general-purpose register and no condition flags,
        except to spill a register into its own frame or the register home area of the calling convention (saving a
        callee-saved register, or pushing a scratch register to align the stack). It reads nothing from its caller's
        stack, or from below the stack pointer it was entered with, that it did not write itself, and it uses the
        return address only to return. A switch case or the label of a computed goto continues its function, so it
        typically uses values that its function left in registers, in the flags or on the stack (including the red
        zone below the stack pointer, and the slot at the stack pointer where a function finds its return address).

        Stack arguments are part of the caller's stack, so a function that loads one in its first block is rejected
        too, as is one that reads a register the calling convention does not list as an argument (the vector count in
        `al` of a variadic AMD64 function, `t9` of MIPS PIC code). These rejections cost recall. The check cannot
        reject a block that uses no state of the code that jumped to it, such as a label that only sets the return
        value and returns. Only the first block is checked, so state that is first used in a later block is not seen,
        and vector registers and statements other than register and memory accesses are not checked.

        The check is only made on architectures where it has been measured (_ENTRY_CHECK_ARCHS); elsewhere it answers
        no, which turns off the rules that rely on it.

        :param addr:    Address of the block.
        :param cache:   Results of earlier checks, by address.
        :return:        True if the block is entered like a function.
        """

        if cache is not None and addr in cache:
            return cache[addr]
        result = self._check_entered_like_a_function(addr)
        if cache is not None:
            cache[addr] = result
        return result

    # VEX keeps the condition flags of these architectures as a lazily evaluated thunk in these registers
    _VEX_FLAG_THUNK_REGS = ("cc_op", "cc_dep1", "cc_dep2", "cc_ndep")
    # architectures on which the entry check, and the 16-byte alignment of function starts, have been measured
    _ENTRY_CHECK_ARCHS = frozenset({"AMD64"})

    def _check_entered_like_a_function(self, addr: int) -> bool:
        from angr.calling_conventions import SimRegArg, default_cc_for_project  # pylint:disable=import-outside-toplevel

        arch = self.project.arch
        if arch.name not in self._ENTRY_CHECK_ARCHS:
            return False
        cc = default_cc_for_project(self.project)
        if cc is None:
            return False
        try:
            irsb = self.project.factory.block(addr).vex
        except (SimEngineError, SimMemoryError, SimTranslationError):
            return False
        if irsb.jumpkind == "Ijk_NoDecode":
            return False

        live_at_entry = {arch.sp_offset, arch.ip_offset}
        live_at_entry |= {arch.registers[name][0] for name in cc.ARG_REGS if name in arch.registers}
        if isinstance(cc.RETURN_ADDR, SimRegArg) and cc.RETURN_ADDR.reg_name in arch.registers:
            live_at_entry.add(arch.registers[cc.RETURN_ADDR.reg_name][0])
        tracked_bytes = {
            offset
            for reg in arch.register_list
            if reg.general_purpose and reg.vex_offset not in live_at_entry
            for offset in range(reg.vex_offset, reg.vex_offset + reg.size)
        }
        flag_bytes = {
            offset
            for name in self._VEX_FLAG_THUNK_REGS
            if name in arch.registers
            for offset in range(arch.registers[name][0], arch.registers[name][0] + arch.registers[name][1])
        }
        # the stack pointer's offset from its value at entry: the caller's stack starts at the stack arguments, and
        # the register home area (if any) above the return address may be used by the callee
        caller_stack = cc.STACKARG_SP_DIFF
        spill_limit = cc.STACKARG_SP_DIFF + getattr(cc, "STACKARG_SP_BUFF", 0)

        # Every register byte and stack byte either holds a value independent of the state at entry ("clean"), or
        # still depends on it. Values that depend on it are tracked through temporaries, registers and stack slots:
        # a register spilled to the stack and loaded back is the same value, and so are flags carried in the thunk.
        clean_regs: set[int] = set()  # register bytes written with values independent of the state at entry
        entry_values: set[int] = set()  # tmps that depend on a tracked register's value at entry
        flag_values: set[int] = set()  # tmps that depend only on the condition flags at entry
        origins: dict[int, tuple[int, int]] = {}  # tmp -> (offset, size) of the register whose entry value it is
        sp_offsets: dict[int, int] = {}  # tmp -> its offset from the stack pointer at entry
        sp_offset: int | None = 0  # the current stack pointer's offset from its value at entry, if known
        clean_stack: set[int] = set()  # stack bytes this block stored values independent of the state at entry to
        spilled_stack: dict[int, tuple[int, int, int] | None] = {}  # stack byte -> (register, size, base) spilled there
        return_addresses: set[int] = set()  # tmps loaded from the return address slot before this block wrote it

        def uses(expr) -> list[int]:
            return [e.tmp for e in expr.child_expressions if isinstance(e, pyvex.expr.RdTmp)] + (
                [expr.tmp] if isinstance(expr, pyvex.expr.RdTmp) else []
            )

        def uses_entry_value(expr, allow_return_address: bool = False) -> bool:
            return any(
                tmp in entry_values or tmp in flag_values or (tmp in return_addresses and not allow_return_address)
                for tmp in uses(expr)
            )

        def byte_range(offset: int, ty_bits: int) -> range:
            return range(offset, offset + ty_bits // 8)

        def stack_offset(expr) -> int | None:
            return sp_offsets.get(expr.tmp) if isinstance(expr, pyvex.expr.RdTmp) else None

        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.stmt.WrTmp):
                data = stmt.data
                if isinstance(data, pyvex.expr.Get):
                    read = byte_range(data.offset, pyvex.get_type_size(data.ty))
                    if data.offset == arch.sp_offset:
                        if sp_offset is not None:
                            sp_offsets[stmt.tmp] = sp_offset
                    elif any(offset in tracked_bytes and offset not in clean_regs for offset in read):
                        entry_values.add(stmt.tmp)
                        origins[stmt.tmp] = (data.offset, len(read))
                    elif any(offset in flag_bytes and offset not in clean_regs for offset in read):
                        flag_values.add(stmt.tmp)
                    continue
                if isinstance(data, pyvex.expr.Load):
                    if uses_entry_value(data.addr):
                        return False
                    offset = stack_offset(data.addr)
                    if offset is not None:
                        read = byte_range(offset, pyvex.get_type_size(data.ty))
                        unwritten = [pos for pos in read if pos not in clean_stack and pos not in spilled_stack]
                        if any(pos < 0 or pos >= caller_stack for pos in unwritten):
                            # at or above the stack arguments: the caller's stack; below the stack pointer at entry:
                            # the frame or red zone of the code that jumped here
                            return False
                        if unwritten:
                            # the return address, which may only be returned to
                            return_addresses.add(stmt.tmp)
                        spills = {spilled_stack[pos] for pos in read if pos in spilled_stack}
                        if spills:
                            # loading a spilled register back gives its value at entry again, but only a load of the
                            # whole spill, with none of its bytes overwritten since, gives back the register itself
                            entry_values.add(stmt.tmp)
                            spill = next(iter(spills))
                            if (
                                len(spills) == 1
                                and spill is not None
                                and spill[2] == offset
                                and spill[1] == len(read)
                                and all(pos in spilled_stack for pos in read)
                            ):
                                origins[stmt.tmp] = (spill[0], spill[1])
                    continue
                if (
                    isinstance(data, pyvex.expr.Binop)
                    and data.op.startswith(("Iop_Add", "Iop_Sub"))
                    and stack_offset(data.args[0]) is not None
                    and isinstance(data.args[1], pyvex.expr.Const)
                ):
                    # VEX writes a negative displacement as an unsigned constant: rsp - 8 is Add64(rsp, 0xff..f8)
                    con = data.args[1].con
                    delta = con.value - (1 << con.size) if con.value >> (con.size - 1) else con.value
                    sp_offsets[stmt.tmp] = stack_offset(data.args[0]) + (delta if "Add" in data.op else -delta)
                if any(tmp in entry_values or tmp in return_addresses for tmp in uses(data)):
                    return False
                if any(tmp in flag_values for tmp in uses(data)):
                    flag_values.add(stmt.tmp)
            elif isinstance(stmt, pyvex.stmt.Put):
                target = byte_range(stmt.offset, stmt.data.result_size(irsb.tyenv))
                if uses_entry_value(stmt.data):
                    tmp = stmt.data.tmp if isinstance(stmt.data, pyvex.expr.RdTmp) else None
                    carried_flags = tmp in flag_values and all(offset in flag_bytes for offset in target)
                    # putting a register's value at entry back into it restores it (pop rbx after push rbx)
                    restored = tmp in origins and origins[tmp] == (stmt.offset, len(target))
                    if not (carried_flags or restored):
                        return False
                    # the register still holds the state at entry
                    clean_regs.difference_update(target)
                else:
                    clean_regs.update(target)
                if stmt.offset == arch.sp_offset:
                    sp_offset = stack_offset(stmt.data)
            elif isinstance(stmt, pyvex.stmt.Store):
                if uses_entry_value(stmt.addr):
                    return False
                offset = stack_offset(stmt.addr)
                written = byte_range(offset, stmt.data.result_size(irsb.tyenv)) if offset is not None else range(0)
                if uses_entry_value(stmt.data):
                    # spilling a register's value at entry into its own frame or the home area saves it (push rbx,
                    # or push rax to align the stack); storing it anywhere else, including over the return address,
                    # uses it
                    if offset is None or not (
                        written.stop <= 0 or (written.start >= caller_stack and written.stop <= spill_limit)
                    ):
                        return False
                    tmp = stmt.data.tmp if isinstance(stmt.data, pyvex.expr.RdTmp) else None
                    origin = origins.get(tmp)
                    for pos in written:
                        clean_stack.discard(pos)
                        spilled_stack[pos] = (*origin, offset) if origin is not None else None
                else:
                    for pos in written:
                        clean_stack.add(pos)
                        spilled_stack.pop(pos, None)
            elif isinstance(stmt, pyvex.stmt.Exit) and uses_entry_value(stmt.guard):
                return False
        # the return address may only be returned to
        return not uses_entry_value(irsb.next, allow_return_address=irsb.jumpkind == "Ijk_Ret")

    def _eh_frame_function_starts(self, candidates: set[int], entered: dict[int, bool], functions) -> set[int]:
        """
        Function starts recorded in .eh_frame that this analysis trusts as function boundaries, among `candidates`.
        Nothing by default; CFGFast trusts ELF FDEs when eh_frame and eh_frame_boundaries are enabled.

        :param candidates:  Addresses to consider.
        :param entered:     A cache for _entered_like_a_function.
        :param functions:   The function manager being rebuilt, which knows which functions never return.
        :return:            A set of function start addresses.
        """

        return set()

    def _eh_frame_chunk_explained_by_table(self, addr: int, functions) -> bool:
        """
        Checks if `addr` is an FDE start that was absorbed as a cold part only for a reason that a jump through a table
        explains: it returns, and it does not jump back into the function it was absorbed into. Never by default;
        CFGFast trusts ELF FDEs when eh_frame and eh_frame_boundaries are enabled.

        :param addr:        The address to check.
        :param functions:   The function manager being rebuilt, which knows which functions never return.
        :return:            True if `addr` is such an absorbed FDE start.
        """

        return False

    def _eh_frame_start_containing(self, addr: int) -> int | None:
        """
        The start of the trusted FDE that contains `addr` after its start, if any. None by default; CFGFast trusts ELF
        FDEs when eh_frame and eh_frame_boundaries are enabled.

        :param addr:    The address to look up.
        :return:        The FDE start, or None.
        """

        return None

    def _eh_frame_denies_function_start(self, addr: int, functions) -> bool:
        """
        Checks if trusted .eh_frame says that `addr` is not a function start: it lies inside an FDE after its start, or
        it is an FDE start that was absorbed as a cold part for a reason that a table cannot explain. Unwind data that
        is missing, or says nothing about `addr`, denies nothing. Never by default; CFGFast trusts ELF FDEs when
        eh_frame and eh_frame_boundaries are enabled.

        :param addr:        The address to check.
        :param functions:   The function manager being rebuilt, which knows which functions never return.
        :return:            True if trusted unwind data says that `addr` is not a function start.
        """

        return False

    def _is_tail_dispatched_function(self, functions, func_addr: int, owners: set[int]) -> bool:
        """
        Checks if a function, who is a jump table target, is dispatched by a tail-call. Such functions should not be
        treated as a "cold" function thunk and merged into its caller.

        :param functions:   The function manager being rebuilt.
        :param func_addr:   Address of the jump-table-targeted function.
        :param owners:      Addresses of the functions that own the jump tables reaching it.
        :return:            True if the function returns, none of its blocks jumps into the body of an owner, and none
                            of its blocks lies inside the FDE of another function.
        """

        if functions.is_func_nonreturning(func_addr):
            return False
        return not self._continues_another_function(functions, func_addr, owners)

    def _continues_another_function(self, functions, func_addr: int, owners: set[int]) -> bool:
        """
        Checks if a jump-table-targeted function is evidently part of another function: one of its blocks jumps into
        the body of a function that owns a table reaching it, or one of its blocks, or a block it jumps to, lies inside
        the FDE of another function.

        :param functions:   The function manager being rebuilt.
        :param func_addr:   Address of the jump-table-targeted function.
        :param owners:      Addresses of the functions that own the jump tables reaching it.
        :return:            True if it continues another function.
        """

        func = functions.get_by_addr(func_addr)
        owners = owners - {func_addr}
        for block_addr in func.block_addrs_set:
            if self._inside_another_fde(functions, func_addr, block_addr):
                return True
            for node in self.model.nodes_by_addr(block_addr):
                for succ, jumpkind in self.model.get_successors_and_jumpkinds(node):
                    if jumpkind != "Ijk_Boring":
                        continue
                    # jumping to another function's entry is a tail call, not a jump back into its body
                    if succ.function_address in owners and not functions.contains_addr(succ.addr):
                        return True
                    if self._inside_another_fde(functions, func_addr, succ.addr):
                        return True
        return False

    def _inside_another_fde(self, functions, func_addr: int, addr: int) -> bool:
        """
        Checks if `addr` lies inside the trusted FDE of a function other than `func_addr`, after that function's start.
        Code that holds such a block, or jumps to one, continues that function: a cold part jumps back into the
        function it was split from, and tracing may give it the blocks it jumps to. That function need not own the
        table that reaches the cold part. Two functions may share one cold part, and a case label that one object
        leaves empty at the end of its cold section has the address of the cold part that the next object starts its
        cold section with.

        :param functions:   The function manager.
        :param func_addr:   The function `addr` belongs to or is jumped to from.
        :param addr:        The address to check.
        :return:            True if `addr` lies inside the FDE of another function.
        """

        fde_start = self._eh_frame_start_containing(addr)
        return fde_start is not None and fde_start != func_addr and functions.contains_addr(fde_start)

    @overload
    def _addr_to_funcaddr(
        self,
        addr: int,
        blockaddr_to_funcaddr: BlockAddrToFuncAddr,
        known_functions: FunctionManager,
    ) -> int: ...

    @overload
    def _addr_to_funcaddr(
        self,
        addr: SootAddressDescriptor,
        blockaddr_to_funcaddr: BlockAddrToFuncAddr,
        known_functions: FunctionManager,
    ) -> SootMethodDescriptor: ...

    def _addr_to_funcaddr(
        self, addr: AddressType, blockaddr_to_funcaddr: BlockAddrToFuncAddr, known_functions: FunctionManager
    ) -> MethodType:
        """
        Convert a block address to its function address, and store the mapping in the blockaddr_to_funcaddr dict. If
        this is the first time encountering the block, we load or create the function for the function manager of the
        current knowledge base. If the block is known to be part of a function, just return the address of that
        function.

        :param addr:                    Address of the block to convert.
        :param blockaddr_to_funcaddr:   A mapping between block addresses to their function addresses.
        :param known_functions:         A mapping of known functions. We use it read-only.
        :return:    The address of the function that the block belongs to.
        """

        if isinstance(blockaddr_to_funcaddr, FunctionsBuilder):
            return blockaddr_to_funcaddr.addr_to_funcaddr(addr)  # type:ignore[return-value]
        if addr in blockaddr_to_funcaddr:
            f_addr = blockaddr_to_funcaddr[addr]
        else:
            is_syscall = self.project.simos.is_syscall_addr(addr)

            n = self.model.get_any_node(addr, is_syscall=is_syscall, force_fastpath=True)
            node = addr if n is None else self._to_snippet(n)

            if isinstance(addr, SootAddressDescriptor):
                addr = addr.method

            self.kb.functions.add_node(addr, node, syscall=is_syscall)
            f = self.kb.functions.function(addr=addr)
            assert f is not None
            f_addr = f.addr

            # copy over existing metadata
            function_is_returning = False
            if known_functions.contains_addr(addr):
                kf_meta = known_functions.get_by_addr(addr, meta_only=True)
                f.is_plt = kf_meta.is_plt
                f.info = kf_meta.info.copy(f)
                self._clear_function_x87_info(f)
                if kf_meta.returning:
                    f.returning = True
                    function_is_returning = True

            blockaddr_to_funcaddr[addr] = addr

            if not function_is_returning and self._updated_nonreturning_functions is not None:
                # We will rerun function feature analysis on this function later. Add it to
                # self._updated_nonreturning_functions so it can be picked up by function feature analysis later.
                self._updated_nonreturning_functions.add(addr)

        return f_addr

    def _is_tail_call_optimization(
        self,
        g: SpillingCFG,
        src_addr,
        dst_addr,
        src_function,
        all_edges: list[tuple[K, K, Any]],
        known_functions,
        blockaddr_to_funcaddr: dict[Any, Any],
    ):
        """
        If source and destination belong to the same function, and the following criteria apply:
        - source node has only one default exit
        - destination is not one of the known functions
        - destination does not belong to another function, or destination belongs to the same function that
          source belongs to
        - at the end of the block, the SP offset is 0
        - for all other edges that are pointing to the destination node, their source nodes must only have one default
          exit, too

        :return:    True if it is a tail-call optimization. False otherwise.
        :rtype:     bool
        """

        def _has_more_than_one_exit(node_):
            # Do not consider FakeRets as counting as multiple exits here.
            out_edges = [e for e in g.out_edges(node_) if g.get_edge_data(*e)["jumpkind"] != "Ijk_FakeRet"]
            return len(out_edges) > 1

        if len(all_edges) == 1 and dst_addr != src_addr:
            the_edge = all_edges[0]
            _, dst_key, data = the_edge
            if data.get("stmt_idx", None) != DEFAULT_STATEMENT:
                return False

            # relift the source node to make sure it's not a fall-through target
            full_src_node = self.project.factory.block(src_addr)
            if full_src_node.size >= VEX_IRSB_MAX_SIZE or full_src_node.instructions >= VEX_IRSB_MAX_INST:
                # we are probably hitting the max-block limit in VEX
                return False
            if full_src_node.addr <= dst_addr < full_src_node.addr + full_src_node.size:
                return False

            dst = g.get_node_by_key(dst_key)
            dst_in_edges = g.in_edges(dst, data=True)
            if len(dst_in_edges) > 1:
                # there are other edges going to the destination node. check all edges to make sure all source nodes
                # only have one default exit
                if any(data.get("stmt_idx", None) != DEFAULT_STATEMENT for _, _, data in dst_in_edges):
                    # some nodes are jumping to the destination node via non-default edges. skip.
                    return False
                if any(_has_more_than_one_exit(src_) for src_, _, _ in dst_in_edges):
                    # at least one source node has more than just the default exit. skip.
                    return False

            candidate = False
            if dst_addr in known_functions:
                # dst_addr cannot be the same as src_function.addr. Pass
                pass
            elif dst_addr in blockaddr_to_funcaddr:
                # it seems that we already know where this function should belong to. Pass.
                dst_funcaddr = blockaddr_to_funcaddr[dst_addr]
                if dst_funcaddr == src_function.addr:
                    # they belong to the same function right now, but they'd better not
                    candidate = True
                    # treat it as a tail-call optimization
            else:
                # we don't know where it belongs to
                # treat it as a tail-call optimization
                candidate = True

            if candidate:
                # we have two strategies; for small functions, we run SPTracker on the entire function and see if the
                # stack pointer changes or not; for large functions, we simply detect how far away we jump as well as
                # if there are any other functions identified between the source and the destination.
                if len(src_function.block_addrs_set) <= 10:
                    regs = {self.project.arch.sp_offset}
                    if hasattr(self.project.arch, "bp_offset") and self.project.arch.bp_offset is not None:
                        regs.add(self.project.arch.bp_offset)
                    sptracker = self.project.analyses[StackPointerTracker].prep()(
                        src_function, regs, track_memory=self._sp_tracking_track_memory
                    )
                    sp_delta = sptracker.offset_after_block(src_addr, self.project.arch.sp_offset)
                    if sp_delta == 0:
                        return True
                else:
                    # large function; to speed things up, we don't track sp
                    minaddr, maxaddr = None, None
                    if dst_addr - src_addr >= 0x100:
                        minaddr = src_addr
                        maxaddr = dst_addr
                    elif dst_addr < src_addr:
                        # jumping back; is it jumping beyond the function header?
                        src_funcaddr = blockaddr_to_funcaddr[src_addr]
                        if dst_addr < src_funcaddr and src_funcaddr - dst_addr >= 0x100:
                            minaddr = dst_addr
                            maxaddr = src_funcaddr

                    if minaddr is not None and maxaddr is not None:
                        # are there other function in between?
                        funcaddrs_in_between = list(
                            known_functions.function_map.irange(minimum=minaddr + 1, maximum=maxaddr - 1)
                        )
                        funcs_in_between = [known_functions.get_by_addr(a) for a in funcaddrs_in_between]
                        funcs_in_between = [func for func in funcs_in_between if not func.is_alignment]
                        if len(funcs_in_between) >= 3:
                            return True

        return False

    def _graph_bfs_custom(
        self,
        g: SpillingCFG,
        starts: list[K],
        callback: Callable,
        blockaddr_to_funcaddr: dict[Any, Any],
        known_functions: FunctionManager,
        traversed_cfg_node_keys: set | None = None,
    ) -> None:
        """
        A customized control flow graph BFS implementation with the following rules:
        - Call edges are not followed.
        - Syscall edges are not followed.

        :param g:           The graph.
        :param starts:      A collection of beginning nodes keys to start graph traversal.
        :param callback:    Callback function for each edge and node keys.
        :param blockaddr_to_funcaddr: A mapping between block addresses to function addresses.
        :param known_functions: Already recovered functions.
        :param traversed_cfg_node_keys: A set of CFG node keys that are traversed before.
        """

        stack = OrderedSet(starts)
        traversed = set() if traversed_cfg_node_keys is None else traversed_cfg_node_keys

        while stack:
            node_key: K = stack.pop(last=False)
            node_addr = block_key_to_addr(node_key)

            if node_key in traversed:
                continue

            traversed.add(node_key)

            if self.model.node_addr_has_return(node_addr):
                callback(g, node_key, None, {"jumpkind": "Ijk_Ret"}, blockaddr_to_funcaddr, known_functions, None)
            # NOTE: A block that has_return CAN have successors that aren't the return.
            # This is particularly the case for ARM conditional instructions.  Yes, conditional rets are a thing.

            if g.out_degree_by_key(node_key) == 0:
                # it's a single node
                callback(g, node_key, None, None, blockaddr_to_funcaddr, known_functions, None)

            else:
                all_out_edges = list(g.out_edges_by_key(node_key, data=True))
                for _, dst_key, data in all_out_edges:
                    callback(g, node_key, dst_key, data, blockaddr_to_funcaddr, known_functions, all_out_edges)

                    jumpkind = data.get("jumpkind", "")
                    if (not (jumpkind in ("Ijk_Call", "Ijk_Ret") or jumpkind.startswith("Ijk_Sys"))) and (
                        dst_key not in stack and dst_key not in traversed
                    ):
                        stack.add(dst_key)

    def _is_single_jump_block(self, node: CFGNode, target_addr: int) -> bool:
        """
        Test if a block with one successor has no other instructions than the jump to the successor. On MIPS, the block
        also has the delay slot of the jump.

        :param node:        The CFG node of the block.
        :param target_addr: Address of the successor.
        :return:            True if the block has one instruction, or if it has a MIPS jump and its delay slot. False
                            otherwise.
        """
        num_insns = len(node.instruction_addrs)
        return num_insns == 1 or (
            self.project.arch.branch_delay_slot and num_insns == 2 and target_addr != node.addr + node.size
        )

    def _is_likely_function_thunk(self, src: CFGNode, src_funcaddr: int, all_edges: list | None) -> bool:
        # A single-instruction block at function entry with a single Ijk_Boring successor that does not
        # jump to the next instruction is a thunk (e.g. jmp <target>).
        # Note that "nop" (or any other instruction that does not change the control flow) is not a thunk.
        # During initial scanning, this pattern may not have been detected by _is_branching_to_outside (case 2)
        # because the block was incorrectly assigned to a different function (src_addr != current_function_addr). Now
        # that make_functions() has corrected the function assignment, re-evaluate: the jump target should be a
        # separate function.
        if src.addr == src_funcaddr and all_edges is not None:
            non_ret_edges = [dst for _, dst, d in all_edges if d["jumpkind"] != "Ijk_FakeRet"]
            if len(non_ret_edges) == 1:
                dst = non_ret_edges[0]
                return self._is_single_jump_block(src, dst.addr) and src.addr + src.size != dst.addr
        return False

    def _graph_traversal_handler(
        self,
        g,
        src_node_key: K,
        dst_node_key: int | SootAddressDescriptor | None,
        data: dict | None,
        blockaddr_to_funcaddr: dict[AddressType, MethodType],
        known_functions: FunctionManager,
        all_edges: list | None,
    ) -> None:
        """
        Graph traversal handler. It takes in a node or an edge, and create new functions or add nodes to existing
        functions accordingly. Oh, it also creates edges on the transition map of functions.

        :param g:            The control flow graph that is currently being traversed.
        :param src_node_key: The key of the source node in the graph.
        :param dst_node_key: The key of the edge destination. For processing a single node, `dst_addr` is None.
        :param data:         Edge data in the CFG. 'jumpkind' should be there if it's not None.
        :param blockaddr_to_funcaddr: A mapping between block addresses to their function addresses.
        :param known_functions: Already recovered functions.
        :param all_edges:   All edges going out from src.
        """

        src_addr = block_key_to_addr(src_node_key)
        src_funcaddr = self._addr_to_funcaddr(src_addr, blockaddr_to_funcaddr, known_functions)
        src_function = self.kb.functions.get_by_addr(src_funcaddr)

        if src_addr not in src_function.block_addrs_set:
            n = self.model.get_any_node(src_addr, force_fastpath=True)
            node = src_addr if n is None else self._to_snippet(n)
            self.kb.functions.add_node(src_function.addr, node)

        if data is None:
            # it's a single node only
            return

        jumpkind = data["jumpkind"]

        if jumpkind == "Ijk_Ret":
            n = self.model.get_any_node(src_addr, force_fastpath=True)
            from_node = src_addr if n is None else self._to_snippet(n)
            self.kb.functions.add_return_from(src_function.addr, from_node, None)

        if dst_node_key is None:
            return
        dst_addr = block_key_to_addr(dst_node_key)

        # get instruction address and statement index
        ins_addr = data.get("ins_addr")
        stmt_idx = data.get("stmt_idx")

        if jumpkind == "Ijk_Call" or jumpkind.startswith("Ijk_Sys"):
            is_syscall = jumpkind.startswith("Ijk_Sys")

            # It must be calling a function
            dst_funcaddr = self._addr_to_funcaddr(dst_addr, blockaddr_to_funcaddr, known_functions)
            dst_function = self.kb.functions.get_by_addr(dst_funcaddr, meta_only=True)

            if not self.model.has_node_addr(src_addr):
                src_snippet = self._to_snippet(addr=src_addr, base_state=self._base_state)
            else:
                src_snippet = self._node_key_to_snippet(src_node_key)

            # HACK: FIXME: We need a better way of representing unresolved calls and whether they return.
            # For now, assume UnresolvedTarget returns if we're calling to it

            # If the function doesn't return, don't add a fakeret!
            if not all_edges or (dst_function.returning is False and dst_function.name != "UnresolvableCallTarget"):
                fakeret_node = None
            else:
                fakeret_node = self._one_fakeret_node_key(all_edges)

            if isinstance(dst_addr, SootAddressDescriptor):
                dst_addr = dst_addr.method

            # determining the returning target
            return_to_outside = False
            returning_snippet = None
            if dst_function.returning and fakeret_node is not None:
                src = g.get_node_by_key(src_node_key)
                returning_target = src_addr + src.size
                if returning_target not in blockaddr_to_funcaddr:
                    if returning_target not in known_functions:
                        blockaddr_to_funcaddr[returning_target] = src_funcaddr
                    else:
                        self._addr_to_funcaddr(returning_target, blockaddr_to_funcaddr, known_functions)

                return_to_outside = blockaddr_to_funcaddr[returning_target] != src_funcaddr

                n = self.model.get_any_node(returning_target, force_fastpath=True)
                if n is None:
                    try:
                        returning_snippet = self._to_snippet(addr=returning_target, base_state=self._base_state)
                    except SimEngineError:
                        # it may not exist
                        returning_snippet = None
                else:
                    returning_snippet = self._to_snippet(cfg_node=n)

            self.kb.functions.add_call_to(
                src_function.addr,
                src_snippet,
                dst_addr,
                retn_node=returning_snippet,
                syscall=is_syscall,
                ins_addr=ins_addr,
                stmt_idx=stmt_idx,
                return_to_outside=return_to_outside,
            )

            if returning_snippet is not None:
                self.kb.functions.add_fakeret_to(
                    src_function.addr, src_snippet, returning_snippet, confirmed=True, to_outside=return_to_outside
                )

        elif jumpkind in ("Ijk_Boring", "Ijk_InvalICache", "Ijk_Privileged", "Ijk_Exception"):
            # convert src_addr and dst_addr to CodeNodes
            src_node = src_addr if not self.model.has_node_addr(src_addr) else self._node_key_to_snippet(src_node_key)
            dst_node = dst_addr if not self.model.has_node_addr(dst_addr) else self._node_key_to_snippet(dst_node_key)

            if self._skip_unmapped_addrs:
                # pre-check: if source and destination do not belong to the same section, it must be jumping to another
                # function
                belong_to_same_section = self._addrs_belong_to_same_section(src_addr, dst_addr)
                if not belong_to_same_section:
                    self._addr_to_funcaddr(dst_addr, blockaddr_to_funcaddr, known_functions)

            if blockaddr_to_funcaddr.get(dst_addr) == dst_addr or (
                self._detect_tail_calls
                and all_edges is not None
                and self._is_tail_call_optimization(
                    g, src_addr, dst_addr, src_function, all_edges, known_functions, blockaddr_to_funcaddr
                )
            ):
                l.debug("Possible tail-call optimization detected at function %#x.", dst_addr)
                # it's (probably) a tail-call optimization. we should make the destination node a new function
                # instead.
                if blockaddr_to_funcaddr.get(dst_addr) != dst_addr:
                    blockaddr_to_funcaddr.pop(dst_addr, None)
                self._addr_to_funcaddr(dst_addr, blockaddr_to_funcaddr, known_functions)
                self.kb.functions.add_outside_transition_to(
                    src_function.addr, src_node, dst_node, to_function_addr=dst_addr
                )
                self._tail_calls.add(dst_addr)

            # is it a jump to another function?
            if isinstance(dst_addr, SootAddressDescriptor):
                is_known_function_addr = dst_addr.method in known_functions and dst_addr.method.addr == dst_addr
            else:
                is_known_function_addr = dst_addr in known_functions

            if (is_known_function_addr and dst_addr != src_function.addr) or (
                dst_addr in blockaddr_to_funcaddr and blockaddr_to_funcaddr[dst_addr] != src_funcaddr
            ):
                # yes it is
                dst_function_addr = blockaddr_to_funcaddr.get(dst_addr, dst_addr)

                self.kb.functions.add_outside_transition_to(
                    src_function.addr,
                    src_node,
                    dst_node,
                    ins_addr=ins_addr,
                    stmt_idx=stmt_idx,
                    to_function_addr=dst_function_addr,
                    is_exception=jumpkind == "Ijk_Exception",
                )

                self._addr_to_funcaddr(dst_addr, blockaddr_to_funcaddr, known_functions)
            else:
                # no it's not
                # add the transition code

                if dst_addr not in blockaddr_to_funcaddr:
                    blockaddr_to_funcaddr[dst_addr] = src_funcaddr

                self.kb.functions.add_transition_to(
                    src_function.addr,
                    src_node,
                    dst_node,
                    ins_addr=ins_addr,
                    stmt_idx=stmt_idx,
                    is_exception=jumpkind == "Ijk_Exception",
                )

        elif jumpkind == "Ijk_FakeRet":
            # convert src_addr and dst_addr to CodeNodes
            n = self.model.get_any_node(src_addr, force_fastpath=True)
            src_node = src_addr if n is None else self._to_snippet(n)

            n = self.model.get_any_node(dst_addr, force_fastpath=True)
            dst_node = dst_addr if n is None else self._to_snippet(n)

            if dst_addr not in blockaddr_to_funcaddr:
                if isinstance(dst_addr, SootAddressDescriptor):
                    if dst_addr.method not in known_functions:
                        blockaddr_to_funcaddr[dst_addr] = src_funcaddr
                        target_funcaddr = src_funcaddr
                    else:
                        target_funcaddr = self._addr_to_funcaddr(dst_addr, blockaddr_to_funcaddr, known_functions)
                else:
                    if dst_addr not in known_functions:
                        blockaddr_to_funcaddr[dst_addr] = src_funcaddr
                        target_funcaddr = src_funcaddr
                    else:
                        target_funcaddr = self._addr_to_funcaddr(dst_addr, blockaddr_to_funcaddr, known_functions)
            else:
                target_funcaddr = blockaddr_to_funcaddr[dst_addr]

            # Figure out if the function called (not the function returned to) returns.
            # We may have determined that this does not happen, since the time this path
            # was scheduled for exploration
            called_function = None
            called_function_addr = None
            # Try to find the call that this fakeret goes with
            assert all_edges is not None
            for _, d, e in all_edges:
                if e["jumpkind"] == "Ijk_Call" and block_key_to_addr(d) in blockaddr_to_funcaddr:
                    called_function_addr = block_key_to_addr(d)
                    called_function = self.kb.functions.function(called_function_addr, create=True)
                    break
            # We may have since figured out that the called function doesn't ret.
            # It's important to assume that all unresolved targets do return
            if called_function is not None and called_function.returning is False:
                return

            to_outside = target_funcaddr != src_funcaddr

            confirmed = called_function is None or called_function.returning is True
            self.kb.functions.add_fakeret_to(
                src_function.addr,
                src_node,
                dst_node,
                confirmed=confirmed,
                to_outside=to_outside,
                to_function_addr=called_function_addr,
            )

        else:
            l.debug("Ignored jumpkind %s", jumpkind)

    #
    # Other functions
    #

    @staticmethod
    def _is_noop_jump_block(block) -> bool:
        """
        Check if the block does nothing but jumping to a constant address.

        :param block:   The block instance. We assume the block is already optimized.
        :return:        True if the entire block is a jump to a constant address, False otherwise.
        """

        vex = block.vex
        if vex.jumpkind != "Ijk_Boring":
            return False
        if isinstance(vex.next, pyvex.expr.Const):
            return all(isinstance(stmt, pyvex.stmt.IMark) for stmt in vex.statements)
        if isinstance(vex.next, pyvex.expr.RdTmp):
            next_tmp = vex.next.tmp
            return all(
                isinstance(stmt, pyvex.stmt.IMark)
                or (
                    isinstance(stmt, pyvex.stmt.WrTmp)
                    and stmt.tmp == next_tmp
                    and isinstance(stmt.data, pyvex.expr.Load)
                    and isinstance(stmt.data.addr, pyvex.expr.Const)
                )
                for stmt in vex.statements
            )
        return False

    @staticmethod
    def _is_noop_block(arch: archinfo.Arch, block) -> bool:
        """
        Check if the block is a no-op block by checking VEX statements.

        :param arch:    An architecture descriptor.
        :param block: The VEX block instance.
        :return: True if the entire block is a single-byte or multi-byte nop instruction, False otherwise.
        """

        if arch.name == "X86" or arch.name == "AMD64":
            block_bytes_set = set(block.bytes)
            if block_bytes_set == {0x90}:
                return True
            if block_bytes_set == {0xCC}:
                # technically this is not a no-op, but for our purposes we can settle for now
                return True
        elif arch.name == "MIPS32":
            if arch.memory_endness == "Iend_BE":
                MIPS32_BE_NOOPS = {
                    b"\x00\x20\x08\x25",  # move $at, $at
                }
                insns = {block.bytes[i : i + 4] for i in range(0, block.size, 4)}
                if MIPS32_BE_NOOPS.issuperset(insns):
                    return True

        elif is_arm_arch(arch):
            if block.addr & 1 == 0:
                # ARM mode
                if arch.memory_endness == archinfo.Endness.LE:
                    ARM_NOOPS = {
                        b"\x00\x00\x00\x00",  # andeq r0, r0, r0
                        b"\x00\x00\xa0\xe1",  # mov r0, r0
                    }
                else:  # if arch.memory_endness == archinfo.Endness.BE:
                    ARM_NOOPS = {
                        b"\x00\x00\x00\x00",  # andeq r0, r0, r0
                        b"\xe1\xa0\x00\x00",  # mov r0, r0
                    }
                insns = {block.bytes[i : i + 4] for i in range(0, block.size, 4)}
                if ARM_NOOPS.issuperset(insns):
                    return True

            else:
                # THUMB mode, 2-byte instructions
                if arch.memory_endness == archinfo.Endness.LE:
                    THUMB_NOOPS = {
                        b"\xc0\x46",  # mov r8, r8
                        b"\xb0\x00",  # add sp, #0
                        b"\x00\xbf",  # nop
                    }
                else:
                    THUMB_NOOPS = {
                        b"\x46\xc0",  # mov r8, r8
                        b"\x00\xb0",  # add sp, #0
                        b"\xbf\x00",  # nop
                    }
                insns = {block.bytes[i : i + 2] for i in range(0, block.size, 2)}
                if THUMB_NOOPS.issuperset(insns):
                    return True

        try:
            return block.vex_nostmt.is_noop_block
        except SimError:
            # VEX may fail to lift the block, so we cannot determine if it's a no-op block or not.
            return False

    @staticmethod
    def _is_noop_insn(insn):
        """
        Check if the instruction does nothing.

        :param insn: The capstone insn object.
        :return: True if the instruction does no-op, False otherwise.
        """

        insn_name = insn.mnemonic

        if insn_name == "nop":
            # nops
            return True
        if insn_name == "lea":
            # lea reg, [reg + 0]
            op0, op1 = insn.operands
            # reg and mem
            if op0.type == 1 and op1.type == 3 and op0.reg == op1.mem.base and op1.mem.index == 0 and op1.mem.disp == 0:
                return True
        elif insn_name == "mov":
            if len(insn.operands) > 2:
                # mov reg_a, imm1, shift imm2
                # This is not a NOP
                return False
            # mov reg_a, reg_a
            op0, op1 = insn.operands
            # reg and reg
            if op0.type == 1 and op1.type == 1 and op0.reg == op1.reg:
                return True
        elif insn_name in {"ud0", "ud1", "ud2"}:
            return True

        # add more types of no-op instructions here :-)

        return False

    @classmethod
    def _get_nop_length(cls, insns):
        """
        Calculate the total size of leading nop instructions.

        :param insns: A list of capstone insn objects.
        :return: Number of bytes of leading nop instructions.
        :rtype: int
        """

        nop_length = 0

        if insns and cls._is_noop_insn(insns[0]):
            # see where those nop instructions terminate
            for insn in insns:
                if cls._is_noop_insn(insn):
                    nop_length += insn.size
                else:
                    break

        return nop_length

    @staticmethod
    def _one_fakeret_node_key(all_edges) -> K | None:
        """
        Pick the first Ijk_FakeRet edge from all_edges, and return the destination node.

        :param list all_edges: A list of networkx.Graph edges with data.
        :return:               The first FakeRet node, or None if nothing is found.
        :rtype:                CFGNode key or None
        """

        for _, dst_key, data in all_edges:
            if data.get("jumpkind", None) == "Ijk_FakeRet":
                return dst_key
        return None

    def _lift(self, addr, *args, opt_level=1, cross_insn_opt=False, **kwargs):
        """
        Lift a basic block of code. Will use the base state as a source of bytes if possible.
        """
        if "backup_state" not in kwargs:
            kwargs["backup_state"] = self._base_state
        return self.project.factory.block(addr, *args, opt_level=opt_level, cross_insn_opt=cross_insn_opt, **kwargs)

    #
    # Indirect jumps processing
    #

    def _resolve_indirect_jump_timelessly(self, addr, block, func_addr, jumpkind):
        """
        Attempt to quickly resolve an indirect jump.

        :param int addr:        Basic block address of this indirect jump.
        :param block:           The basic block. The type is determined by the backend being used. It's pyvex.IRSB if
                                pyvex is used as the backend.
        :param int func_addr:   Address of the function that this indirect jump belongs to.
        :param str jumpkind:    The jumpkind.
        :return:                A tuple of a boolean indicating whether the resolution is successful or not, and a list
                                of resolved targets (ints).
        :rtype:                 tuple
        """

        chain = self._ijr_chain
        if chain is not None:
            stmts = block.statements
            return chain.resolve_timeless(
                self, addr, func_addr, block, jumpkind, block.addr, block.size, -1 if stmts is None else len(stmts)
            )

        precheck = self._timeless_precheck(block)
        if precheck is not None:
            return precheck

        block = self._ijr_stmt_block(block)
        for res in self.timeless_indirect_jump_resolvers:
            if res.filter(self, addr, func_addr, block, jumpkind):
                r, resolved_targets = res.resolve(self, addr, func_addr, block, jumpkind)
                if r:
                    return True, resolved_targets
        return False, []

    def _timeless_precheck(self, block) -> tuple[bool, list[int]] | None:
        """
        The timeless pre-check: if re-lifting the block with full optimization (cross-instruction-optimization
        enabled) gives us a constant next expression, we don't need to resolve it. Returns the resolution result, or
        None when the timeless resolvers should run.
        """
        # only next and jumpkind are read, so the statements are not converted
        try:
            relifted = self.project.factory.block(
                block.addr, size=block.size, opt_level=1, cross_insn_opt=True
            ).vex_nostmt
        except SimError:
            return False, []
        if not relifted.jumpkind.startswith("Ijk_Sys") and isinstance(relifted.next, pyvex.IRExpr.Const):
            # yes!
            return True, [relifted.next.con.value]
        return None

    def _ijr_stmt_block(self, block):
        """
        The block the timeless resolvers receive: make sure there are statements.
        """
        if block.statements is None:
            block = self.project.factory.block(block.addr, size=block.size).vex
        return block

    def _indirect_jump_resolved(self, jump, jump_addr, resolved_by, targets):
        """
        Called when an indirect jump is successfully resolved.

        :param IndirectJump jump:                   The resolved indirect jump, or None if an IndirectJump instance is
                                                    not available.
        :param int jump_addr:                       Address of the resolved indirect jump.
        :param IndirectJumpResolver resolved_by:    The resolver used to resolve this indirect jump.
        :param list targets:                        List of indirect jump targets.
        :param CFGJob job:                          The job at the start of the block containing the indirect jump.

        :return: None
        """

        addr = jump.addr if jump is not None else jump_addr
        l.debug(
            "The indirect jump at %#x is successfully resolved by %s. It has %d targets.",
            addr,
            resolved_by,
            len(targets),
        )
        self.kb.indirect_jumps.update_resolved_addrs(addr, targets)

    def _indirect_jump_unresolved(self, jump):
        """
        Called when we cannot resolve an indirect jump.

        :param IndirectJump jump: The unresolved indirect jump.

        :return: None
        """

        l.debug("Failed to resolve the indirect jump at %#x.", jump.addr)
        # tell KnowledgeBase that it's not resolved
        # TODO: self.kb._unresolved_indirect_jumps is not processed during normalization. Fix it.
        self.kb.unresolved_indirect_jumps.add(jump.addr)

    def _indirect_jump_encountered(
        self,
        addr: int,
        cfg_node: CFGNode,
        irsb: LiftSummary | pyvex.IRSB,
        func_addr: int,
        stmt_idx: int = DEFAULT_STATEMENT,
    ) -> tuple[bool, set[int], IndirectJump | None]:
        """
        Called when we encounter an indirect jump. We will try to resolve this indirect jump using timeless (fast)
        indirect jump resolvers. If it cannot be resolved, we will see if this indirect jump has been resolved before.

        :param addr:        Address of the block containing the indirect jump.
        :param cfg_node:    The CFGNode instance of the block that contains the indirect jump.
        :param irsb:        The IRSB instance of the block that contains the indirect jump. It must be lifted with
                            cross-instruction optimization disabled (cross_insn_opt=True when opt_level=1, or
                            opt_level=0).
        :param func_addr:   Address of the current function.
        :param stmt_idx:    ID of the source statement.

        :return:    A 3-tuple of (whether it is resolved or not, all resolved targets, an IndirectJump object
                    if there is one or None otherwise)
        """

        jumpkind = irsb.jumpkind
        l.debug("IRSB %#x has an indirect jump (%s) as its default exit.", addr, jumpkind)

        # try resolving it fast
        resolved, resolved_targets = self._resolve_indirect_jump_timelessly(addr, irsb, func_addr, jumpkind)
        if resolved:
            l.debug(
                "Indirect jump at block %#x is resolved by a timeless indirect jump resolver. %d targets found.",
                addr,
                len(resolved_targets),
            )
            return True, set(resolved_targets), None

        l.debug("Indirect jump at block %#x cannot be resolved by a timeless indirect jump resolver.", addr)

        # Add it to our set. Will process it later if user allows.
        # Create an IndirectJump instance
        if addr not in self.indirect_jumps:
            if self.project.arch.branch_delay_slot and block_is_single_instruction(
                cfg_node.instruction_addrs, cfg_node.addr, cfg_node.size, self.project.arch
            ):
                # the block cannot hold both a branch and its delay slot; the indirect exit is a decode artifact
                return False, set(), None
            ins_addr = block_branch_ins_addr(
                cfg_node.instruction_addrs, cfg_node.addr, cfg_node.size, self.project.arch
            )
            if ins_addr is None:
                # fallback
                ins_addr = addr
            assert jumpkind is not None
            ij = IndirectJump(addr, ins_addr, func_addr, jumpkind, stmt_idx, resolved_targets=[])
            self.indirect_jumps[addr] = ij
            resolved = False
        else:
            ij: IndirectJump = self.indirect_jumps[addr]
            resolved = len(ij.resolved_targets) > 0

        return resolved, ij.resolved_targets, ij

    def _process_unresolved_indirect_jumps(self):
        """
        Resolve all unresolved indirect jumps found in previous scanning.

        Currently we support resolving the following types of indirect jumps:
        - Ijk_Call: indirect calls where the function address is passed in from a proceeding basic block
        - Ijk_Boring: jump tables
        - For an up-to-date list, see analyses/cfg/indirect_jump_resolvers

        :return:    A set of concrete indirect jump targets (ints).
        :rtype:     set
        """

        l.debug("%d indirect jumps to resolve.", len(self._indirect_jumps_to_resolve))

        chain = self._ijr_chain
        if chain is not None and type(self)._process_one_indirect_jump is _PROCESS_ONE_INDIRECT_JUMP:
            return chain.resolve_pending(self, self._release_gil if self._low_priority else None)

        all_targets = set()
        idx: int
        jump: IndirectJump
        for idx, jump in enumerate(sorted(self._indirect_jumps_to_resolve, key=lambda j: j.addr)):
            if self.should_abort:
                break
            if self._low_priority:
                self._release_gil(idx, 50, 0.000001)
            all_targets |= self._process_one_indirect_jump(jump)

        self._indirect_jumps_to_resolve.clear()

        return all_targets

    def _process_one_indirect_jump(self, jump: IndirectJump, func_graph_complete: bool = True) -> set:
        """
        Resolve a given indirect jump.

        :param jump:                The IndirectJump instance.
        :param func_graph_complete: True if the function graph is complete at this point (except for this indirect jump
                                    and all nodes that it dominates). Indirect jump resolvers may use the current
                                    function graph to perform sanity checks. CFGEmulated sets func_graph_complete to
                                    False while CFGFast sets it to True (because in CFGFast, indirect jumps are always
                                    resolved after direct jump jobs are processed).
        :return:                    A set of resolved indirect jump targets (ints).
        """

        chain = self._ijr_chain
        if chain is not None:
            resolved, resolved_by, targets, deferred = chain.resolve_deferred(self, jump, func_graph_complete)
        else:
            resolved = False
            deferred = False
            resolved_by = None
            targets = None

            block = self._lift(jump.addr)

            for resolver in self.indirect_jump_resolvers:
                resolver.base_state = self._base_state

                if not resolver.filter(self, jump.addr, jump.func_addr, block, jump.jumpkind):
                    continue

                resolved, targets = resolver.resolve(
                    self, jump.addr, jump.func_addr, block, jump.jumpkind, func_graph_complete=func_graph_complete
                )
                if resolved:
                    resolved_by = resolver
                    break
                if getattr(resolver, "deferred", False):
                    deferred = True

        if resolved:
            self._indirect_jump_resolved(jump, jump.addr, resolved_by, targets)
        elif deferred:
            # come back to it once the rest of the analysis is exhausted; do not mark it unresolvable yet
            self._deferred_indirect_jumps.add(jump)
        else:
            self._indirect_jump_unresolved(jump)

        return set() if targets is None else set(targets)


# the Rust deferred loop replaces calls to this method; a replaced method (e.g., a patched one) keeps the Python loop
_PROCESS_ONE_INDIRECT_JUMP = CFGBase._process_one_indirect_jump
