# pylint:disable=too-many-boolean-expressions,protected-access
from __future__ import annotations

import bisect
import contextlib
import enum
import importlib
import itertools
import logging
import math
from collections import defaultdict, namedtuple
from collections.abc import Iterable
from dataclasses import dataclass
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, NamedTuple, TypeGuard, cast

import capstone
import networkx
import pyvex
from cle import SymbolType

from angr import ailment
from angr.ailment import AILBlockRewriter, Assignment, Block, Statement
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    Array,
    Call,
    Expression,
    FunctionLikeMacro,
    Let,
    RustEnum,
    Struct,
    Tmp,
    VirtualVariable,
)
from angr.ailment.expression import (
    Register as AILRegister,
)
from angr.analyses.analysis import Analysis, register_analysis
from angr.analyses.calling_convention.fact_collector import FactCollector
from angr.analyses.cfg.cfg_base import CFGBase
from angr.analyses.cfg.indirect_jump_resolvers.jumptable import has_niche_decoded_index
from angr.analyses.decompiler.block_simplifier import BlockSimplifier, PeepholeOptimizationBundle
from angr.analyses.decompiler.callsite_maker import CallSiteMaker
from angr.analyses.decompiler.optimization_pass_registry import name_to_pass, pass_to_name
from angr.analyses.s_liveness import SLivenessAnalysis
from angr.analyses.s_reaching_definitions import SReachingDefinitions
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel
from angr.analyses.stack_pointer_tracker import OffsetVal, Register, StackPointerTracker
from angr.analyses.typehoon import Typehoon, typevars
from angr.analyses.typehoon.simple_solver import SimpleSolver
from angr.block import Block as VEXBlock
from angr.calling_conventions import (
    CC,
    SimArrayArg,
    SimCC,
    SimCCMicrosoftAMD64,
    SimCCMicrosoftAMD64NoStructReturn,
    SimCCUsercall,
    SimComboArg,
    SimFunctionArgument,
    SimLyingRegArg,
    SimReferenceArgument,
    SimRegArg,
    SimStackArg,
    SimStructArg,
    default_cc_for_project,
    is_stack_probe,
)
from angr.code_location import ExternalCodeLocation
from angr.codenode import BlockNode, FuncNode
from angr.enums import Flavors
from angr.errors import AngrDecompilationComplexityError, AngrDecompilationError, SimTranslationError
from angr.go.sim_type import GoSimType
from angr.go.typehoon.translator import GoTypeTranslator
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.cfg.memory_data import MemoryDataSort
from angr.knowledge_plugins.functions import Function
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.knowledge_plugins.key_definitions import atoms
from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
from angr.procedures.stubs.UnresolvableCallTarget import UnresolvableCallTarget
from angr.procedures.stubs.UnresolvableJumpTarget import UnresolvableJumpTarget
from angr.protos import clinic_pb2
from angr.serializable import Serializable
from angr.sim_type import (
    SimCppClass,
    SimStruct,
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongDouble,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeShort,
    TypeRef,
)
from angr.sim_variable import (
    SimComboRegisterVariable,
    SimConstantVariable,
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimVariable,
)
from angr.utils import timethis
from angr.utils.ail import BlockDefs, GraphVVarDefs, is_head_controlled_loop_jump, same_statements
from angr.utils.ail_serialization import (
    BlockPool,
    pack_arg_vvars,
    pack_graph,
    parse_arg_vvars,
    parse_graph,
    simvar_from_bytes_polymorphic,
    simvar_to_bytes_polymorphic,
)
from angr.utils.constants import DEFAULT_STATEMENT
from angr.utils.graph import GraphUtils
from angr.utils.ssa import is_phi_assignment
from angr.utils.types import dereference_simtype_by_lib, unpack_typeref
from angr.utils.vex import block_branch_ins_addr

from .ail_simplifier import AILSimplifier
from .ailgraph_walker import AILGraphWalker, RemoveNodeNotice
from .decompilation_options import DEFAULT_MAX_AIL_STATEMENTS
from .edits.cache import restore_user_edits, snapshot_user_edits
from .ireg_resolver import IRegisterResolver
from .notes import DecompilationNote
from .optimization_passes import (
    CONDENSING_OPTS,
    DUPLICATING_OPTS,
    OptimizationPassStage,
    StackCanarySimplifier,
    TagSlicer,
)
from .return_maker import ReturnMaker
from .semantic_naming import SemanticNamingOrchestrator
from .ssailification.ssailification import Ssailification
from .stack_item import StackItem, StackItemType
from .stackarg_offset_manager import StackArgOffsetManager
from .struct_union import pointer_to_layout, union_pointer_struct_types
from .utils import (
    copy_expr_with_tags,
    replace_statement,
    type_fits_variable,
    update_conditional_jump_target,
    update_jump_target,
)
from .variable_map import VariableMap

if TYPE_CHECKING:
    from angr.knowledge_plugins.cfg import CFGModel
    from angr.sim_type import SimType

    from .decompilation_cache import DecompilationCache
    from .peephole_optimizations import PeepholeOptimizationExprBase, PeepholeOptimizationStmtBase

l = logging.getLogger(name=__name__)


BlockCache = namedtuple("BlockCache", ("prop",))


def _pick_var(candidates: set[SimVariable]) -> SimVariable:
    """
    Deterministically pick one SimVariable out of a candidate set.
    """
    return min(candidates, key=lambda var: str(var.key))


def _pick_var_and_offset(candidates: set[tuple[SimVariable, int | None]]) -> tuple[SimVariable, int | None]:
    """
    Deterministically pick one (SimVariable, offset) pair out of a candidate set.
    """
    return min(candidates, key=lambda var_and_offset: (str(var_and_offset[1]), str(var_and_offset[0].key)))


class ClinicMode(enum.Enum):
    """
    Analysis mode for Clinic.
    """

    DECOMPILE = 1
    COLLECT_DATA_REFS = 2


@dataclass
class DataRefDesc:
    """
    The fields of this class is compatible with items inside IRSB.data_refs.
    """

    data_addr: int
    data_size: int
    block_addr: int
    stmt_idx: int
    ins_addr: int
    data_type_str: str


class ClinicStage(enum.IntEnum):
    """
    Different stages of treating an ailment.
    """

    INITIALIZATION = 0
    AIL_GRAPH_CONVERSION = 1
    MAKE_RETURN_SITES = 2
    MAKE_ARGUMENT_LIST = 3
    TRACK_STACK_POINTERS = 4
    CONSTANT_PROPAGATION = 5
    MAKE_CALLSITES = 6
    POST_CALLSITES = 7
    PRE_SSA_LEVEL0_FIXUPS = 8
    SSA_LEVEL0_TRANSFORMATION = 9
    PRE_SSA_LEVEL1_SIMPLIFICATIONS = 10
    SSA_LEVEL1_TRANSFORMATION = 11
    POST_SSA_LEVEL1_SIMPLIFICATIONS = 12
    RECOVER_VARIABLES = 13
    SEMANTIC_VARIABLE_NAMING = 14
    COLLECT_EXTERNS = 15


class ComboRegReferenceWalker(AILBlockRewriter):
    """Rewrite references to combo registers to load from the combo register."""

    def __init__(self, project, ail_manager):
        super().__init__()
        self.project = project
        self._ail_manager = ail_manager
        self.varid_to_combo_reg = {}

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None) -> Statement:
        if is_phi_assignment(stmt):
            # phi operands must stay virtual variables
            return stmt
        return super()._handle_Assignment(stmt_idx, stmt, block)

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if expr.was_combo_reg:
            assert expr.reg_vvars is not None
            for reg_vvar in expr.reg_vvars:
                self.varid_to_combo_reg[reg_vvar.varid] = expr
        elif expr.was_reg and expr.varid in self.varid_to_combo_reg:
            combo_reg = self.varid_to_combo_reg[expr.varid]
            offset = 0
            for reg_vvar in combo_reg.reg_vvars:
                if reg_vvar.reg_offset == expr.reg_offset:
                    break
                offset += reg_vvar.size
            addr = ailment.Expr.UnaryOp(self._ail_manager.next_atom(), "Reference", combo_reg)
            if offset != 0:
                offset_expr = ailment.Expr.Const(self._ail_manager.next_atom(), offset, self.project.arch.bits)
                addr = ailment.Expr.BinaryOp(
                    self._ail_manager.next_atom(),
                    "Add",
                    (addr, offset_expr),
                    bits=addr.bits,
                )
            return ailment.Expr.Load(
                self._ail_manager.next_atom(),
                addr,
                expr.size,
                self.project.arch.memory_endness,
            )
        return expr


class _VLABufferBinder(AILBlockViewer):
    """Map every virtual-variable use of a recovered VLA buffer to its unified array variable.

    AIL expressions are immutable, so the association is recorded in the clinic's :class:`VariableMap`
    (keyed by the vvar's stable ``varid``) rather than on the expression itself.
    """

    def __init__(self, buffer_ids, variable, variable_map):
        super().__init__()
        self._buffer_ids = buffer_ids
        self._variable = variable
        self._variable_map = variable_map

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if expr.varid in self._buffer_ids:
            self._variable_map.set_variable(expr, self._variable)
        return super()._handle_VirtualVariable(expr_idx, expr, stmt_idx, stmt, block)


class _ITStateDependencyWalker(AILBlockViewer):
    """Follow local temporary definitions to find an initial-block ITSTATE read."""

    def __init__(self, tmp_definitions: dict[int, Expression], itstate_offset: int, entry_addr: int):
        super().__init__()
        self._tmp_definitions = tmp_definitions
        self._itstate_offset = itstate_offset
        self._entry_addr = entry_addr
        self._visiting_tmp_indices: set[int] = set()
        self.depends_on_itstate = False

    def _handle_Register(
        self, expr_idx: int, expr: AILRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> None:
        if expr.reg_offset == self._itstate_offset and expr.tags.get("ins_addr") == self._entry_addr:
            self.depends_on_itstate = True

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None) -> None:
        if self.depends_on_itstate or expr.tmp_idx in self._visiting_tmp_indices:
            return
        definition = self._tmp_definitions.get(expr.tmp_idx)
        if definition is None:
            return

        self._visiting_tmp_indices.add(expr.tmp_idx)
        self._handle_expr(0, definition, stmt_idx, stmt, block)
        self._visiting_tmp_indices.remove(expr.tmp_idx)


def _remove_thumb_entry_itstate_guard(
    block: VEXBlock, statements: list[Statement], itstate_offset: int
) -> list[Statement]:
    """Remove LibVEX's synthetic per-instruction guards that derive from the ITSTATE read at the entry of a Thumb
    block whose entry ITSTATE is known to be clear."""

    instruction_addrs = block.instruction_addrs
    if not instruction_addrs or instruction_addrs[0] != block.addr:
        return statements

    next_instruction_addrs = {
        addr: (instruction_addrs[i + 1] if i + 1 < len(instruction_addrs) else block.addr + block.size)
        for i, addr in enumerate(instruction_addrs)
    }
    tmp_definitions = {}
    new_statements = []
    for stmt in statements:
        if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.dst, ailment.Expr.Tmp):
            tmp_definitions[stmt.dst.tmp_idx] = stmt.src

        if (
            isinstance(stmt, ailment.Stmt.ConditionalJump)
            and isinstance(stmt.true_target, ailment.Expr.Const)
            and stmt.true_target.value == next_instruction_addrs.get(stmt.tags.get("ins_addr"))
        ):
            dependency_walker = _ITStateDependencyWalker(tmp_definitions, itstate_offset, block.addr)
            dependency_walker.walk_expression(stmt.condition, stmt=stmt, block=None)
            if dependency_walker.depends_on_itstate:
                continue

        new_statements.append(stmt)
    return new_statements


def _is_function_entry_fallthrough_block(graph: networkx.DiGraph, function_addr: int, block_node: BlockNode) -> bool:
    """Return whether a block is on the unique contiguous fall-through chain from the function entry."""

    current = block_node
    visited = {current}
    while current.addr != function_addr:
        predecessors = list(graph.predecessors(current))
        if len(predecessors) != 1:
            return False
        predecessor = predecessors[0]
        edge = graph.get_edge_data(predecessor, current)
        if (
            type(predecessor) is not BlockNode
            or predecessor.addr + predecessor.size != current.addr
            or edge.get("type") != "transition"
            or edge.get("stmt_idx") != DEFAULT_STATEMENT
            or predecessor in visited
        ):
            return False
        visited.add(predecessor)
        current = predecessor
    return True


def _has_no_fallthrough_predecessor(graph: networkx.DiGraph, block_node: BlockNode) -> bool:
    """Return whether every edge into a block is a branch or jump-table target: an IT block never spans such a
    target, so ITSTATE is clear at its entry regardless of what LibVEX inferred from the preceding bytes."""

    for predecessor in graph.predecessors(block_node):
        if (
            type(predecessor) is BlockNode
            and predecessor.addr + predecessor.size == block_node.addr
            and graph.get_edge_data(predecessor, block_node).get("type") == "transition"
        ):
            return False
    return True


class _BinOpCounter(AILBlockViewer):
    """Counts the binary operations in a block."""

    def __init__(self):
        super().__init__()
        self.count = 0

    def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        self.count += 1
        super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)


class Clinic(Analysis, Serializable):
    """
    A Clinic deals with AILments: it lifts a function to AIL and runs the decompiler's simplification pipeline on it.

    AIL graphs exposed after a DECOMPILE-mode run:

    - ``cc_graph``: the graph at the end of Clinic's own simplification, frozen as a copy before region
      identification. Serialized; available on both live and cached-and-reloaded clinics.
    - ``graph``: ``cc_graph`` further transformed by the decompiler's graph-simplification passes, region
      identification, and region-simplification passes — the final graph. Serialized; available on both live and
      cached-and-reloaded clinics.
    - ``unoptimized_graph``: a copy taken before the first structure-altering optimization pass; use it for an
      exact instruction-to-AIL mapping. Only built (and serialized) with ``Decompiler(save_unoptimized_graph=True)``;
      otherwise it is None on both live and cached-and-reloaded clinics.
    - ``_ail_graph`` / ``_init_ail_graph``: pipeline internals; never serialized.
    """

    _ail_manager: ailment.Manager

    #: lift a block with cross-insn-opt only when it contains at least this many bytes
    CROSS_INSN_OPT_MIN_BLOCK_SIZE = 99
    #: ...and only in functions with at least this many such blocks
    CROSS_INSN_OPT_MIN_LARGE_BLOCK_COUNT = 400
    #: ...and it has fewer BinOps than this in total
    CROSS_INSN_OPT_MAX_BINOP_COUNT = 3
    #: ...and only when the block contains this many consecutive repeating byte strides
    CROSS_INSN_OPT_MIN_STRIDE_REPEATS = 30
    #: longest byte stride when looking for repeating patterns
    CROSS_INSN_OPT_MAX_STRIDE = 4

    def __init__(
        self,
        func: Function,
        remove_dead_memdefs=False,
        exception_edges=False,
        sp_tracker_track_memory=True,
        fold_expressions=True,
        fold_callexprs_into_conditions=False,
        insert_labels=True,
        optimization_passes=None,
        cfg=None,
        peephole_optimizations: Iterable[type[PeepholeOptimizationStmtBase | PeepholeOptimizationExprBase]]
        | None = None,  # pylint:disable=line-too-long
        must_struct: set[str] | None = None,
        reset_variable_names=False,
        rewrite_ites_to_diamonds=True,
        rewrite_ites_to_diamond_max_cases: int = 15,
        cache: DecompilationCache | None = None,
        mode: ClinicMode = ClinicMode.DECOMPILE,
        sp_shift: int = 0,
        inline_functions: set[Function] | None = None,
        inlined_counts: dict[int, int] | None = None,
        inlining_parents: set[int] | None = None,
        vvar_id_start: int = 0,
        optimization_scratch: dict[str, Any] | None = None,
        desired_variables: set[str] | None = None,
        force_loop_single_exit: bool = True,
        refine_loops_with_single_successor: bool = False,
        expose_loop_head_backedges: bool = False,
        force_single_loop_entry: bool = False,
        typehoon_cls=Typehoon,
        max_ail_statements: int = DEFAULT_MAX_AIL_STATEMENTS,
        max_type_constraints: int = 100_000,
        type_constraint_set_degradation_threshold: int = 150,
        ail_graph: networkx.DiGraph | None = None,
        arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]] | None = None,
        start_stage: ClinicStage | None = ClinicStage.INITIALIZATION,
        end_stage: ClinicStage | None = None,
        skip_stages: tuple[ClinicStage, ...] = (),
        notes: dict[str, DecompilationNote] | None = None,
        static_vvars: dict | None = None,
        static_buffers: dict | None = None,
        flatten_args=False,
        constrain_callee_prototypes: bool = False,
        upgrade_hidden_ptrarg_to_retval: bool = False,
        semvar_naming: bool = True,
        flavor: str = Flavors.DEFAULT_FLAVOR,
        variable_map: VariableMap | None = None,
        save_unoptimized_graph: bool = False,
        known_patterns: str | tuple[str, ...] | None = None,
        recognize_known_patterns: bool = True,
    ):
        if not func.normalized and mode == ClinicMode.DECOMPILE:
            raise ValueError("Decompilation must work on normalized function graphs.")

        self.function = func

        self.graph = None
        self.flavor = flavor
        self.cc_graph: networkx.DiGraph | None = None
        self.unoptimized_graph: networkx.DiGraph | None = None
        self.arg_list = None
        self.arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]] | None = None
        self.func_args = None
        self.func_ret_var = SimVariable(0, "__retvar", "__retvar")
        # True once _recover_and_link_variables has populated kb.dec_variables for this function this run
        self._variables_recovered = False
        # struct- and array-typed stack variables: stack offset -> (variable, size in bytes)
        self._stack_complex_types: dict[int, tuple[SimStackVariable, int]] = {}
        self._stack_complex_type_offsets: list[int] = []
        # VariableMap is a side container that holds variable/variable_offset/custom_string/reference_values and the
        # sibling reference_variable/reference_variable_offset for AIL atoms, keyed by their .idx. It supersedes
        # storing this information directly on AIL Statement/Expression objects.
        self.variable_map: VariableMap = variable_map if variable_map is not None else VariableMap()
        self.externs: set[SimMemoryVariable] = set()
        self.data_refs: dict[int, list[DataRefDesc]] = {}  # data address to data reference description
        self.optimization_scratch = optimization_scratch if optimization_scratch is not None else {}

        self._func_graph: networkx.DiGraph | None = None
        self._init_ail_graph = ail_graph
        self._init_arg_vvars = arg_vvars
        self._start_stage = start_stage if start_stage is not None else ClinicStage.INITIALIZATION
        self._end_stage = end_stage if end_stage is not None else max(ClinicStage.__members__.values())
        self._skip_stages = skip_stages

        self._blocks_by_addr_and_size = {}
        self.entry_node_addr: ailment.Address = self.function.addr, 0

        self._fold_callexprs_into_conditions = fold_callexprs_into_conditions
        self._fold_expressions = fold_expressions
        self._insert_labels = insert_labels
        self._remove_dead_memdefs = remove_dead_memdefs
        self._exception_edges = exception_edges
        self._sp_tracker_track_memory = sp_tracker_track_memory
        self._cfg: CFGModel | None = cfg
        self.peephole_optimizations = list(peephole_optimizations) if peephole_optimizations is not None else None
        # cached PeepholeOptimizationBundle, shared by every BlockSimplifier this Clinic creates; rebuilt whenever
        # the construction parameters change (see _get_peephole_bundle)
        self._peephole_bundle: PeepholeOptimizationBundle | None = None
        # peephole-optimization names that could not be resolved at parse time (their defining module was not
        # imported); resolve_peephole_optimizations() retries them
        self.unresolvable_peephole_optimizations: list[str] = []
        self._must_struct = must_struct
        self._reset_variable_names = reset_variable_names
        self._rewrite_ites_to_diamonds = rewrite_ites_to_diamonds
        self._rewrite_ites_to_diamond_max_cases = rewrite_ites_to_diamond_max_cases
        self.reaching_definitions: SRDAModel | None = None
        self._cache = cache
        # instruction addresses of Windows Control-Flow-Guard check calls
        self._guard_check_icall_ins_addrs: set[int] = set()
        self._mode = mode
        self._max_ail_statements = max_ail_statements
        self._max_type_constraints = max_type_constraints
        self._type_constraint_set_degradation_threshold = type_constraint_set_degradation_threshold
        self.vvar_id_start = vvar_id_start
        self.vvar_to_vvar: dict[int, int] | None = None
        self._stackarg_offset_manager: StackArgOffsetManager = StackArgOffsetManager(self.project.arch.bits)
        self._removed_vvar_ids = None
        # during SSA conversion, we create secondary stack variables because they overlap and are larger than the
        # actual stack variables. these secondary stack variables can be safely eliminated if not used by anything.
        self.secondary_stackvars: set[int] = set()
        self._typehoon_cls = typehoon_cls
        # Heuristic: if the function has at least M large blocks (defined as larger than N bytes), we will
        # lift these blocks with cross-insn-opt in VEX.
        # Further, we restrict cross-insn-opt to blocks with fewer than K binops to limit decompilation quality
        # regression.
        self._cross_insn_opt_min_block_size = self.CROSS_INSN_OPT_MIN_BLOCK_SIZE  # N
        self._cross_insn_opt_min_large_block_count = self.CROSS_INSN_OPT_MIN_LARGE_BLOCK_COUNT  # M
        self._cross_insn_opt_max_binop_count = self.CROSS_INSN_OPT_MAX_BINOP_COUNT  # K
        self._cross_insn_opt_min_stride_repeats = self.CROSS_INSN_OPT_MIN_STRIDE_REPEATS
        self._cross_insn_opt_for_large_blocks = False
        # (block addr, block size) of all blocks lifted with cross-insn-opt=True
        self._block_cross_insn_opt: set[tuple[int, int]] = set()

        self.notes = notes if notes is not None else {}
        self.static_vvars = static_vvars if static_vvars is not None else {}
        self.static_buffers = static_buffers if static_buffers is not None else {}
        self._flatten_args = flatten_args
        self._semvar_naming = semvar_naming

        if not semvar_naming and ClinicStage.SEMANTIC_VARIABLE_NAMING not in self._skip_stages:
            self._skip_stages += (ClinicStage.SEMANTIC_VARIABLE_NAMING,)

        #
        # intermediate variables used during decompilation
        #

        self._ail_graph: networkx.DiGraph = None  # type: ignore
        self._spt = None
        self._preserve_vvar_ids: set[int] = set()
        self._type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]] = []

        # recovered variable-length arrays
        self._vla_allocas: list[tuple[frozenset[int], ailment.Expr.Load]] = []

        # inlining help
        self._sp_shift = sp_shift
        self._max_stack_depth = 0
        self._inline_functions = inline_functions or set()
        self._inlined_counts = {} if inlined_counts is None else inlined_counts
        self._inlining_parents = inlining_parents or set()
        # net x87 stack effect per callee, shared by the IRegisterResolver passes
        self._x87_callee_deltas: dict[int, int | None] = {}
        # st(0) register offset after each call (by call instruction address), filled by IRegisterResolver
        self._x87_call_st0: dict[int, int] = {}
        # ftop right before each call (by call instruction address), filled by IRegisterResolver
        self._x87_call_ftop: dict[int, int] = {}
        self._desired_variables = desired_variables
        self._force_loop_single_exit = force_loop_single_exit
        self._refine_loops_with_single_successor = refine_loops_with_single_successor
        self._expose_loop_head_backedges = expose_loop_head_backedges
        self._force_single_loop_entry = force_single_loop_entry

        self._register_save_areas_removed: bool = False
        self.edges_to_remove: list[tuple[ailment.Address, ailment.Address]] = []
        self.copied_var_ids: set[int] = set()

        self._constrain_callee_prototypes = constrain_callee_prototypes
        self._upgrade_hidden_ptrarg_to_retval = upgrade_hidden_ptrarg_to_retval
        #: the prototype that this function was decompiled against.
        self.decompiled_prototype: SimTypeFunction | None = None
        self.hidden_result_pointer_upgraded: bool = False
        self._save_unoptimized_graph = save_unoptimized_graph
        # the user's KnownPattern force-enable selection; consumed by the KnownPatternOutliner optimization pass
        self._known_patterns = known_patterns
        self._recognize_known_patterns = recognize_known_patterns

        self._new_block_addrs: set[int] = set()

        # a reference to the Typehoon type inference engine; useful for debugging and loading stats post decompilation
        self.typehoon: Typehoon | None = None

        # Go flavor: the kb.go_signatures.version this run started from (the state its output reflects), the records
        # it consulted with the versions it saw, whether any record changed while it ran, and whether one it consulted
        # did (then its argument list, return sites or call sites predate what it learned)
        self.go_sigs_version: int | None = None
        self.go_sigs_deps: dict[str, int] = {}
        self.go_sigs_updated: bool = False
        self.go_sigs_stale: bool = False

        # sanity checks
        if not self.kb.functions:
            l.warning("No function is available in kb.functions. It will lead to a suboptimal conversion result.")

        if optimization_passes is not None:
            self._optimization_passes = optimization_passes
        else:
            self._optimization_passes = []

        self.stack_items: dict[int, StackItem] = {}
        if self.project.arch.call_pushes_ret:
            self.stack_items[0] = StackItem(0, self.project.arch.bytes, "ret_addr", StackItemType.RET_ADDR)

        # Set up the function graph according to configurations
        self._set_function_graph()

        if self._mode == ClinicMode.DECOMPILE:
            sigs = self.kb.go_signatures if self.flavor == Flavors.GO_FLAVOR else None
            self.go_sigs_version = sigs.version if sigs is not None else None
            with sigs.track() if sigs is not None else contextlib.nullcontext({}) as deps:
                if sigs is not None:
                    sigs.note(self.function.name)
                self._analyze_for_decompiling()
                if (
                    self._end_stage >= ClinicStage.MAKE_CALLSITES
                    and self._variables_recovered
                    and self._constrain_callee_prototypes
                ):
                    self.constrain_callee_prototypes()
            if sigs is not None:
                self.go_sigs_deps = deps
                self.go_sigs_updated = sigs.version != self.go_sigs_version
                self.go_sigs_stale = not sigs.deps_current(deps, self.go_sigs_version)
        elif self._mode == ClinicMode.COLLECT_DATA_REFS:
            self._analyze_for_data_refs()
        else:
            raise TypeError(f"Unsupported analysis mode {self._mode}")

    #
    # Public methods
    #

    def block(self, addr, size):
        """
        Get the converted block at the given specific address with the given size.

        :param int addr:
        :param int size:
        :return:
        """

        try:
            return self._blocks_by_addr_and_size[(addr, size)] if self._blocks_by_addr_and_size is not None else None
        except KeyError:
            return None

    def dbg_repr(self):
        """

        :return:
        """
        assert self.graph is not None

        s = ""

        for block in sorted(self.graph.nodes(), key=lambda x: x.addr):
            s += block.dbg_repr() + "\n\n"

        return s

    #
    # Private methods
    #

    def _analyze_for_decompiling(self):
        # initialize the AIL conversion manager
        self._ail_manager = ailment.Manager()
        # attach the VariableMap so passes/peephole-opts/region-simplifiers that hold the manager can reach it
        self._ail_manager.variable_map = self.variable_map

        ail_graph = self._init_ail_graph if self._init_ail_graph is not None else self._decompilation_graph_recovery()
        if not ail_graph:
            return
        self._check_ail_statement_limit(ail_graph)
        if self._start_stage <= ClinicStage.INITIALIZATION:
            ail_graph = self._decompilation_fixups(ail_graph)

        if self._inline_functions:
            self._max_stack_depth += self.calculate_stack_depth()
            ail_graph = self._inline_child_functions(ail_graph)

        ail_graph = self._decompilation_simplifications(ail_graph)

        if self._desired_variables:
            ail_graph = self._slice_variables(ail_graph)
        self.graph = ail_graph

    # def _update_progress(self, *args, **kwargs):
    #     # use this in order to insert periodic checks to determine when in the pipeline some property changes
    #     for block in self._ail_graph or []:
    #         if block.addr == 0x13382:
    #             block.pp()
    #     print(kwargs)
    #     return super()._update_progress(*args, **kwargs)

    def _check_ail_statement_limit(self, ail_graph: networkx.DiGraph) -> None:
        """
        Abort before the simplification pipeline runs if the freshly built AIL graph is too large. Several
        simplification passes are super-linear in the number of statements, so an oversized graph would otherwise
        consume resources indefinitely.
        """
        if not self._max_ail_statements:
            return
        stmt_count = sum(len(block.statements) for block in ail_graph)
        if stmt_count > self._max_ail_statements:
            raise AngrDecompilationComplexityError(
                "max_ail_statements",
                self._max_ail_statements,
                stmt_count,
                self.function.addr,
                unit="AIL statements",
            )

    def _decompilation_graph_recovery(self):
        is_pcode_arch = ":" in self.project.arch.name

        # Remove alignment blocks
        self._update_progress(5.0, text="Removing alignment blocks")
        self._remove_alignment_blocks()

        # if the graph is empty, don't continue
        if not self._func_graph:
            return None

        # Make sure calling conventions of all functions that the current function calls have been recovered
        if not is_pcode_arch:
            self._update_progress(10.0, text="Recovering calling conventions")
            self._recover_calling_conventions()

        # Convert VEX blocks to AIL blocks and then simplify them

        self._update_progress(20.0, text="Converting VEX to AIL")
        self._convert_all()

        ail_graph = self._make_ailgraph()
        self._blocks_by_addr_and_size = None
        return ail_graph

    def _decompilation_fixups(self, ail_graph):
        is_pcode_arch = ":" in self.project.arch.name

        ail_graph = self._rewrite_indirect_register_accesses(ail_graph)

        # We should be able to resolve all indirect register loads by this point

        self._remove_redundant_jump_blocks(ail_graph, self.entry_node_addr)
        # _fix_abnormal_switch_case_heads may re-lift from VEX blocks, so it should be placed as high up as possible
        self._fix_abnormal_switch_case_heads(ail_graph)
        self._remove_redundant_jump_blocks(ail_graph, self.entry_node_addr)
        if self._insert_labels:
            self._insert_block_labels(ail_graph)

        # Run simplification passes first so that x87 fptag NaN ITE checks and
        # CmpF bit-manipulation patterns are simplified by peephole passes before
        # we convert remaining ITEs to diamond control flow.
        self._update_progress(22.0, text="Optimizing fresh ailment graph")
        _, ail_graph = self._run_simplification_passes(ail_graph, OptimizationPassStage.AFTER_AIL_GRAPH_CREATION)

        if self._rewrite_ites_to_diamonds:
            self._rewrite_ite_expressions(ail_graph)

        # Fix "fake" indirect jumps and calls
        self._update_progress(25.0, text="Analyzing simple indirect jumps")
        ail_graph = self._replace_single_target_indirect_transitions(ail_graph)

        # Fix tail calls
        self._update_progress(26.0, text="Analyzing tail calls")
        ail_graph = self._replace_tail_jumps_with_calls(ail_graph)

        # Fix special calls
        self._update_progress(28.0, text="Analyzing special calls")
        ail_graph = self._fix_special_call_calling_conventions(ail_graph)

        if is_pcode_arch:
            self._update_progress(29.0, text="Recovering calling conventions (AIL mode)")
            self._recover_calling_conventions(func_graph=ail_graph)

        # ITE-to-diamond rewriting and other fixups above re-lift blocks from VEX, which can reintroduce raw
        # IRegisters. Resolve them again now, while index registers (x87 ftop) are still plain registers.
        ail_graph = self._rewrite_indirect_register_accesses(ail_graph)

        return self._apply_callsite_prototype_and_calling_convention(ail_graph)

    def _slice_variables(self, ail_graph: networkx.DiGraph[ailment.Block]) -> networkx.DiGraph[ailment.Block]:
        assert self._variables_recovered and self._desired_variables is not None

        nodes_index = {(n.addr, n.idx): n for n in ail_graph.nodes()}

        vfm = self.kb.dec_variables.function_managers[self.function.addr]
        for v_name in self._desired_variables:
            v = next(iter(vv for vv in vfm._unified_variables if vv.name == v_name))
            for va in vfm.get_variable_accesses(v):
                assert va.location.block_addr is not None
                assert va.location.stmt_idx is not None
                nodes_index[(va.location.block_addr, va.location.block_idx)].statements[va.location.stmt_idx].tags[
                    "keep_in_slice"
                ] = True

        a = TagSlicer(
            self.function,
            graph=ail_graph,
            kb=self.kb,
        )
        if a.out_graph:
            # use the new graph
            ail_graph = a.out_graph
        return ail_graph

    def _inline_child_functions(self, ail_graph):
        for blk in ail_graph.nodes():
            for idx, stmt in enumerate(blk.statements):
                if (
                    isinstance(stmt, ailment.Stmt.SideEffectStatement)
                    and isinstance(stmt.expr, Call)
                    and isinstance(stmt.expr.target, ailment.Expr.Const)
                ):
                    assert self.function._function_manager is not None
                    callee = self.function._function_manager.function(stmt.expr.target.value)
                    if (
                        callee is None
                        or callee.addr == self.function.addr
                        or callee.addr in self._inlining_parents
                        or callee not in self._inline_functions
                        or callee.is_plt
                        or callee.is_simprocedure
                    ):
                        continue

                    ail_graph = self._inline_call(ail_graph, blk, idx, callee)
        return ail_graph

    @staticmethod
    def _inline_fix_block_phi_stmts(block: ailment.Block, new_block_idx: int) -> None:
        # update the source block ID of all phi variables
        for idx, stmt in enumerate(block.statements):
            if is_phi_assignment(stmt):
                assert isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.Phi)
                new_src_and_vvars: list[tuple[ailment.Address | None, ailment.expression.VirtualVariable | None]] = [
                    (None if src_block_addr is None else (src_block_addr[0], new_block_idx), vvar)
                    for src_block_addr, vvar in stmt.src.src_and_vvars
                ]
                new_src = ailment.Expr.Phi(stmt.src.idx, stmt.src.bits, new_src_and_vvars, **stmt.src.tags)
                new_stmt = ailment.Stmt.Assignment(stmt.idx, stmt.dst, new_src, **stmt.tags)
                block.statements[idx] = new_stmt

    def _inline_call(self, ail_graph: networkx.DiGraph, caller_block: ailment.Block, call_idx: int, callee: Function):
        callee_clinic = self.project.analyses[Clinic].prep(
            fail_fast=self._fail_fast,
        )(
            callee,
            mode=ClinicMode.DECOMPILE,
            inline_functions=self._inline_functions,
            inlining_parents={*self._inlining_parents, self.function.addr},
            inlined_counts=self._inlined_counts,
            optimization_passes=[StackCanarySimplifier],
            sp_shift=self._max_stack_depth,
            vvar_id_start=self.vvar_id_start,
        )
        self.vvar_id_start = callee_clinic.vvar_id_start + 1
        self._max_stack_depth = callee_clinic._max_stack_depth
        callee_graph = callee_clinic.copy_graph()

        # uniquely mark all the blocks in case of duplicates (e.g., foo(); foo();)
        self._inlined_counts.setdefault(callee.addr, 1)
        block_idx = self._inlined_counts[callee.addr]
        for blk in callee_graph.nodes():
            blk.idx = block_idx
            self._inline_fix_block_phi_stmts(blk, block_idx)
        self._inlined_counts[callee.addr] += 1

        # figure out where the callee should start at and return to
        callee_start = next(n for n in callee_graph if n.addr == callee.addr)
        caller_successors = list(ail_graph.out_edges(caller_block, data=True))
        assert len(caller_successors) == 1
        caller_successor = caller_successors[0][1]
        ail_graph.remove_edge(caller_block, caller_successor)

        # update all callee return nodes with caller successor
        ail_graph = networkx.union(ail_graph, callee_graph)
        for blk in callee_graph.nodes():
            for idx, stmt in enumerate(list(blk.statements)):
                if isinstance(stmt, ailment.Stmt.Return):
                    # replace the return statement with an assignment to the return register
                    blk.statements.pop(idx)

                    if stmt.ret_exprs and self.project.arch.ret_offset is not None:
                        assign_to_retreg = ailment.Stmt.Assignment(
                            self._ail_manager.next_atom(),
                            ailment.Expr.Register(
                                self._ail_manager.next_atom(),
                                self.project.arch.ret_offset,
                                self.project.arch.bits,
                            ),
                            stmt.ret_exprs[0],
                            **stmt.tags,
                        )
                        blk.statements.insert(idx, assign_to_retreg)
                        idx += 1
                    ail_graph.add_edge(blk, caller_successor)
                    break

        # update the call edge
        # first, remove the call statement. this is a type error but will be resolved later
        caller_block.statements[call_idx] = None  # type: ignore
        retaddr_saving_stmt_2 = caller_block.statements[call_idx - 2] if call_idx - 2 >= 0 else None
        retaddr_saving_stmt_1 = caller_block.statements[call_idx - 1] if call_idx - 1 >= 0 else None
        if (
            isinstance(retaddr_saving_stmt_2, ailment.Stmt.Store)
            and isinstance(retaddr_saving_stmt_2.data, ailment.Expr.Const)
            and retaddr_saving_stmt_2.data.value == caller_successor.addr
        ):
            # don't push the return address
            caller_block.statements.pop(call_idx - 5)  # t6 = rsp<8>
            caller_block.statements.pop(call_idx - 5)  # t5 = (t6 - 0x8<64>)
            caller_block.statements.pop(call_idx - 5)  # rsp<8> = t5
            caller_block.statements.pop(
                call_idx - 5
            )  # STORE(addr=t5, data=0x40121b<64>, size=8, endness=Iend_LE, guard=None)
            caller_block.statements.pop(call_idx - 5)  # t7 = (t5 - 0x80<64>) <- wtf is this??
        elif (
            isinstance(retaddr_saving_stmt_1, ailment.Stmt.Store)
            and isinstance(retaddr_saving_stmt_1.addr, ailment.Expr.StackBaseOffset)
            and retaddr_saving_stmt_1.addr.base == "stack_base"
            and isinstance(retaddr_saving_stmt_1.data, ailment.Expr.Const)
            and retaddr_saving_stmt_1.data.value == caller_successor.addr
        ):
            caller_block.statements.pop(call_idx - 1)  # s_10 =L 0x401225<64><8>

        # update caller_block to setup parameters
        if callee_clinic.arg_vvars:
            for arg_idx in sorted(callee_clinic.arg_vvars.keys()):
                param_vvar, reg_arg = callee_clinic.arg_vvars[arg_idx]
                if isinstance(reg_arg, SimRegisterVariable):
                    reg_offset = reg_arg.reg
                    stmt = ailment.Stmt.Assignment(
                        self._ail_manager.next_atom(),
                        param_vvar,
                        ailment.Expr.Register(
                            self._ail_manager.next_atom(),
                            reg_offset,
                            reg_arg.bits,
                            ins_addr=caller_block.addr
                            + (caller_block.original_size if caller_block.original_size is not None else 0),
                        ),
                        ins_addr=caller_block.addr
                        + (caller_block.original_size if caller_block.original_size is not None else 0),
                    )
                    caller_block.statements.append(stmt)
                else:
                    raise NotImplementedError("Unsupported parameter type")

        caller_block.statements = [s for s in caller_block.statements if s is not None]

        ail_graph.add_edge(caller_block, callee_start)

        return ail_graph

    def calculate_stack_depth(self):
        # we need to reserve space for our own stack
        spt = self._track_stack_pointers()
        stack_offsets = spt.offsets_for(self.project.arch.sp_offset)
        if max(stack_offsets) > 2 ** (self.project.arch.bits - 1):
            # why is this unsigned...
            depth = min(s for s in stack_offsets if s > 2 ** (self.project.arch.bits - 1)) - 2**self.project.arch.bits
        else:
            depth = min(stack_offsets)

        if spt.inconsistent_for(self.project.arch.sp_offset):
            l.warning("Inconsistency found during stack pointer tracking. Stack depth may be incorrect.")
            depth -= 0x1000

        return depth

    def _fix_combo_reg_references(self, ail_graph):
        """
        Fix references to combo registers to load from the combo register.
        """

        walker = ComboRegReferenceWalker(self.project, self._ail_manager)
        for block in GraphUtils.quasi_topological_sort_nodes(ail_graph):
            walker.walk(block)
        return ail_graph

    def _split_combo_phi_operands(self, ail_graph) -> networkx.DiGraph:
        """
        Give phi operands that are constituent registers of a combo-register value (an argument or a call result) an
        explicit definition in the predecessor block: ``r = Load(&combo + offset)``.

        Phi operands must stay virtual variables, so the reference walkers cannot rewrite them; without the copy, phi
        elimination treats the operand as the register itself and the value the combo holds never reaches the merged
        variable (a loop pointer starting at ``s.ptr``, a result of ``f()`` merged with a constant).
        """

        varid_to_combo = {}
        if self.arg_vvars is not None:
            for arg_vvar, _ in self.arg_vvars.values():
                if arg_vvar.parameter_category == ailment.Expr.VirtualVariableCategory.COMBO_REGISTER:
                    for reg_vvar in arg_vvar.reg_vvars or ():
                        varid_to_combo[reg_vvar.varid] = arg_vvar
        for block in ail_graph.nodes:
            for stmt in block.statements:
                if (
                    isinstance(stmt, ailment.Stmt.Assignment)
                    and isinstance(stmt.dst, ailment.Expr.VirtualVariable)
                    and stmt.dst.was_combo_reg
                ):
                    for reg_vvar in stmt.dst.reg_vvars or ():
                        varid_to_combo[reg_vvar.varid] = stmt.dst
        if not varid_to_combo:
            return ail_graph

        blocks = {(b.addr, b.idx): b for b in ail_graph.nodes}
        walker = ComboRegReferenceWalker(self.project, self._ail_manager)
        walker.varid_to_combo_reg = varid_to_combo
        for block in list(ail_graph.nodes):
            for i, stmt in enumerate(block.statements):
                if not (isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.Phi)):
                    continue
                new_sources = []
                changed = False
                for src, vvar in stmt.src.src_and_vvars:
                    if vvar is None or vvar.varid not in varid_to_combo or src not in blocks:
                        new_sources.append((src, vvar))
                        continue
                    pred = blocks[src]
                    load = walker._handle_VirtualVariable(0, vvar, 0, None, None)
                    fresh = ailment.Expr.VirtualVariable(
                        self._ail_manager.next_atom(),
                        self.vvar_id_start,
                        vvar.bits,
                        ailment.Expr.VirtualVariableCategory.REGISTER,
                        oident=vvar.reg_offset,
                        **vvar.tags,
                    )
                    self.vvar_id_start += 1
                    copy_stmt = ailment.Stmt.Assignment(self._ail_manager.next_atom(), fresh, load, **stmt.tags)
                    last = pred.statements[-1] if pred.statements else None
                    if isinstance(last, (ailment.Stmt.Jump, ailment.Stmt.ConditionalJump)):
                        pred.statements.insert(len(pred.statements) - 1, copy_stmt)
                    else:
                        pred.statements.append(copy_stmt)
                    new_sources.append((src, fresh))
                    changed = True
                if changed:
                    block.statements[i] = ailment.Stmt.Assignment(
                        stmt.idx,
                        stmt.dst,
                        ailment.Expr.Phi(stmt.src.idx, stmt.src.bits, new_sources, **stmt.src.tags),
                        **stmt.tags,
                    )
        return ail_graph

    def _rewrite_combo_reg_param_references(self, ail_graph) -> networkx.DiGraph:
        """
        Rewrite reads of the constituent registers of combo-register arguments into loads from the arguments.

        Combo-register arguments have no defining statement in the graph, so unlike combo registers defined inside
        the graph (handled by _fix_combo_reg_references after variable recovery), the walker must be seeded with
        their constituent register vvars. This runs before variable recovery so that the rewritten references get
        linked to the recovered argument variables.
        """

        if self.arg_vvars is None:
            return ail_graph
        combo_arg_vvars = [
            arg_vvar
            for arg_vvar, _ in self.arg_vvars.values()
            if arg_vvar.parameter_category == ailment.Expr.VirtualVariableCategory.COMBO_REGISTER
        ]
        if not combo_arg_vvars:
            return ail_graph

        walker = ComboRegReferenceWalker(self.project, self._ail_manager)
        for arg_vvar in combo_arg_vvars:
            assert arg_vvar.reg_vvars is not None
            for reg_vvar in arg_vvar.reg_vvars:
                walker.varid_to_combo_reg[reg_vvar.varid] = arg_vvar
        for block in GraphUtils.quasi_topological_sort_nodes(ail_graph):
            walker.walk(block)
        return ail_graph

    def _decompilation_simplifications(self, ail_graph):
        self.arg_vvars = self._init_arg_vvars if self._init_arg_vvars is not None else {}
        self.func_args = {arg_vvar for arg_vvar, _ in self.arg_vvars.values()}
        self._ail_graph = ail_graph
        # recovered variable-length arrays: (buffer virtual-variable ids, size/dimension Load) per alloca
        self._vla_allocas: list[tuple[frozenset[int], ailment.Expr.Load]] = []

        stages = {
            ClinicStage.MAKE_RETURN_SITES: self._stage_make_return_sites,
            ClinicStage.MAKE_ARGUMENT_LIST: self._stage_make_function_argument_list,
            ClinicStage.TRACK_STACK_POINTERS: self._stage_track_stack_pointers,
            ClinicStage.PRE_SSA_LEVEL0_FIXUPS: self._stage_pre_ssa_level0_fixups,
            ClinicStage.SSA_LEVEL0_TRANSFORMATION: self._stage_transform_to_ssa_level0,
            ClinicStage.CONSTANT_PROPAGATION: self._stage_constant_propagation,
            ClinicStage.MAKE_CALLSITES: self._stage_make_function_callsites,
            ClinicStage.POST_CALLSITES: self._stage_post_callsite_simplifications,
            ClinicStage.PRE_SSA_LEVEL1_SIMPLIFICATIONS: self._stage_pre_ssa_level1_simplifications,
            ClinicStage.SSA_LEVEL1_TRANSFORMATION: self._stage_transform_to_ssa_level1,
            ClinicStage.POST_SSA_LEVEL1_SIMPLIFICATIONS: self._stage_post_ssa_level1_simplifications,
            ClinicStage.RECOVER_VARIABLES: self._stage_recover_variables,
            ClinicStage.SEMANTIC_VARIABLE_NAMING: self._stage_semantic_variable_naming,
            ClinicStage.COLLECT_EXTERNS: self._stage_collect_externs,
        }

        for stage in sorted(stages):
            if stage < self._start_stage or stage > self._end_stage or stage in self._skip_stages:
                continue
            stages[stage]()

        self.decompiled_prototype = self.function.get_prototype(self.flavor)
        if self._upgrade_hidden_ptrarg_to_retval and self._variables_recovered:
            self._upgrade_msx64_cc_hidden_ptrarg_to_retval()

        # remove empty nodes from the graph
        self._ail_graph = self.remove_empty_nodes(self._ail_graph)
        # note that there are still edges to remove before we can structure this graph!

        self.cc_graph = self.copy_graph(self._ail_graph)
        return self._ail_graph

    def _stage_make_return_sites(self) -> None:
        self._update_progress(30.0, text="Making return sites")
        func_proto = self.function.get_prototype(self.flavor)
        if func_proto is None or not isinstance(func_proto.returnty, SimTypeBottom):
            self._ail_graph = self._make_returns(self._ail_graph)
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph, stage=OptimizationPassStage.BEFORE_SSA_LEVEL0_TRANSFORMATION
        )

    def _stage_make_function_argument_list(self) -> None:
        self._update_progress(33.0, text="Making argument list")
        self.arg_list = self._make_argument_list()

        # On i386, merge adjacent 4-byte stack args into 8-byte doubles early
        # (before SSA) so that the SSA creates 8-byte parameter VVars.  This
        # prevents the two-half Insert pattern that produces ugly half-writes.
        if self.project.arch.name == "X86" and self.function.get_prototype(self.flavor) is not None:
            self.arg_list = self._early_merge_adjacent_stack_args_to_doubles(self.arg_list)

        self.arg_vvars = self._create_function_argument_vvars(self.arg_list)
        self.func_args = {arg_vvar for arg_vvar, _ in self.arg_vvars.values()}

    def _stage_pre_ssa_level0_fixups(self) -> None:
        # duplicate orphaned conditional jump blocks
        self._ail_graph = self._duplicate_orphaned_cond_jumps(self._ail_graph)
        # split rep-prefixed string-instruction blocks that exit from both head and tail (repe/repne)
        self._ail_graph = self._split_tail_exiting_head_controlled_loops(self._ail_graph)
        # rewrite jmp_rax function calls
        self._ail_graph = self._rewrite_jump_rax_calls(self._ail_graph)

    def _stage_transform_to_ssa_level0(self) -> None:
        self._update_progress(35.0, text="Transforming to partial-SSA form (registers)")
        assert self.func_args is not None
        self._ail_graph = self._transform_to_ssa_level0(self._ail_graph, self.func_args)

    def _stage_constant_propagation(self) -> None:
        # full-function constant-only propagation
        self._update_progress(36.0, text="Constant propagation")
        self._simplify_function(
            self._ail_graph,
            remove_dead_memdefs=False,
            unify_variables=False,
            narrow_expressions=False,
            only_consts=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            max_iterations=1,
            simplify_blocks=False,
        )

    def _stage_track_stack_pointers(self) -> None:
        self._spt = self._track_stack_pointers()

    def _stage_transform_to_ssa_level1(self) -> None:
        self._update_progress(37.0, text="Transforming to partial-SSA form (stack variables)")
        # rewrite (qualified) stack variables into SSA form
        assert self.func_args is not None
        self._ail_graph = self._transform_to_ssa_level1(self._ail_graph, self.func_args)

        # Run simplification passes
        self._update_progress(49.0, text="Running simplifications 1.5")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph, stage=OptimizationPassStage.AFTER_SSA_LEVEL1_TRANSFORMATION, arg_vvars=self.arg_vvars
        )

        # register save area has been removed at this point - we should no longer use callee-saved registers in RDA
        self._register_save_areas_removed = True
        # clear the cached RDA result
        self.reaching_definitions = None

    def _stage_pre_ssa_level1_simplifications(self) -> None:
        # Simplify blocks
        # we never remove dead memory definitions before making callsites. otherwise stack arguments may go missing
        # before they are recognized as stack arguments.
        self._update_progress(38.0, text="Simplifying blocks 1")
        self._ail_graph = self._simplify_blocks(
            self._ail_graph,
            stack_pointer_tracker=self._spt,
            preserve_vvar_ids=self._preserve_vvar_ids,
            type_hints=self._type_hints,
        )
        self._rewrite_alloca(self._ail_graph)
        # recognize & excise GCC's variable-length-array probe idiom while it is still in its clean form
        self._excise_vla(self._ail_graph)

        # Run simplification passes
        self._update_progress(40.0, text="Running simplifications 1")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stack_pointer_tracker=self._spt,
            stack_items=self.stack_items,
            stage=OptimizationPassStage.AFTER_SINGLE_BLOCK_SIMPLIFICATION,
        )

        # Make call-sites again so we may identify variadic function arguments
        self._update_progress(50.0, text="Making callsites")
        _, _stackarg_offset_manager, _removed_vvar_ids = self._make_callsites(
            self._ail_graph, self.func_args, stack_pointer_tracker=self._spt, preserve_vvar_ids=self._preserve_vvar_ids
        )
        self._stackarg_offset_manager.merge(_stackarg_offset_manager)
        if self._removed_vvar_ids is not None:
            self._removed_vvar_ids |= _removed_vvar_ids
        else:
            self._removed_vvar_ids = _removed_vvar_ids

        # Simplify the entire function for the first time
        self._update_progress(45.0, text="Simplifying function 1")
        converged = self._simplify_function(
            self._ail_graph,
            remove_dead_memdefs=False,
            unify_variables=False,
            narrow_expressions=False,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            arg_vvars=self.arg_vvars,
        )

        # Run simplification passes
        self._update_progress(47.0, text="Running simplifications 2")
        simplified, self._ail_graph = self._run_simplification_passes(
            self._ail_graph, stage=OptimizationPassStage.BEFORE_SSA_LEVEL1_TRANSFORMATION
        )

        # If the call above reached a fixed point and no optimization pass has touched the graph since, simplifying
        # again can only re-prove that fixed point, so skip it.
        if not converged or simplified:
            self._update_progress(49.0, text="Simplifying blocks 1")
            self._simplify_function(
                self._ail_graph,
                remove_dead_memdefs=False,
                unify_variables=False,
                narrow_expressions=False,
                fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
                arg_vvars=self.arg_vvars,
            )

    def _stage_make_function_callsites(self) -> None:
        # Make call-sites
        self._update_progress(50.0, text="Making callsites")
        # do not provide func_args here since we haven't done any ssa yet
        _, self._stackarg_offset_manager, self._removed_vvar_ids = self._make_callsites(
            self._ail_graph, stack_pointer_tracker=self._spt, preserve_vvar_ids=self._preserve_vvar_ids
        )

    def _stage_post_ssa_level1_simplifications(self) -> None:
        # Rust-specific; only call this on Rust binaries when we can identify language and compiler
        self._ail_graph = self._rewrite_rust_probestack_call(self._ail_graph)
        # Windows-specific
        self._ail_graph = self._rewrite_windows_chkstk_call(self._ail_graph)

        self._update_progress(52.0, text="Updating function call stack argument vvars")
        rd = self._compute_reaching_definitions(func_args=self.func_args)
        self._stackarg_offset_manager.update_stackoff_vvars(rd)

        # Run simplification passes
        self._update_progress(53.0, text="Running simplifications 2.5")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph, stage=OptimizationPassStage.AFTER_MAKING_CALLSITES, arg_vvars=self.arg_vvars
        )

        # Simplify the entire function for the second time
        self._update_progress(55.0, text="Simplifying function 2")
        self._simplify_function(
            self._ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stackarg_offset_manager=self._stackarg_offset_manager,
            unify_variables=True,
            narrow_expressions=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            removed_vvar_ids=self._removed_vvar_ids,
            arg_vvars=self.arg_vvars,
            preserve_vvar_ids=self._preserve_vvar_ids,
        )

        # Run simplification passes
        self._update_progress(65.0, text="Running simplifications 3")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stack_items=self.stack_items,
            stage=OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION,
            arg_vvars=self.arg_vvars,
        )

        # Simplify the entire function for the third time.
        self._update_progress(70.0, text="Simplifying function 3")
        self._simplify_function(
            self._ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stackarg_offset_manager=self._stackarg_offset_manager,
            unify_variables=True,
            narrow_expressions=True,
            narrow_rounds=None,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            arg_vvars=self.arg_vvars,
            preserve_vvar_ids=self._preserve_vvar_ids,
            remove_dead_assignments=True,
        )

        self.arg_list = []
        self.vvar_to_vvar = {}
        self.copied_var_ids = set()

        self._update_progress(79.0, text="Running simplifications 4")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stack_items=self.stack_items,
            stage=OptimizationPassStage.BEFORE_VARIABLE_RECOVERY,
            arg_vvars=self.arg_vvars,
        )

        assert self.arg_vvars is not None

        # update arg_list
        for idx in sorted(self.arg_vvars):
            self.arg_list.append(self.arg_vvars[idx][1])

        # Get virtual variable mapping that can de-phi the SSA representation
        self.vvar_to_vvar, self.copied_var_ids = self._collect_dephi_vvar_mapping_and_rewrite_blocks(
            self._ail_graph, self.arg_vvars
        )

    def _stage_post_callsite_simplifications(self) -> None:
        # the check calls have consumed their argument during callsite making; they can go now
        self._ail_graph = self._remove_guard_check_icall_calls(self._ail_graph)

    def _stage_recover_variables(self) -> None:
        assert self.arg_list is not None and self.arg_vvars is not None and self.vvar_to_vvar is not None

        self._ail_graph = self._split_combo_phi_operands(self._ail_graph)
        self._ail_graph = self._rewrite_combo_reg_param_references(self._ail_graph)

        # Recover variables on AIL blocks
        self._update_progress(80.0, text="Recovering variables")
        self._recover_and_link_variables(
            self._ail_graph, self.arg_list, self.arg_vvars, self.vvar_to_vvar, self._type_hints
        )

        self._ail_graph = self._fix_combo_reg_references(self._ail_graph)

        # Bind the excised variable-length arrays to named array variables before the dead-code passes run,
        # so the leftover address arithmetic and page anchors get cleaned up.
        self._bind_vla(self._ail_graph)

        # Run simplification passes
        self._update_progress(85.0, text="Running simplifications 4")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stage=OptimizationPassStage.AFTER_VARIABLE_RECOVERY,
            avoid_vvar_ids=self.copied_var_ids,
        )

        # Make function prototype
        self._update_progress(90.0, text="Making function prototype")
        self._make_function_prototype(self.arg_list)

        self._variables_recovered = True

    def _stage_semantic_variable_naming(self) -> None:
        """
        Apply semantic-based variable naming.

        This stage analyzes the AIL graph for semantic patterns and renames variables accordingly.
        """

        if not self._variables_recovered:
            l.debug("variables not recovered, skipping semantic variable naming")
            return

        if self.flavor == Flavors.RUST_FLAVOR:
            # TODO: FIXME
            return

        self._update_progress(91.0, text="Applying semantic variable naming")

        # Get the variable manager for this function
        var_manager = self.kb.dec_variables[self.function.addr]

        # Find the entry node
        entry_node: ailment.Block | None = None
        for node in self._ail_graph:
            if (node.addr, node.idx) == self.entry_node_addr:
                entry_node = node
                break

        assert entry_node is not None

        # Run all semantic naming patterns via the orchestrator
        orchestrator = SemanticNamingOrchestrator(
            self._ail_graph, var_manager, self.kb.functions, entry_node, self.variable_map
        )
        var_name_mapping = orchestrator.analyze()
        l.debug("Semantic naming renamed %d variables", len(var_name_mapping))

    def _stage_collect_externs(self) -> None:
        self.externs = self._collect_externs(self._ail_graph, self.kb, self.variable_map, self.flavor)

    def _analyze_for_data_refs(self):
        # Remove alignment blocks
        self._update_progress(5.0, text="Removing alignment blocks")
        self._remove_alignment_blocks()

        # if the graph is empty, don't continue
        if not self._func_graph:
            return

        # initialize the AIL conversion manager
        self._ail_manager = ailment.Manager()
        self._ail_manager.variable_map = self.variable_map

        # Track stack pointers
        self._update_progress(15.0, text="Tracking stack pointers")
        spt = self._track_stack_pointers()

        # Convert VEX blocks to AIL blocks and then simplify them

        self._update_progress(20.0, text="Converting VEX to AIL")
        self._convert_all()

        # there must be at least one Load or one Store
        assert self._blocks_by_addr_and_size is not None
        found_load_or_store = False
        for ail_block in self._blocks_by_addr_and_size.values():
            for stmt in ail_block.statements:
                if isinstance(stmt, ailment.Stmt.Store):
                    found_load_or_store = True
                    break
                if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.Load):
                    found_load_or_store = True
                    break
        if not found_load_or_store:
            self.data_refs = {}
            return

        ail_graph = self._make_ailgraph()
        self._blocks_by_addr_and_size = None
        self._remove_redundant_jump_blocks(ail_graph, self.entry_node_addr)

        # full-function constant-only propagation
        self._update_progress(33.0, text="Constant propagation")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=False,
            unify_variables=False,
            narrow_expressions=False,
            only_consts=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            max_iterations=1,
            simplify_blocks=False,
        )

        # Simplify blocks
        # before they are recognized as stack arguments.
        self._update_progress(35.0, text="Simplifying blocks 1")
        ail_graph = self._simplify_blocks(ail_graph, stack_pointer_tracker=spt)

        # Simplify the entire function for the first time
        # we never remove dead memory definitions before making callsites. otherwise stack arguments may go missing
        self._update_progress(45.0, text="Simplifying function 1")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=False,
            unify_variables=False,
            narrow_expressions=False,
            fold_callexprs_into_conditions=False,
            rewrite_ccalls=False,
            max_iterations=1,
            simplify_blocks=False,
        )

        self.graph = ail_graph
        self.arg_list = None
        self._variables_recovered = False
        self.cc_graph = None
        self.externs = set()
        self.data_refs: dict[int, list[DataRefDesc]] = self._collect_data_refs(ail_graph)

    @staticmethod
    def _copy_graph(graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Copy AIL Graph.

        :return: A copy of the AIl graph.
        """
        graph_copy = networkx.DiGraph()
        block_mapping = {}
        # copy all blocks
        for block in graph.nodes():
            new_block = block.copy()
            block_mapping[block] = new_block
            graph_copy.add_node(new_block)

        # copy all edges
        for src, dst, data in graph.edges(data=True):
            new_src = block_mapping[src]
            new_dst = block_mapping[dst]
            graph_copy.add_edge(new_src, new_dst, **data)
        return graph_copy

    def copy_graph(self, graph=None) -> networkx.DiGraph:
        return self._copy_graph(graph or self.graph)  # type: ignore

    @timethis
    def _set_function_graph(self):
        self._func_graph = self.function.graph_ex(exception_edges=self._exception_edges)

    @timethis
    def _remove_alignment_blocks(self):
        """
        Alignment blocks are basic blocks that only consist of nops. They should not be included in the graph.
        """
        assert self._func_graph is not None
        for node in list(self._func_graph.nodes()):
            if self._func_graph.in_degree(node) == 0 and CFGBase._is_noop_block(
                self.project.arch, self.project.factory.block(node.addr, node.size)
            ):
                if (node.addr, 0) == self.entry_node_addr:
                    # this is the entry node. after removing this node, the new entry node will be its successor
                    if self._func_graph.out_degree[node] == 1:
                        succ = next(iter(self._func_graph.successors(node)))
                        self.entry_node_addr = succ.addr, 0
                    else:
                        # we just don't remove this node...
                        continue
                self._func_graph.remove_node(node)

    @timethis
    def _recover_calling_conventions(self, func_graph=None) -> None:
        """
        Examine the calling convention and function prototype for each function called. For functions with missing
        calling conventions or function prototypes, analyze each *call site* and recover the calling convention and
        function prototype of the callee function.

        :return: None
        """

        attempted_funcs: set[int] = set()

        for node in self.function.transition_graph:
            if (
                isinstance(node, BlockNode)
                and node.addr != self.function.addr
                and self.kb.functions.contains_addr(node.addr)
            ):
                # tail jumps
                target_func = self.kb.functions.get_by_addr(node.addr)
            elif isinstance(node, FuncNode) and self.kb.functions.contains_addr(node.addr):
                # removing a function does not rewrite its callers' transition graphs, so a FuncNode
                # outlives the function it names
                target_func = self.kb.functions.get_by_addr(node.addr)
            else:
                # TODO: Enable call-site analysis for indirect calls
                continue

            if target_func.addr in attempted_funcs:
                continue
            attempted_funcs.add(target_func.addr)

            # A call to a jmp_rax thunk (e.g. the Windows Control-Flow-Guard __guard_dispatch_icall dispatcher) is
            # really an indirect call through rax; _rewrite_jump_rax_calls rewrites it as such.
            is_indirect_call_thunk = target_func.info.get("jmp_rax", False) is True

            # case 0: the calling convention and prototype are available
            if (
                not is_indirect_call_thunk
                and target_func.calling_convention is not None
                and target_func.get_prototype(self.flavor) is not None
            ):
                continue

            call_sites = []
            for pred, _, data in self.function.transition_graph.in_edges(node, data=True):
                if data.get("type", None) != "return":
                    call_sites.append(pred)
            # case 1: calling conventions and prototypes are available at every single call site
            if call_sites and all(
                self.kb.callsite_prototypes.has_prototype(callsite.addr, flavor=self.flavor) for callsite in call_sites
            ):
                continue

            # case 2: the callee is a SimProcedure
            if target_func.is_simprocedure:
                cc = self.project.analyses.CallingConvention(
                    target_func,
                    fail_fast=self._fail_fast,  # type: ignore
                    flavor=self.flavor,
                )
                if cc.cc is not None and cc.prototype is not None:
                    target_func.calling_convention = cc.cc
                    # Only set prototype if not already defined (preserve user-defined prototypes)
                    if target_func.get_prototype(self.flavor) is None:
                        target_func.set_prototype(
                            self.flavor,
                            cc.prototype,
                            source=PrototypeSource.SIMPROC if cc.proto_from_symbol else PrototypeSource.CCA_LOW,
                        )
                        target_func.prototype_libname = cc.prototype_libname
                    continue

            # case 3: the callee is a PLT function
            if target_func.is_plt:
                cc = self.project.analyses.CallingConvention(
                    target_func,
                    fail_fast=self._fail_fast,  # type: ignore
                    flavor=self.flavor,
                )
                if cc.cc is not None and cc.prototype is not None:
                    target_func.calling_convention = cc.cc
                    # Only set prototype if not already defined (preserve user-defined prototypes)
                    if target_func.get_prototype(self.flavor) is None:
                        target_func.set_prototype(
                            self.flavor,
                            cc.prototype,
                            source=PrototypeSource.SIMPROC if cc.proto_from_symbol else PrototypeSource.CCA_LOW,
                        )
                        target_func.prototype_libname = cc.prototype_libname
                    continue

            # case 4: fall back to call site analysis
            for callsite in call_sites:
                if self.kb.callsite_prototypes.has_prototype(callsite.addr, flavor=self.flavor):
                    continue
                if callsite.size == 0:
                    # lifting failure?
                    continue

                # parse the call instruction address from the edge
                callsite_ins_addr = None
                edge_data = [
                    data
                    for src, dst, data in self.function.transition_graph.in_edges(node, data=True)
                    if src is callsite
                ]
                if len(edge_data) == 1:
                    callsite_ins_addr = edge_data[0].get("ins_addr", None)
                if callsite_ins_addr is None:
                    # parse the block...
                    callsite_block = self.project.factory.block(callsite.addr, size=callsite.size)
                    callsite_ins_addr = block_branch_ins_addr(
                        callsite_block.instruction_addrs, callsite_block.addr, callsite_block.size, self.project.arch
                    )
                    if callsite_ins_addr is None:
                        continue

                cc = self.project.analyses.CallingConvention(
                    None,
                    analyze_callsites=True,
                    caller_func_addr=self.function.addr,
                    callsite_block_addr=callsite.addr,
                    callsite_insn_addr=callsite_ins_addr,
                    func_graph=func_graph,
                    fail_fast=self._fail_fast,  # type: ignore
                    flavor=self.flavor,
                )

                if cc.cc is not None and cc.prototype is not None:
                    self.kb.callsite_prototypes.set_prototype(
                        callsite.addr, cc.cc, cc.prototype, manual=False, flavor=self.flavor
                    )
                    if func_graph is not None and cc.prototype.returnty is not None:
                        # patch the AIL call statement if we can find one
                        callsite_ail_block: ailment.Block | None = next(
                            iter(bb for bb in func_graph if bb.addr == callsite.addr), None
                        )
                        if callsite_ail_block is not None and callsite_ail_block.statements:
                            last_stmt = callsite_ail_block.statements[-1]
                            if (
                                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                                and last_stmt.ret_expr is None
                                and isinstance(cc.cc.RETURN_VAL, SimRegArg)
                            ):
                                reg_offset, reg_size = self.project.arch.registers[cc.cc.RETURN_VAL.reg_name]
                                ret_expr = ailment.Expr.Register(
                                    self._ail_manager.next_atom(),
                                    reg_offset,
                                    reg_size * 8,
                                    ins_addr=callsite_ins_addr,
                                    reg_name=cc.cc.RETURN_VAL.reg_name,
                                )
                                last_stmt = ailment.Stmt.SideEffectStatement(
                                    self._ail_manager.next_atom(),
                                    last_stmt.expr,
                                    ret_expr=ret_expr,
                                    fp_ret_expr=last_stmt.fp_ret_expr,
                                    **last_stmt.tags,
                                )

        # finally, recover the calling convention of the current function
        if (
            self.function.get_prototype(self.flavor) is None or self.function.calling_convention is None
        ) or not self.function.is_prototype_groundtruth_for(self.flavor):
            old_proto = self.function.get_prototype(self.flavor)
            old_source = self.function.get_prototype_source(self.flavor)

            # CCA reads and writes this flavor's prototypes. An empty entry (not a dropped one, which would fall back
            # to the C prototype) makes it analyze the function and keeps a recursive call from seeing a stale one.
            self.function.set_prototype(self.flavor, None, source=PrototypeSource.NONE)
            self.function.ran_cca = False  # also clear the ran_cca bit so CCCA runs again
            self.project.analyses.CompleteCallingConventions(
                fail_fast=self._fail_fast,  # type: ignore
                prioritize_func_addrs=[self.function.addr],
                skip_other_funcs=True,
                skip_signature_matched_functions=False,
                func_graphs={self.function.addr: func_graph} if func_graph is not None else None,
                # a function that writes rax last is not thereby returning it; its callers know whether they read
                # it, and this is one function, so asking them is cheap
                analyze_callsites=True,
                flavor=self.flavor,
            )

            new_proto = self.function.get_prototype(self.flavor)
            if (
                old_source >= PrototypeSource.CCA_LOW
                and old_proto is not None
                and new_proto is not None
                and (isinstance(old_proto.returnty, SimTypeBottom) or old_proto.returnty is None)
            ):
                new_proto.returnty = old_proto.returnty

    @timethis
    def _track_stack_pointers(self):
        """
        For each instruction, track its stack pointer offset and stack base pointer offset.

        :return: None
        """

        def _cross_insn_opt_callback(block_addr, block_size) -> bool:
            return self.block_lifted_with_cross_insn_opt(block_addr, block_size)

        regs = {self.project.arch.sp_offset}
        initial_reg_values = {
            self.project.arch.sp_offset: OffsetVal(
                Register(self.project.arch.sp_offset, self.project.arch.bits), self._sp_shift
            )
        }
        if hasattr(self.project.arch, "bp_offset") and self.project.arch.bp_offset is not None:
            regs.add(self.project.arch.bp_offset)
            initial_reg_values[self.project.arch.bp_offset] = OffsetVal(
                Register(self.project.arch.bp_offset, self.project.arch.bits), self._sp_shift
            )

        regs |= self._find_regs_compared_against_sp(self._func_graph)
        regs |= self._find_regs_saving_sp(self._func_graph)

        def _run_spt():
            return self.project.analyses[StackPointerTracker].prep(kb=self.kb, fail_fast=self._fail_fast)(
                self.function,
                regs,
                track_memory=self._sp_tracker_track_memory,
                cross_insn_opt_callback=_cross_insn_opt_callback,
                initial_reg_values=initial_reg_values,
                flavor=self.flavor,
            )

        spt = _run_spt()
        if not self._stack_balanced(spt):
            spt = self._balance_stack_with_callee_cleanup(spt, _run_spt)

        if spt.inconsistent_for(self.project.arch.sp_offset):
            l.warning("Inconsistency found during stack pointer tracking. Decompilation results might be incorrect.")
        return spt

    MAX_CALLEE_CLEANUP_SUBSET_CANDIDATES = 4

    def _stack_balanced(self, spt) -> bool:
        """
        Whether the stack pointer is consistent at every endpoint and back at its entry value before every return.
        """
        sp_offset = self.project.arch.sp_offset
        if spt.inconsistent_for(sp_offset):
            return False
        entry_sp = spt.offset_before(self.function.addr, sp_offset)
        if entry_sp is None:
            return False
        for endpoint in self.function.endpoints_with_type["return"]:
            block = self.project.factory.block(endpoint.addr, size=endpoint.size)
            if not block.instruction_addrs or block.vex.jumpkind != "Ijk_Ret":
                continue
            if spt.offset_before(block.instruction_addrs[-1], sp_offset) != entry_sp:
                return False
        return True

    def _balance_stack_with_callee_cleanup(self, spt, run_spt):
        """
        For call sites with unknown caller/callee cleanup configurations (especially with indirect calls), adjust
        the caller/callee cleanup configuration to attempt to balance the stack.

        Returns the StackPointerTracker instance once the stack is properly balanced or after giving up.
        """
        platform = self.project.simos.name if self.project.simos is not None else None
        cc_classes = CC.get(self.project.arch.name, {}).get(platform, []) if platform is not None else []
        if not any(cc_cls.CALLEE_CLEANUP for cc_cls in cc_classes):
            return spt

        callsite_protos = self.kb.callsite_prototypes
        candidates: list[tuple[int, SimCC, SimTypeFunction, SimCC]] = []
        for block in self.function.blocks:
            if (
                block.vex.jumpkind != "Ijk_Call"
                or callsite_protos.is_prototype_certain(block.addr, flavor=self.flavor) is not False
            ):
                continue
            if any(
                isinstance(dst, FuncNode) and not self._is_unresolvable_call_target(dst.addr)
                for dst in self.function.transition_graph.successors(self.function.get_node(block.addr))
            ):
                # direct calls use the callee's calling convention
                continue
            cc = callsite_protos.get_cc(block.addr, flavor=self.flavor)
            proto = callsite_protos.get_prototype(block.addr, flavor=self.flavor)
            if cc is None or proto is None or cc.CALLEE_CLEANUP:
                continue
            if not any(isinstance(loc, SimStackArg) for loc in cc.arg_locs(proto)):
                continue
            cleanup_cc_cls = next(
                (cc_cls for cc_cls in cc_classes if cc_cls.CALLEE_CLEANUP and issubclass(cc_cls, type(cc))), None
            )
            if cleanup_cc_cls is not None:
                candidates.append((block.addr, cc, proto, cleanup_cc_cls(self.project.arch)))
        if not candidates or not self._direct_callee_cleanups_known(spt):
            # an imbalance may be due to a direct callee whose cleanup is unknown
            return spt

        if len(candidates) <= self.MAX_CALLEE_CLEANUP_SUBSET_CANDIDATES:
            subsets_by_size = [list(itertools.combinations(candidates, size)) for size in range(1, len(candidates) + 1)]
        else:
            subsets_by_size = [[tuple(candidates)]]

        def _balanced_spt(subset):
            for addr, _, proto, cleanup_cc in subset:
                callsite_protos.set_prototype(addr, cleanup_cc, proto, flavor=self.flavor)
            new_spt = run_spt()
            for addr, cc, proto, _ in subset:
                callsite_protos.set_prototype(addr, cc, proto, flavor=self.flavor)
            return new_spt if self._stack_balanced(new_spt) else None

        for subsets in subsets_by_size:
            solutions = [(subset, new_spt) for subset in subsets if (new_spt := _balanced_spt(subset)) is not None]
            if len(solutions) > 1:
                # ambiguous
                break
            if solutions:
                subset, new_spt = solutions[0]
                for addr, _, proto, cleanup_cc in subset:
                    callsite_protos.set_prototype(addr, cleanup_cc, proto, flavor=self.flavor)
                return new_spt
        return spt

    def _direct_callee_cleanups_known(self, spt: StackPointerTracker) -> bool:
        """
        Whether every returning direct callee pops a known number of bytes that matches what the stack pointer tracker
        assumes at its call sites. Otherwise, a stack imbalance may be caused by a direct callee.
        """
        for node in self.function.transition_graph:
            for _, dst, data in self.function.transition_graph.out_edges(node, data=True):
                if (
                    data.get("type") != "call"
                    or not isinstance(dst, FuncNode)
                    or self._is_unresolvable_call_target(dst.addr)
                    or not self.kb.functions.contains_addr(dst.addr)
                ):
                    continue
                callee = self.kb.functions.get_by_addr(dst.addr)
                if (
                    callee.returning is False
                    or callee.is_simprocedure
                    or callee.is_plt
                    or callee.get_prototype_source(self.flavor) >= PrototypeSource.SIMPROC
                ):
                    continue
                extra_pop = self.project.analyses[FactCollector].prep(kb=self.kb)(callee, flavor=self.flavor).extra_pop
                if extra_pop is None or extra_pop != spt.callee_cleanup_size_at(node):
                    return False
        return True

    def _is_unresolvable_call_target(self, addr: int) -> bool:
        return isinstance(self.project.hooked_by(addr), UnresolvableCallTarget)

    def block_lifted_with_cross_insn_opt(self, block_addr: int, block_size: int) -> bool:
        return (block_addr, block_size) in self._block_cross_insn_opt

    def _block_is_filler_like(self, addr: int, size: int) -> bool:
        """Whether the block's bytes repeat some stride at least ``CROSS_INSN_OPT_MIN_STRIDE_REPEATS`` times in
        a row. Repeated one-instruction fillers are what cross-instruction folding pays off on."""
        try:
            data = self.project.loader.memory.load(addr, size)
        except KeyError:
            return False
        return (
            self.repeating_stride_run(data, self.CROSS_INSN_OPT_MAX_STRIDE) >= self._cross_insn_opt_min_stride_repeats
        )

    @staticmethod
    def repeating_stride_run(data: bytes, max_stride: int) -> int:
        """The longest run of consecutive repetitions of up to ``max_stride`` bytes in ``data``."""
        n = len(data)
        best = 1 if n else 0
        for stride in range(1, min(max_stride, n // 2) + 1):
            run = 1
            for i in range(stride, n - stride + 1, stride):
                if data[i : i + stride] == data[i - stride : i]:
                    run += 1
                    best = max(best, run)
                else:
                    run = 1
        return best

    @staticmethod
    def binop_count(block: ailment.Block) -> int:
        """The number of binary operations across all statements of ``block``."""
        counter = _BinOpCounter()
        counter.walk(block)
        return counter.count

    @timethis
    def _convert_all(self):
        """
        Convert all VEX blocks in the function graph to AIL blocks, and fill self._blocks.

        :return:    None
        """
        assert self._func_graph is not None
        assert self._blocks_by_addr_and_size is not None

        # enumerate the func graph to determine if we should enable cross-insn opt for large blocks
        if len(self._func_graph) >= self._cross_insn_opt_min_large_block_count:
            large_block_count = 0
            for block_node in self._func_graph:
                if isinstance(block_node, BlockNode) and block_node.size >= self._cross_insn_opt_min_block_size:
                    large_block_count += 1
                    if large_block_count >= self._cross_insn_opt_min_large_block_count:
                        break
            if large_block_count >= self._cross_insn_opt_min_large_block_count:
                self._cross_insn_opt_for_large_blocks = True

        for block_node in self._func_graph:
            ail_block = self._convert(block_node)

            if type(ail_block) is ailment.Block:
                # remove constant pc assignments
                stmts = [
                    stmt
                    for stmt in ail_block.statements
                    if not (
                        isinstance(stmt, ailment.Stmt.Assignment)
                        and isinstance(stmt.dst, ailment.Expr.Register)
                        and stmt.dst.reg_offset == self.project.arch.ip_offset
                        and isinstance(stmt.src, ailment.Expr.Const)
                    )
                ]
                if len(stmts) != len(ail_block.statements):
                    ail_block.statements = stmts

                self._blocks_by_addr_and_size[(block_node.addr, block_node.size)] = ail_block

    def _convert(self, block_node):
        """
        Convert a BlockNode to an AIL block.

        :param block_node:  A BlockNode instance.
        :return:            A converted AIL block.
        :rtype:             ailment.Block
        """

        if type(block_node) is not BlockNode:
            return block_node

        if block_node.size == 0:
            return ailment.Block(block_node.addr, 0, statements=[])

        cross_insn_opt = (
            self._cross_insn_opt_for_large_blocks
            and block_node.size >= self._cross_insn_opt_min_block_size
            and self._block_is_filler_like(block_node.addr, block_node.size)
        )
        block = self.project.factory.block(block_node.addr, block_node.size, cross_insn_opt=cross_insn_opt)
        converted = self._convert_vex(block)
        if cross_insn_opt and self.binop_count(converted) > self._cross_insn_opt_max_binop_count:
            cross_insn_opt = False
            block = self.project.factory.block(block_node.addr, block_node.size, cross_insn_opt=False)
            converted = self._convert_vex(block)
        if cross_insn_opt:
            self._block_cross_insn_opt.add((block_node.addr, block_node.size))

        # architecture-specific setup
        if block.addr == self.function.addr and self.project.arch.name in {"X86", "AMD64"}:
            # setup dflag; this is a hack for most sane ABIs. we may move this logic elsewhere if there are adversarial
            # binaries that mess with dflags and pass them across functions
            dflag_offset, dflag_size = self.project.arch.registers["d"]
            dflag = ailment.Expr.Register(
                self._ail_manager.next_atom(),
                dflag_offset,
                dflag_size * self.project.arch.byte_width,
                ins_addr=block.addr,
            )
            forward = ailment.Expr.Const(
                self._ail_manager.next_atom(), 1, dflag_size * self.project.arch.byte_width, ins_addr=block.addr
            )
            dflag_assignment = ailment.Stmt.Assignment(
                self._ail_manager.next_atom(), dflag, forward, ins_addr=block.addr
            )
            converted.statements.insert(0, dflag_assignment)
        elif (
            block.thumb is True
            and "itstate" in self.project.arch.registers
            and self._func_graph is not None
            and (
                _is_function_entry_fallthrough_block(self._func_graph, self.function.addr, block_node)
                or _has_no_fallthrough_predecessor(self._func_graph, block_node)
            )
        ):
            itstate_offset, itstate_size = self.project.arch.registers["itstate"]
            # LibVEX may infer stale ITSTATE from bytes before context-free lifts of the function's initial blocks.
            # Remove only guards that skip their first instruction; genuine IT blocks later in the function remain.
            stmts = _remove_thumb_entry_itstate_guard(block, converted.statements, itstate_offset)
            if not same_statements(stmts, converted.statements):
                converted.statements = stmts

            itstate = ailment.Expr.Register(
                self._ail_manager.next_atom(),
                itstate_offset,
                itstate_size * self.project.arch.byte_width,
                ins_addr=block.addr,
            )
            cleared = ailment.Expr.Const(
                self._ail_manager.next_atom(), 0, itstate_size * self.project.arch.byte_width, ins_addr=block.addr
            )
            itstate_assignment = ailment.Stmt.Assignment(
                self._ail_manager.next_atom(), itstate, cleared, ins_addr=block.addr
            )
            converted.statements.insert(0, itstate_assignment)

        return converted

    def _convert_vex(self, block):
        fast = self._convert_vex_fast(block)
        # A raw libVEX lift skips postprocessing lifters (gymrat lifters) in PyVEX. We detect these cases by checking
        # if the lifted block is the same size as the original block (which handles the cases where gymrat lifters lift
        # more instructions than the VEX lifter does). If the lifted block is shorter, fall back to the normal & slower
        # conversion path. Note that this is a heuristic; gymrat lifters may produce a block of the same size as the
        # original block.
        if fast is not None and fast.original_size == block.size:
            return fast
        # Fallback: convert the cached pyvex Python IRSB.
        return ailment.IRSBConverter.convert(block.vex, self._ail_manager)

    def _convert_vex_fast(self, block):
        """
        Convert ``block`` to AIL via the Rust libVEX-lift fast path, which directly lifts a C IRSB from libVEX.
        Returns ``None`` when the block was produced in a way the direct re-lift can't faithfully reproduce, e.g.,
        patched/self-modifying memory, the P-code engine, or a non-VEX/ARM-thumb edge case.
        """
        if "vex" not in ailment.available_converters:
            return None
        engine = self.project.factory.default_engine
        # Bail if the engine would instead read from patched/self-modifying state, or isn't VEX.
        if getattr(engine, "selfmodifying_code", False):
            return None
        if self.project.kb.patches.values():
            return None
        if not hasattr(engine, "_default_opt_level"):
            return None  # not a VEX engine (e.g. P-code)

        arch = self.project.arch
        thumb = 1 if block.thumb is True else 0
        opt_level = block._opt_level
        if opt_level is None:
            opt_level = engine._default_opt_level
        strict_block_end = block._strict_block_end
        if strict_block_end is None:
            strict_block_end = engine.default_strict_block_end

        size = block.size

        # Pass to libVEX the whole memory backer, with ``bytes_offset`` = (addr - backer_start) + thumb. The offset
        # doubles as libVEX's lookback window, which ARM/THUMB decoding needs for IT-state.
        base_addr = (block.addr & ~1) if thumb else block.addr
        clemory = self.project.loader.memory_ro_view
        if clemory is None:
            clemory = self.project.loader.memory
        try:
            start, backer = next(clemory.backers(base_addr))
        except (StopIteration, KeyError):
            return None
        if start > base_addr or not isinstance(backer, (bytes, bytearray, memoryview)):
            return None
        offset = base_addr - start
        if offset < 0 or offset >= len(backer):
            return None

        lift_addr = base_addr | thumb
        try:
            return ailment.VEXIRSBConverter.convert_from_lift(
                arch,
                lift_addr,
                backer,
                self._ail_manager,
                opt_level=opt_level,
                strict_block_end=strict_block_end,
                cross_insn_opt=block._cross_insn_opt,
                max_bytes=size,
                bytes_offset=offset + thumb,
            )
        except Exception:  # pylint: disable=broad-except
            l.debug("convert_from_lift fast path failed at %#x; falling back", block.addr, exc_info=True)
            return None

    @timethis
    def _replace_single_target_indirect_transitions(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Remove single-target indirect jumps and calls and replace them with direct jumps or calls.
        """
        if self._cfg is None:
            return ail_graph

        for block in ail_graph.nodes():
            if not block.statements:
                continue
            last_stmt = block.statements[-1]
            if (
                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
                and not isinstance(last_stmt.expr.target, ailment.Expr.Const)
            ):
                # indirect call
                # consult CFG to see if this is a call with a single successor
                node = self._cfg.get_any_node(block.addr)
                if node is None:
                    continue
                successors = [
                    node
                    for node, jk in self._cfg.get_successors_and_jumpkinds(node)
                    if jk == "Ijk_Call" or jk.startswith("Ijk_Sys")
                ]
                if len(successors) == 1:
                    succ_addr = successors[0].addr
                    if not self.project.is_hooked(succ_addr) or not isinstance(
                        self.project.hooked_by(successors[0].addr), UnresolvableCallTarget
                    ):
                        # found a single successor - replace the last statement.
                        assert isinstance(last_stmt.expr.target, ailment.Expr.Expression)  # not a string
                        assert isinstance(successors[0].addr, int)
                        old_call = last_stmt.expr
                        old_cc = self.variable_map.calling_convention(old_call)
                        old_proto = self.variable_map.prototype(old_call)
                        new_call = ailment.Expr.Call(
                            old_call.idx,
                            ailment.Expr.Const(self._ail_manager.next_atom(), successors[0].addr, old_call.target.bits),
                            args=old_call.args,
                            bits=old_call.bits,
                            **old_call.tags,
                        )
                        new_last_stmt = ailment.Stmt.SideEffectStatement(
                            self._ail_manager.next_atom(),
                            new_call,
                            ret_expr=last_stmt.ret_expr,
                            fp_ret_expr=last_stmt.fp_ret_expr,
                            **last_stmt.tags,
                        )
                        if old_cc is not None:
                            self.variable_map.set_calling_convention(new_call, old_cc)
                        if old_proto is not None:
                            self.variable_map.set_prototype(new_call, old_proto)
                        block.statements[-1] = new_last_stmt

            elif isinstance(last_stmt, ailment.Stmt.Jump) and not isinstance(last_stmt.target, ailment.Expr.Const):
                # indirect jump
                # consult CFG to see if there is a jump with a single successor
                node = self._cfg.get_any_node(block.addr)
                if node is None:
                    continue
                successors = self._cfg.get_successors(node, excluding_fakeret=True, jumpkind="Ijk_Boring")
                if len(successors) == 1 and not isinstance(
                    self.project.hooked_by(successors[0].addr), UnresolvableJumpTarget
                ):
                    # found a single successor - replace the last statement
                    assert isinstance(successors[0].addr, int)
                    block.statements[-1] = last_stmt.copy_with(
                        target=ailment.Expr.Const(
                            self._ail_manager.next_atom(), successors[0].addr, last_stmt.target.bits
                        )
                    )

        return ail_graph

    @timethis
    def _replace_tail_jumps_with_calls(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Rewrite tail jumps to functions as call statements.
        """
        for block in list(ail_graph.nodes()):
            if ail_graph.out_degree[block] > 1:
                continue

            last_stmt = block.statements[-1]
            # Enumerate (slot_name, target) pairs so the call_block.addr rewrite can name the slot to replace.
            if isinstance(last_stmt, ailment.Stmt.Jump):
                slots = [("target", last_stmt.target)]
                replace_last_stmt = True
            elif isinstance(last_stmt, ailment.Stmt.ConditionalJump):
                slots = [
                    ("true_target", last_stmt.true_target),
                    ("false_target", last_stmt.false_target),
                ]
                replace_last_stmt = False
            else:
                continue

            for slot_name, target in slots:
                if not isinstance(target, ailment.Const) or not self.kb.functions.contains_addr(target.value):
                    continue
                if target.value == self.function.addr:
                    # a jump back to the current function is a loop back edge, not a call to other functions
                    continue

                target_func = self.kb.functions.get_by_addr(target.value)

                ret_reg_offset = self.project.arch.ret_offset
                if target_func.returning and ret_reg_offset is not None:
                    tags = dict(target.tags)
                    tags.pop("reg_name", None)
                    ret_expr = ailment.Expr.Register(
                        self._ail_manager.next_atom(),
                        ret_reg_offset,
                        self.project.arch.bits,
                        reg_name=self.project.arch.translate_register_name(ret_reg_offset, size=self.project.arch.bits),
                        **tags,
                    )
                else:
                    ret_expr = None

                call_stmt = ailment.Stmt.SideEffectStatement(
                    self._ail_manager.next_atom(),
                    ailment.Expr.Call(
                        self._ail_manager.next_atom(),
                        target.copy(),
                        **last_stmt.tags,
                    ),
                    ret_expr=ret_expr,
                    **last_stmt.tags,
                )

                if replace_last_stmt:
                    call_block = block
                    block.statements[-1] = call_stmt
                else:
                    call_block = ailment.Block(self.new_block_addr(), 1, statements=[call_stmt])
                    ail_graph.add_edge(block, call_block)
                    last_stmt = last_stmt.copy_with(
                        **{slot_name: ailment.Expr.Const(target.idx, call_block.addr, target.bits, **target.tags)}
                    )
                    block.statements[-1] = last_stmt

                if target_func.returning:
                    ret_stmt = ailment.Stmt.Return(self._ail_manager.next_atom(), [], **last_stmt.tags)
                    ret_block = ailment.Block(self.new_block_addr(), 1, statements=[ret_stmt])
                    ail_graph.add_edge(call_block, ret_block, type="fake_return")

        return ail_graph

    @timethis
    def _fix_special_call_calling_conventions(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Fix the calling convention for special function calls.
        """
        guard_check_slots = self._guard_check_icall_slots()
        for block in list(ail_graph.nodes()):
            last_stmt = block.statements[-1]
            if (
                guard_check_slots
                and isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
                and self._is_call_through_pointer_slot(block, last_stmt.tags["ins_addr"], guard_check_slots)
            ):
                # the Control-Flow-Guard check takes the target of the checked indirect call as its only argument
                block.statements[-1] = self._make_single_reg_arg_call(last_stmt)
                self._guard_check_icall_ins_addrs.add(last_stmt.tags["ins_addr"])
                continue

            if (
                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
                and isinstance(last_stmt.expr.target, ailment.Expr.Const)
            ):
                target = last_stmt.expr.target.value
            else:
                continue

            if not self.kb.functions.contains_addr(target):
                continue
            target_func = self.kb.functions.get_by_addr(target)
            if target_func.name == "_security_check_cookie" and self.project.arch.name in {"X86", "AMD64"}:
                block.statements[-1] = self._make_single_reg_arg_call(last_stmt)

        return ail_graph

    def _make_single_reg_arg_call(
        self, last_stmt: ailment.Stmt.SideEffectStatement
    ) -> ailment.Stmt.SideEffectStatement:
        """
        Rewrite an x86/AMD64 call into `void f(unsigned int)` taking its only argument in ecx/rcx.
        """
        assert isinstance(last_stmt.expr, ailment.Expr.Call)
        arg = SimRegArg("ecx", 32) if self.project.arch.bits == 32 else SimRegArg("rcx", 64)
        arg_offset, arg_bits = self.project.arch.registers[arg.reg_name]
        arg_expr = ailment.Expr.Register(
            self._ail_manager.next_atom(),
            arg_offset,
            arg_bits * self.project.arch.byte_width,
            **last_stmt.tags,
        )
        IntCls = SimTypeInt if self.project.arch.bits == 32 else SimTypeLongLong
        call_tags = {**last_stmt.tags, "is_prototype_guessed": False}
        new_call = ailment.Expr.Call(
            self._ail_manager.next_atom(),
            last_stmt.expr.target.copy(),
            args=[arg_expr],
            **call_tags,
        )
        self.variable_map.set_calling_convention(new_call, SimCCUsercall(self.project.arch, [arg], []))
        self.variable_map.set_prototype(
            new_call,
            SimTypeFunction([IntCls(signed=False)], SimTypeBottom(label="void")).with_arch(self.project.arch),
        )
        return ailment.Stmt.SideEffectStatement(
            self._ail_manager.next_atom(),
            new_call,
            ret_expr=None,
            **last_stmt.tags,
        )

    def _apply_callsite_prototype_and_calling_convention(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        for block in ail_graph.nodes():
            if not block.statements:
                continue

            last_stmt = block.statements[-1]
            if not (
                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
            ):
                continue

            cc = self.variable_map.calling_convention(last_stmt.expr)
            prototype = self.variable_map.prototype(last_stmt.expr)
            if cc and prototype:
                continue

            # manually-specified call-site prototype
            has_callsite_prototype = self.kb.callsite_prototypes.has_prototype(block.addr, flavor=self.flavor)
            if has_callsite_prototype:
                manually_specified = self.kb.callsite_prototypes.is_prototype_manual(block.addr, flavor=self.flavor)
                if manually_specified:
                    cc = self.kb.callsite_prototypes.get_cc(block.addr, flavor=self.flavor)
                    prototype = self.kb.callsite_prototypes.get_prototype(block.addr, flavor=self.flavor)

            # function-specific prototype
            func = None
            if cc is None or prototype is None:
                target = None
                if isinstance(last_stmt.expr.target, ailment.Expr.Const):
                    target = last_stmt.expr.target.value

                if target is not None and target in self.kb.functions:
                    # function-specific logic when the calling target is known
                    func = self.kb.functions[target]
                    if func.get_prototype(self.flavor) is None:
                        func.find_declaration()
                    cc = func.calling_convention
                    prototype = func.get_prototype(self.flavor)

            # automatically recovered call-site prototype
            if (cc is None or prototype is None) and has_callsite_prototype:
                cc = self.kb.callsite_prototypes.get_cc(block.addr, flavor=self.flavor)
                prototype = self.kb.callsite_prototypes.get_prototype(block.addr, flavor=self.flavor)

            # ensure the prototype has been resolved
            if prototype is not None and func is not None:
                # make sure the function prototype is resolved.
                # TODO: Cache resolved function prototypes globally
                prototype_libname = func.prototype_libname
                if prototype_libname is not None:
                    prototype = dereference_simtype_by_lib(prototype, prototype_libname)

            if cc is None:
                l.warning("Call site %#x (callee %s) has an unknown calling convention.", block.addr, repr(func))

            assert prototype is None or isinstance(prototype, SimTypeFunction)
            self.variable_map.set_calling_convention(last_stmt.expr, cc)
            self.variable_map.set_prototype(last_stmt.expr, prototype)
            is_proto_guessed = True if func is None else not func.is_prototype_groundtruth_for(self.flavor)
            block.statements[-1] = last_stmt.copy_with(
                tags={**last_stmt.tags, "is_prototype_guessed": is_proto_guessed},
                expr=copy_expr_with_tags(last_stmt.expr, is_prototype_guessed=is_proto_guessed),
            )

        return ail_graph

    @timethis
    def _make_ailgraph(self) -> networkx.DiGraph:
        return self._function_graph_to_ail_graph(self._func_graph)

    @timethis
    def _simplify_blocks(
        self,
        ail_graph: networkx.DiGraph,
        stack_pointer_tracker=None,
        cache: dict[ailment.Block, NamedTuple] | None = None,
        preserve_vvar_ids: set[int] | None = None,
        type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]] | None = None,
        only_blocks: set[tuple[int, int]] | None = None,
    ):
        """
        Simplify all blocks in self._blocks.

        :param ail_graph:               The AIL function graph.
        :param stack_pointer_tracker:   The RegisterDeltaTracker analysis instance.
        :param cache:                   A block-level cache that stores reaching definition analysis results and
                                        propagation results.
        :param only_blocks:             If not None, only simplify blocks whose (addr, idx) is in this set; all other
                                        blocks are left unchanged. Used to skip re-simplifying blocks that have not
                                        changed since they were last simplified.
        :return:                        None
        """

        blocks_by_addr_and_idx: dict[ailment.Address, ailment.Block] = {}

        if cache is None:
            cache = {}

        # definitions are read from the pre-simplification graph; simplification keeps their semantics
        graph_defs = GraphVVarDefs(ail_graph)
        for ail_block in ail_graph.nodes():
            if only_blocks is not None and (ail_block.addr, ail_block.idx) not in only_blocks:
                continue
            simplified_block = self._simplify_block(
                ail_block,
                stack_pointer_tracker=stack_pointer_tracker,
                cache=cache,
                preserve_vvar_ids=preserve_vvar_ids,
                type_hints=type_hints,
                graph_defs=graph_defs,
            )
            if simplified_block is not None:
                key = ail_block.addr, ail_block.idx
                blocks_by_addr_and_idx[key] = simplified_block

        # update blocks_map to allow node_addr to node lookup
        def _replace_node_handler(node):
            key = node.addr, node.idx
            if key in blocks_by_addr_and_idx:
                return blocks_by_addr_and_idx[key]
            return None

        AILGraphWalker(ail_graph, _replace_node_handler, replace_nodes=True).walk()

        return ail_graph

    def _get_peephole_bundle(
        self,
        preserve_vvar_ids: set[int] | None,
        type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]] | None,
    ) -> PeepholeOptimizationBundle:
        """
        Return the cached PeepholeOptimizationBundle, rebuilding if any construction parameter changed.
        """
        bundle = self._peephole_bundle
        if bundle is None or not bundle.matches(
            self.project,
            self._ail_manager,
            self.function.addr,
            preserve_vvar_ids,
            type_hints,
            self.peephole_optimizations,
        ):
            bundle = PeepholeOptimizationBundle(
                self.project,
                self.kb,
                self._ail_manager,
                func_addr=self.function.addr,
                preserve_vvar_ids=preserve_vvar_ids,
                type_hints=type_hints,
                peephole_optimizations=self.peephole_optimizations,
            )
            self._peephole_bundle = bundle
        return bundle

    def _simplify_block(
        self,
        ail_block,
        stack_pointer_tracker=None,
        cache=None,
        preserve_vvar_ids: set[int] | None = None,
        type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]] | None = None,
        graph_defs: GraphVVarDefs | None = None,
    ) -> ailment.Block | None:
        """
        Simplify a single AIL block.

        :param ailment.Block ail_block: The AIL block to simplify.
        :param stack_pointer_tracker:   The RegisterDeltaTracker analysis instance.
        :param graph_defs:              Unique vvar definitions of the whole function graph.
        :return:                        A simplified AIL block.
        """

        cached_prop = None
        cache_item = None
        cache_key = ail_block.addr, ail_block.idx
        if cache:
            cache_item = cache.get(cache_key, None)
            if cache_item:
                # cache hit
                cached_prop = cache_item.prop

        simp = BlockSimplifier(
            self.project,
            ail_block,
            self._ail_manager,
            self.function.addr,
            stack_pointer_tracker=stack_pointer_tracker,
            cached_propagator=cached_prop,
            preserve_vvar_ids=preserve_vvar_ids,
            type_hints=type_hints,
            peephole_bundle=self._get_peephole_bundle(preserve_vvar_ids, type_hints),
            graph_defs=graph_defs,
        )
        # update the cache
        if cache is not None:
            if cache_item:
                del cache[cache_key]
            cache[cache_key] = BlockCache(simp._propagator)
        return simp.result_block

    @timethis
    def _simplify_function(
        self,
        ail_graph,
        remove_dead_memdefs=False,
        stackarg_offset_manager: StackArgOffsetManager | None = None,
        unify_variables=False,
        max_iterations: int = 8,
        narrow_expressions=False,
        narrow_rounds: int | None = 1,
        only_consts=False,
        fold_callexprs_into_conditions=False,
        rewrite_ccalls=True,
        rename_ccalls=True,
        removed_vvar_ids: set[int] | None = None,
        arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]] | None = None,
        preserve_vvar_ids: set[int] | None = None,
        simplify_blocks: bool = True,
        remove_dead_assignments=True,
    ) -> bool:
        """
        Simplify the entire function until it reaches a fixed point or hitting the maximum number of iterations.

        :param narrow_rounds:   How many leading iterations run expression narrowing, or None to narrow on every
                                iteration. Narrowing is not part of the fixed point, so a caller that needs more than
                                one narrowing round asks for it here instead of calling this method twice.
        :return:                True if a fixed point was reached, False if the iteration limit was hit first (in
                                which case the graph may still be simplifiable).
        """

        for idx in range(max_iterations):
            simplified = self._simplify_function_once(
                ail_graph,
                remove_dead_memdefs=remove_dead_memdefs,
                unify_variables=unify_variables,
                stackarg_offset_manager=stackarg_offset_manager,
                narrow_expressions=narrow_expressions and (narrow_rounds is None or idx < narrow_rounds),
                only_consts=only_consts,
                fold_callexprs_into_conditions=fold_callexprs_into_conditions,
                rewrite_ccalls=rewrite_ccalls,
                rename_ccalls=rename_ccalls,
                removed_vvar_ids=removed_vvar_ids,
                arg_vvars=arg_vvars,
                preserve_vvar_ids=preserve_vvar_ids,
                simplify_blocks=simplify_blocks,
                remove_dead_assignments=remove_dead_assignments,
            )
            if not simplified:
                return True
        return False

    @timethis
    def _simplify_function_once(
        self,
        ail_graph,
        remove_dead_memdefs=False,
        stackarg_offset_manager: StackArgOffsetManager | None = None,
        unify_variables=False,
        narrow_expressions=False,
        only_consts=False,
        fold_callexprs_into_conditions=False,
        rewrite_ccalls=True,
        rename_ccalls=True,
        removed_vvar_ids: set[int] | None = None,
        arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]] | None = None,
        preserve_vvar_ids: set[int] | None = None,
        simplify_blocks: bool = True,
        remove_dead_assignments=True,
    ):
        """
        Simplify the entire function once.

        :return:    None
        """

        simp = self.project.analyses[AILSimplifier].prep(
            fail_fast=self._fail_fast,
        )(
            self.function,
            func_graph=ail_graph,
            remove_dead_memdefs=remove_dead_memdefs,
            unify_variables=unify_variables,
            stackarg_offset_manager=stackarg_offset_manager,
            ail_manager=self._ail_manager,
            gp=self.function.info.get("gp", None) if self.project.arch.name in {"MIPS32", "MIPS64"} else None,
            narrow_expressions=narrow_expressions,
            fold_expressions=self._fold_expressions,
            only_consts=only_consts,
            fold_callexprs_into_conditions=fold_callexprs_into_conditions,
            use_callee_saved_regs_at_return=not self._register_save_areas_removed,
            rewrite_ccalls=rewrite_ccalls,
            rename_ccalls=rename_ccalls,
            removed_vvar_ids=removed_vvar_ids,
            arg_vvars=arg_vvars,
            avoid_vvar_ids=preserve_vvar_ids,
            remove_dead_assignments=remove_dead_assignments,
        )
        # cache the simplifier's RDA analysis
        self.reaching_definitions = simp._reaching_definitions

        # the function graph has been updated at this point
        if not simp.simplified:
            return False

        if simplify_blocks:
            # invoke BlockSimplifier to apply peephole optimizations if possible. Only the blocks that AILSimplifier
            # actually modified can simplify any further (block simplification is idempotent), so we restrict the work
            # to those instead of re-simplifying the entire graph.
            self._simplify_blocks(
                ail_graph,
                stack_pointer_tracker=self._spt,
                preserve_vvar_ids=preserve_vvar_ids,
                type_hints=self._type_hints,
                only_blocks=simp.simplified_blocks,
            )

        return True

    @timethis
    def _run_simplification_passes(
        self,
        ail_graph,
        stage: OptimizationPassStage = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION,
        stack_items: dict[int, StackItem] | None = None,
        stack_pointer_tracker=None,
        **kwargs,
    ) -> tuple[bool, networkx.DiGraph]:
        """
        :return: A tuple of (any simplifications were made and the graph was changed, the resulting AIL graph).
        """

        addr_and_idx_to_blocks: dict[ailment.Address, ailment.Block] = {}
        addr_to_blocks: dict[int, set[ailment.Block]] = defaultdict(set)

        # update blocks_map to allow node_addr to node lookup
        def _updatedict_handler(node):
            addr_and_idx_to_blocks[(node.addr, node.idx)] = node
            addr_to_blocks[node.addr].add(node)

        AILGraphWalker(ail_graph, _updatedict_handler).walk()

        simplified = False

        # Run each pass
        for pass_ in self._optimization_passes:
            if stage != pass_.STAGE:
                continue

            if (
                self._save_unoptimized_graph
                and pass_ in DUPLICATING_OPTS + CONDENSING_OPTS
                and self.unoptimized_graph is None
            ):
                # save a copy the first time any optimization that could alter the structure of the graph is applied
                self.unoptimized_graph = self._copy_graph(ail_graph)

            pass_ = timethis(pass_)
            a = pass_(
                self.function,
                self._ail_manager,
                blocks_by_addr=addr_to_blocks,
                blocks_by_addr_and_idx=addr_and_idx_to_blocks,
                graph=ail_graph,
                kb=self.kb,
                vvar_id_start=self.vvar_id_start,
                entry_node_addr=self.entry_node_addr,
                scratch=self.optimization_scratch,
                force_loop_single_exit=self._force_loop_single_exit,
                refine_loops_with_single_successor=self._refine_loops_with_single_successor,
                expose_loop_head_backedges=self._expose_loop_head_backedges,
                force_single_loop_entry=self._force_single_loop_entry,
                fold_expressions=self._fold_expressions,
                stack_pointer_tracker=stack_pointer_tracker,
                notes=self.notes,
                static_vvars=self.static_vvars,
                static_buffers=self.static_buffers,
                known_patterns=self._known_patterns,
                recognize_known_patterns=self._recognize_known_patterns,
                **kwargs,
            )
            if a.out_graph:
                # use the new graph
                ail_graph = a.out_graph
                self.vvar_id_start = a.vvar_id_start
                simplified = True
            if stack_items is not None and a.stack_items:
                stack_items.update(a.stack_items)

        return simplified, ail_graph

    @timethis
    def _create_function_argument_vvars(self, arg_list) -> dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]]:
        arg_vvars = {}
        for arg in arg_list:
            if isinstance(arg, SimRegisterVariable):
                # get the full register if needed
                arg_vvar = ailment.Expr.VirtualVariable(
                    self._ail_manager.next_atom(),
                    self.vvar_id_start,
                    arg.bits,
                    ailment.Expr.VirtualVariableCategory.PARAMETER,
                    oident=(ailment.Expr.VirtualVariableCategory.REGISTER, arg.reg),
                    ins_addr=self.function.addr,
                    vex_block_addr=self.function.addr,
                )
                self.vvar_id_start += 1
                arg_vvars[arg_vvar.varid] = arg_vvar, arg
            elif isinstance(arg, SimStackVariable):
                arg_vvar = ailment.Expr.VirtualVariable(
                    self._ail_manager.next_atom(),
                    self.vvar_id_start,
                    arg.bits,
                    ailment.Expr.VirtualVariableCategory.PARAMETER,
                    oident=(ailment.Expr.VirtualVariableCategory.STACK, arg.offset),
                    ins_addr=self.function.addr,
                    vex_block_addr=self.function.addr,
                )
                self.vvar_id_start += 1
                arg_vvars[arg_vvar.varid] = arg_vvar, arg
            elif isinstance(arg, SimComboRegisterVariable):
                # create one full-width register vvar for each constituent register; the function body reads the
                # constituent registers, and these vvars are what those reads resolve to during ssailification
                reg_vvars = []
                for reg_offset in arg.reg_offsets:
                    reg_vvar = ailment.Expr.VirtualVariable(
                        self._ail_manager.next_atom(),
                        self.vvar_id_start,
                        self.project.arch.bits,
                        ailment.Expr.VirtualVariableCategory.REGISTER,
                        oident=reg_offset,
                        ins_addr=self.function.addr,
                        vex_block_addr=self.function.addr,
                    )
                    reg_vvars.append(reg_vvar)
                    self.vvar_id_start += 1
                arg_vvar = ailment.Expr.VirtualVariable(
                    self._ail_manager.next_atom(),
                    self.vvar_id_start,
                    arg.bits,
                    ailment.Expr.VirtualVariableCategory.PARAMETER,
                    oident=(ailment.Expr.VirtualVariableCategory.COMBO_REGISTER, arg.reg_offsets),
                    ins_addr=self.function.addr,
                    vex_block_addr=self.function.addr,
                    reg_vvars=reg_vvars,
                )
                self.vvar_id_start += 1
                arg_vvars[arg_vvar.varid] = arg_vvar, arg

        return arg_vvars

    @timethis
    def _transform_to_ssa_level0(
        self, ail_graph: networkx.DiGraph, func_args: set[ailment.Expr.VirtualVariable]
    ) -> networkx.DiGraph:
        ssailification = self.project.analyses[Ssailification].prep(fail_fast=self._fail_fast)(
            self.function,
            ail_graph,
            entry=next(iter(bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr)),
            ail_manager=self._ail_manager,
            ssa_stackvars=False,
            func_args=func_args,
            vvar_id_start=self.vvar_id_start,
            flavor=self.flavor,
        )
        self.vvar_id_start = ssailification.max_vvar_id + 1
        self._resize_function_arguments(ssailification.resized_func_args)
        assert ssailification.out_graph is not None
        return ssailification.out_graph

    @timethis
    def _transform_to_ssa_level1(
        self, ail_graph: networkx.DiGraph, func_args: set[ailment.Expr.VirtualVariable]
    ) -> networkx.DiGraph:
        ssailification = self.project.analyses[Ssailification].prep(fail_fast=self._fail_fast)(
            self.function,
            ail_graph,
            entry=next(iter(bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr)),
            ail_manager=self._ail_manager,
            ssa_tmps=True,
            ssa_stackvars=True,
            func_args=func_args,
            vvar_id_start=self.vvar_id_start,
            flavor=self.flavor,
        )
        self.vvar_id_start = ssailification.max_vvar_id + 1
        self._resize_function_arguments(ssailification.resized_func_args)
        assert ssailification.out_graph is not None
        return ssailification.out_graph

    def _resize_function_arguments(
        self, resized_func_args: dict[ailment.Expr.VirtualVariable, ailment.Expr.VirtualVariable]
    ) -> None:
        for old, new in resized_func_args.items():
            if self.func_args is not None:
                self.func_args.discard(old)
                self.func_args.add(new)
            if self.arg_vvars is not None:
                for k, (v1, v2) in self.arg_vvars.items():
                    if v1 == old:
                        newvar = v2.copy()
                        newvar.size = new.size
                        self.arg_vvars[k] = (new, newvar)

    @timethis
    def _collect_dephi_vvar_mapping_and_rewrite_blocks(
        self, ail_graph: networkx.DiGraph, arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]]
    ) -> tuple[dict[int, int], set[int]]:
        dephication = self.project.analyses.GraphDephicationVVarMapping(
            self.function,
            ail_graph,
            self._ail_manager,
            fail_fast=self._fail_fast,
            entry=next(iter(bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr)),
            vvar_id_start=self.vvar_id_start,
            arg_vvars=[arg_vvar for arg_vvar, _ in arg_vvars.values()],
        )
        self.vvar_id_start = dephication.vvar_id_start + 1
        return dephication.vvar_to_vvar_mapping, dephication.copied_vvar_ids

    @staticmethod
    def _expand_argloc(arg_loc: SimFunctionArgument) -> list[SimStackArg | SimRegArg | SimReferenceArgument]:
        if isinstance(arg_loc, SimComboArg):
            # a ComboArg spans across multiple locations (mostly stack but *in theory* can also be spanning
            # across registers). most importantly, a ComboArg represents one variable, not multiple, but we
            # have no way to know that until later down the pipeline.
            return arg_loc.locations
        if isinstance(arg_loc, SimStructArg):
            tmp_locs = []
            for field_name in arg_loc.struct.fields:
                if field_name not in arg_loc.locs:
                    continue
                tmp_locs += Clinic._expand_argloc(arg_loc.locs[field_name])
            return tmp_locs
        if isinstance(arg_loc, SimArrayArg):
            # a fixed-size array field: one location per element
            tmp_locs = []
            for loc in arg_loc.locs:
                tmp_locs += Clinic._expand_argloc(loc)
            return tmp_locs
        if isinstance(arg_loc, (SimRegArg, SimStackArg, SimReferenceArgument)):
            return [arg_loc]
        raise NotImplementedError("Not implemented yet.")

    @timethis
    def _make_argument_list(self) -> list[SimVariable]:
        prototype = self.function.get_prototype(self.flavor)
        if self.function.calling_convention is not None and prototype is not None:
            args: list[SimFunctionArgument] = self.function.calling_convention.arg_locs(prototype)
            if self._flatten_args:
                new_args = []
                for arg in args:
                    if isinstance(arg, SimStructArg):
                        new_args.extend(self._expand_argloc(arg))
                    else:
                        new_args.append(arg)
                args = new_args
            arg_vars: list[SimVariable] = []
            if args:
                arg_names = prototype.arg_names or ()
                for idx, arg in enumerate(args):
                    if isinstance(arg, SimLyingRegArg) and arg.x87_index is not None:
                        # st(i) at the function entry, where ftop is 0
                        argvar = SimRegisterVariable(
                            self.project.arch.registers["fpreg"][0] + arg.x87_index * 8,
                            arg.size,
                            ident=f"arg_{idx}",
                            name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                            region=self.function.addr,
                        )
                    elif isinstance(arg, SimRegArg):
                        # reg_offset locates a narrow value inside a big-endian register (r2_32 in r2 on s390x)
                        argvar = SimRegisterVariable(
                            self.project.arch.registers[arg.reg_name][0] + arg.reg_offset,
                            arg.size,
                            ident=f"arg_{idx}",
                            name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                            region=self.function.addr,
                        )
                    elif isinstance(arg, SimStackArg):
                        argvar = SimStackVariable(
                            arg.stack_offset,
                            arg.size,
                            base="bp",
                            ident=f"arg_{idx}",
                            name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                            region=self.function.addr,
                        )
                    elif isinstance(arg, (SimStructArg, SimComboArg)):
                        locs = self._expand_argloc(arg)
                        if locs and all(isinstance(loc, SimRegArg) for loc in locs):
                            reg_offsets = []
                            reg_names = []
                            for loc in locs:
                                assert isinstance(loc, SimRegArg)
                                reg_offsets.append(self.project.arch.registers[loc.reg_name][0])
                                reg_names.append(loc.reg_name)
                            argvar = SimComboRegisterVariable(
                                tuple(reg_offsets),
                                arg.size,
                                ident=f"arg_{idx}",
                                name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                                region=self.function.addr,
                            )
                        elif locs and all(isinstance(loc, SimStackArg) for loc in locs):
                            # a stack-resident aggregate (Go's ABI0 strings, slices, interfaces): one stack variable
                            # over the whole span; the body's word reads extract from it
                            stack_locs = [loc for loc in locs if isinstance(loc, SimStackArg)]
                            start = min(loc.stack_offset for loc in stack_locs)
                            end = max(loc.stack_offset + loc.size for loc in stack_locs)
                            argvar = SimStackVariable(
                                start,
                                end - start,
                                base="bp",
                                ident=f"arg_{idx}",
                                name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                                region=self.function.addr,
                            )
                        else:
                            if not locs:
                                l.warning(
                                    "Argument %d of function %r is a struct argument without any known "
                                    "location; the struct is likely empty or unknown during decompilation. "
                                    "Treating it as an opaque variable.",
                                    idx,
                                    self.function,
                                )
                            argvar = SimVariable(
                                ident=f"arg_{idx}",
                                name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                                region=self.function.addr,
                                size=arg.size or self.project.arch.bytes,
                            )
                    else:
                        argvar = SimVariable(
                            ident=f"arg_{idx}",
                            name=arg_names[idx] if idx < len(arg_names) and arg_names[idx] else f"a{idx}",
                            region=self.function.addr,
                            size=arg.size,
                        )
                    arg_vars.append(argvar)
            return arg_vars
        return []

    @timethis
    def _make_callsites(
        self,
        ail_graph,
        func_args: set[ailment.Expr.VirtualVariable] | None = None,
        stack_pointer_tracker=None,
        preserve_vvar_ids: set[int] | None = None,
    ):
        """
        Simplify all function call statements.
        """

        # Computing reaching definitions
        rd = self._compute_reaching_definitions(func_args=func_args) if func_args is not None else None

        stackarg_offset_manager = StackArgOffsetManager(self.project.arch.bits)
        removed_vvar_ids = set()

        def _handler(block):
            nonlocal stackarg_offset_manager, removed_vvar_ids
            csm = CallSiteMaker(
                self.project,
                block,
                reaching_definitions=rd,
                stack_pointer_tracker=stack_pointer_tracker,
                ail_manager=self._ail_manager,
                x87_call_ftop=self._x87_call_ftop,
                flavor=self.flavor,
            )
            stackarg_offset_manager.merge(csm.stackarg_offset_manager)
            if csm.removed_vvar_ids:
                removed_vvar_ids |= csm.removed_vvar_ids
            if csm.result_block and csm.result_block != block:
                ail_block = csm.result_block
                simp = BlockSimplifier(
                    self.project,
                    ail_block,
                    self._ail_manager,
                    self.function.addr,
                    stack_pointer_tracker=stack_pointer_tracker,
                    preserve_vvar_ids=preserve_vvar_ids,
                    peephole_bundle=self._get_peephole_bundle(preserve_vvar_ids, None),
                )
                return simp.result_block
            return None

        # rewriting call-sites at this point, pre-inlining, causes issues with incorrect call signatures
        if not self._inlining_parents:
            AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        # fix up x87 FP call return values after every callsite processing pass
        self._fix_fp_call_return_values(ail_graph)

        return ail_graph, stackarg_offset_manager, removed_vvar_ids

    def _fix_fp_call_return_values(self, ail_graph: networkx.DiGraph) -> None:
        """
        On x87, the FP return register (ST0) uses PutI/GetI (indexed array), so
        fp_ret_offset is None and fp_ret_expr is never set on call statements.
        Fix this with the st(0) register the IRegisterResolver tracked after the
        call, or by scanning successor blocks for fpreg reads, for calls whose
        callees return float/double.
        """
        fpreg_info = self.project.arch.registers.get("fpreg")
        if fpreg_info is None:
            return
        fpreg_offset, fpreg_size = fpreg_info

        for block in list(ail_graph.nodes()):
            if not block.statements:
                continue
            last_stmt = block.statements[-1]
            if not isinstance(last_stmt, ailment.Stmt.SideEffectStatement):
                continue
            if last_stmt.fp_ret_expr is not None:
                continue

            # Check if the callee returns a float type
            call_expr = last_stmt.expr
            if not isinstance(call_expr, ailment.Expr.Call):
                continue
            proto = self.variable_map.prototype(call_expr)
            if proto is None or not isinstance(proto.returnty, (SimTypeFloat, SimTypeDouble)):
                continue

            ins_addr = call_expr.tags.get("ins_addr")
            fp_reg_offset = self._x87_call_st0.get(ins_addr) if isinstance(ins_addr, int) else None
            if fp_reg_offset is None:
                # Find the fpreg read in a successor block
                fp_reg_offset = self._find_fp_ret_in_successors(ail_graph, block, fpreg_offset, fpreg_size)
            if fp_reg_offset is None:
                continue

            # Create fp_ret_expr and clear ret_expr (FP return, not integer return)
            # Use the prototype return size (32 for float, 64 for double) so the
            # Call expression width matches the declared type.  VEX models x87 as
            # F64 internally, but the caller narrows via fstps/fstpl.
            ret_bits = proto.returnty.with_arch(self.project.arch).size or 64
            ret_bytes = max(ret_bits // 8, 1)
            fp_ret_expr = ailment.Expr.Register(
                self._ail_manager.next_atom(),
                fp_reg_offset,
                ret_bits,
                reg_name=self.project.arch.translate_register_name(fp_reg_offset, size=ret_bytes),
                ins_addr=last_stmt.tags.get("ins_addr"),
            )
            block.statements[-1] = last_stmt.copy_with(fp_ret_expr=fp_ret_expr, ret_expr=None)

    @staticmethod
    def _find_fp_ret_in_successors(
        ail_graph: networkx.DiGraph,
        block: ailment.Block,
        fpreg_offset: int,
        fpreg_size: int,
    ) -> int | None:
        """Find the first fpreg register read in a successor block."""
        for succ in ail_graph.successors(block):
            for stmt in succ.statements:
                if (
                    isinstance(stmt, ailment.Stmt.Assignment)
                    and isinstance(stmt.src, ailment.Expr.Register)
                    and fpreg_offset <= stmt.src.reg_offset < fpreg_offset + fpreg_size
                ):
                    return stmt.src.reg_offset
                # Check return statements for fpreg references
                if isinstance(stmt, ailment.Stmt.Return) and stmt.ret_exprs:
                    for ret_expr in stmt.ret_exprs:
                        if (
                            isinstance(ret_expr, ailment.Expr.Register)
                            and fpreg_offset <= ret_expr.reg_offset < fpreg_offset + fpreg_size
                        ):
                            return ret_expr.reg_offset
            break  # Only check the first successor
        return None

    @timethis
    def _make_returns(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Work on each return statement and fill in its return expressions.
        """
        cc = self.function.calling_convention
        if cc is None:
            # unknown calling convention: fall back to the platform default so returns still carry a value
            cc_cls = default_cc_for_project(self.project)
            if cc_cls is None:
                return ail_graph
            cc = cc_cls(self.project.arch)

        ReturnMaker(self._ail_manager, self.project.arch, self.function, ail_graph, flavor=self.flavor, cc=cc)

        return ail_graph

    def _seed_stack_regions(
        self,
        vvar2vvar: dict[int, int],
        ail_graph: networkx.DiGraph,
        arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]] | None,
    ) -> dict[int, tuple[SimStackVariable, int]]:
        """
        Stack regions an optimization pass proved to hold one typed value (``optimization_scratch["stack_regions"]``:
        offset -> (size, SimType, {vvar id: stack offset})) get one variable of that type before variable recovery
        runs; the stack vvars carrying its words (ids after the phi unification) map to that variable and their
        byte offset into it, so they render as its fields. Vvars of one region whose bytes overlap and whose live
        ranges interfere (``h += f()`` with ``f``'s result landing in ``h``'s slot) get separate variables.
        """
        regions: dict[int, tuple[int, SimType, dict[int, int]]] = (
            self.optimization_scratch.pop("stack_regions", None) or {}
        )
        out: dict[int, tuple[SimStackVariable, int]] = {}
        if not regions:
            return out
        var_manager = self.kb.dec_variables[self.function.addr]
        # every vvar of a phi web shares the representative; definitions keep their own ids, so map the whole class
        classes: dict[int, set[int]] = defaultdict(set)
        for varid, rep in vvar2vvar.items():
            classes[rep].add(varid)

        # offset -> phi-web representative -> {member vvar id: stack offset of the word it carries}
        region_members: dict[int, dict[int, dict[int, int]]] = {}
        all_members: set[int] = set()
        for offset, (_, _, pieces) in regions.items():
            by_rep = region_members[offset] = {}
            for varid, stack_off in pieces.items():
                rep = vvar2vvar.get(varid, varid)
                by_rep.setdefault(rep, {}).update(dict.fromkeys({varid, rep, *classes.get(rep, ())}, stack_off))
            for members in by_rep.values():
                all_members.update(members)

        vvar_sizes: dict[int, int] = {}
        for block in ail_graph:
            for stmt in block.statements:
                if (
                    isinstance(stmt, ailment.Stmt.Assignment)
                    and isinstance(stmt.dst, ailment.Expr.VirtualVariable)
                    and stmt.dst.varid in all_members
                ):
                    vvar_sizes[stmt.dst.varid] = stmt.dst.size
        interference = (
            self.project.analyses[SLivenessAnalysis]
            .prep()(
                self.function,
                func_graph=ail_graph,
                entry=next(iter(bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr)),
                arg_vvars=[vvar for vvar, _ in arg_vvars.values()] if arg_vvars else [],
            )
            .interference_graph(vvar_ids=all_members)
        )

        def _conflict(group: dict[int, int], members: dict[int, int], size: int) -> bool:
            # interfering vvars conflict only when the bytes they carry overlap
            for a, a_off in members.items():
                if a not in interference:
                    continue
                a_end = a_off + vvar_sizes.get(a, size)
                for b in interference.adj[a]:
                    b_off = group.get(b)
                    if b_off is not None and a_off < b_off + vvar_sizes.get(b, size) and b_off < a_end:
                        return True
            return False

        for offset, (size, ty, _) in sorted(regions.items()):
            # greedy grouping in definition order
            groups: list[dict[int, int]] = []
            for _, members in sorted(region_members[offset].items()):
                for group in groups:
                    if not _conflict(group, members, size):
                        group.update(members)
                        break
                else:
                    groups.append(dict(members))

            for group in groups:
                variable = SimStackVariable(
                    offset, size, base="bp", ident=var_manager.next_variable_ident("stack"), region=self.function.addr
                )
                var_manager.add_variable("stack", offset, variable)
                var_manager.set_variable_type(variable, ty.with_arch(self.project.arch), mark_manual=True)
                for member, stack_off in group.items():
                    out[member] = (variable, stack_off - offset)
        return out

    def _untyped_go_params(self) -> frozenset[int]:
        """Parameters of a Go prototype that only the calling-convention guess describes (see ``untyped_params``)."""
        if self.flavor != Flavors.GO_FLAVOR:
            return frozenset()
        return self.kb.go_signatures.untyped_params(self.function)

    def _refine_untyped_go_params(self, arg_list: list[SimVariable]) -> None:
        """Give the guessed words of a Go prototype the types variable recovery found for them."""
        untyped = self._untyped_go_params()
        proto = self.function.get_prototype(self.flavor)
        if proto is None or self.flavor != Flavors.GO_FLAVOR:
            return
        variables = self.kb.dec_variables[self.function.addr]
        args = list(proto.args)
        changed = False
        for i in untyped:
            if i >= len(arg_list) or i >= len(args):
                continue
            ty = variables.get_variable_type(arg_list[i])
            if (
                ty is not None
                and not isinstance(ty, SimTypeBottom)
                and ty.size == args[i].with_arch(self.project.arch).size
            ):
                args[i] = ty
                changed = True
        # a result nobody typed (an inferred-parameters record kept the calling-convention guess) follows type
        # inference as a guessed prototype would
        returnty = proto.returnty
        sigs = self.kb.go_signatures
        if not isinstance(returnty, GoSimType) and sigs.results_guessed(self.function):
            ret_ty = variables.get_variable_type(self.func_ret_var)
            if ret_ty is not None and not isinstance(ret_ty, SimTypeBottom):
                returnty = ret_ty
                changed = True
        if changed:
            new_proto = proto.copy()
            new_proto.args = cast("tuple[SimType, ...]", args)  # kept a list, as before
            new_proto.returnty = returnty
            self.function.set_prototype(self.flavor, new_proto.with_arch(self.project.arch))

    def _upgrade_msx64_cc_hidden_ptrarg_to_retval(self) -> None:
        """
        Microsoft x64 calling convention has a special case for functions that return a struct by value. In this case,
        the caller allocates space for the return value and passes a pointer to the callee function as the hidden first
        argument. The callee then writes the return value to that space and returns the pointer. This method attempts
        to upgrade the function prototype to reflect that the function actually returns a value of the type pointed to
        by the hidden pointer argument.
        """
        func = self.function
        proto = func.get_prototype(self.flavor)
        if (
            self.flavor != Flavors.DEFAULT_FLAVOR
            or type(func.calling_convention) is not SimCCMicrosoftAMD64NoStructReturn
            or proto is None
            or not proto.args
            or func.is_prototype_groundtruth_for(self.flavor)
        ):
            return
        arch = self.project.arch
        if proto.returnty is None or proto.returnty.with_arch(arch).size != arch.bits:
            return
        ptr_ty = proto.args[0]
        if not isinstance(ptr_ty, SimTypePointer):
            return
        result_ty = ptr_ty.pts_to.with_arch(arch)
        cc = SimCCMicrosoftAMD64(arch)
        if result_ty.size is None or not cc.return_in_implicit_outparam(result_ty):
            return
        arg_names = proto.arg_names[1:] if proto.arg_names else None
        new_proto = SimTypeFunction(proto.args[1:], result_ty, arg_names=arg_names, variadic=proto.variadic)
        func.calling_convention = cc
        func.set_prototype(self.flavor, new_proto.with_arch(arch), source=PrototypeSource.CCA_DECOMPILER)
        self.hidden_result_pointer_upgraded = True

    @timethis
    def _make_function_prototype(self, arg_list: list[SimVariable]):
        if self.function.is_prototype_groundtruth_for(self.flavor):
            # do not overwrite a prototype that came from outside our own analyses
            self._refine_untyped_go_params(arg_list)
            return

        existing_proto = self.function.get_prototype(self.flavor)

        variables = self.kb.dec_variables[self.function.addr]
        func_args: list[SimType] = []
        for idx, arg in enumerate(arg_list):
            func_arg = None
            arg_ty = variables.get_variable_type(arg)
            if arg_ty is not None and not type_fits_variable(arg_ty, arg, self.project.arch):
                # resilience: reject types that are wider than the variable itself
                arg_ty = None
            if arg_ty is None:
                # determine type based on size
                if isinstance(arg, (SimRegisterVariable, SimStackVariable)):
                    if arg.size == 1:
                        func_arg = SimTypeChar()
                    elif arg.size == 2:
                        func_arg = SimTypeShort()
                    elif 2 < arg.size <= 4:
                        func_arg = SimTypeInt()
                    elif 4 < arg.size <= 8:
                        func_arg = SimTypeLongLong()
                    else:
                        l.warning("Unsupported argument size %d; fall back to SimTypeInt().", arg.size)
                        func_arg = SimTypeInt()
                else:
                    l.warning("Unsupported argument type %s; fall back to SimTypeInt().", type(arg).__name__)
                    func_arg = SimTypeInt()
            else:
                func_arg = arg_ty

            # If the CC identified this argument as FP but Typehoon did not,
            # use the CC's type.  Typehoon's constraints from FP Loads and
            # Convs do not yet flow back to the argument variable's typevar
            # (they attach to the Load expression's typevar instead).  This
            # affects all stack-passed FP args (i386 double, x87 long double)
            # and is the same root cause as the long double ground truth gap.
            if (
                existing_proto is not None
                and idx < len(existing_proto.args)
                and isinstance(existing_proto.args[idx], (SimTypeFloat, SimTypeDouble))
                and not isinstance(func_arg, (SimTypeFloat, SimTypeDouble))
            ):
                func_arg = existing_proto.args[idx]

            func_args.append(func_arg)

        # On i386 cdecl, a double parameter occupies two adjacent 4-byte stack
        # slots.  When the compiler accesses them individually (e.g. push dword),
        # the CC sees two separate int args instead of one double.  Merge adjacent
        # 4-byte int stack args into doubles when they are passed together to
        # callees expecting double parameters.
        if self.project.arch.name == "X86":
            func_args, arg_list = self._merge_adjacent_stack_args_to_doubles(func_args, arg_list)

        returnty = variables.get_variable_type(self.func_ret_var)
        if returnty is None or isinstance(returnty, SimTypeBottom):
            if existing_proto is not None and existing_proto.returnty is not None:
                returnty = existing_proto.returnty
            else:
                returnty = SimTypeInt()

        # Fallback: if Typehoon produced a non-FP return type but the CC
        # detected FP operations in the function body, use the CC's FP type.
        # Typehoon is authoritative for FP width (float vs double vs long
        # double) -- the return statement handler strips x87 widening Convs
        # and propagates the actual FP type.  The CC only provides a fallback
        # when no FP constraints reach the return variable at all (e.g. the
        # function is a single 'ret' instruction).
        if (
            existing_proto is not None
            and isinstance(existing_proto.returnty, (SimTypeFloat, SimTypeDouble, SimTypeLongDouble))
            and not isinstance(returnty, (SimTypeFloat, SimTypeDouble, SimTypeLongDouble))
        ):
            returnty = existing_proto.returnty

        variadic = existing_proto is not None and existing_proto.variadic
        self.function.set_prototype(
            self.flavor,
            SimTypeFunction(func_args, returnty, variadic=variadic).with_arch(self.project.arch),
            source=PrototypeSource.CCA_DECOMPILER,
        )

    def _merge_adjacent_stack_args_to_doubles(
        self,
        func_args: list[SimType],
        arg_list: list[SimVariable],
    ) -> tuple[list[SimType], list[SimVariable]]:
        """Merge adjacent 4-byte integer stack args into 8-byte doubles.

        On i386 cdecl, double parameters occupy two 4-byte stack slots.  When the
        compiler copies them byte-by-byte (e.g. push dword), the CC identifies two
        separate int args.  Detect this by scanning callsites in the AIL: if a callee
        expects a double and the call passes an 8-byte load spanning two of our
        parameters, merge them.
        """
        if len(arg_list) < 2:
            return func_args, arg_list

        # Collect parameter stack offsets -> arg_list index
        param_offsets: dict[int, int] = {}
        for idx, arg in enumerate(arg_list):
            if isinstance(arg, SimStackVariable) and arg.size == 4:
                param_offsets[arg.offset] = idx

        # If any callee in this function takes a double parameter,
        # check if we have adjacent 4-byte int pairs that could be that double.
        merge_pairs: set[int] = set()
        callee_uses_double = False
        for block_node in self.function.graph.nodes():
            try:
                vex = self.project.factory.block(block_node.addr, size=block_node.size).vex
            except SimTranslationError:
                continue
            if vex.jumpkind != "Ijk_Call" or not isinstance(vex.next, pyvex.IRExpr.Const):
                continue
            callee_func = self.project.kb.functions.function(addr=vex.next.con.value)
            callee_proto = callee_func.get_prototype(self.flavor) if callee_func is not None else None
            if callee_proto is None:
                continue
            for callee_arg_ty in callee_proto.args:
                if isinstance(callee_arg_ty, SimTypeDouble):
                    callee_uses_double = True
                    break
            if callee_uses_double:
                break

        if not callee_uses_double:
            return func_args, arg_list

        # Find adjacent 4-byte int pairs that could be doubles.
        # On cdecl, doubles are 8-byte aligned in the parameter area.
        sorted_indices = sorted(param_offsets.keys())
        for i in range(len(sorted_indices) - 1):
            lo_off = sorted_indices[i]
            hi_off = sorted_indices[i + 1]
            if hi_off == lo_off + 4:
                lo_idx = param_offsets[lo_off]
                hi_idx = param_offsets[hi_off]
                if (
                    hi_idx == lo_idx + 1
                    and not isinstance(func_args[lo_idx], (SimTypeFloat, SimTypeDouble))
                    and not isinstance(func_args[hi_idx], (SimTypeFloat, SimTypeDouble))
                ):
                    merge_pairs.add(lo_idx)

        if not merge_pairs:
            return func_args, arg_list

        # Build merged lists
        new_func_args = []
        new_arg_list = []
        skip_next = False
        for idx in range(len(arg_list)):  # pylint:disable=consider-using-enumerate
            if skip_next:
                skip_next = False
                continue
            if idx in merge_pairs and idx + 1 < len(arg_list):
                new_func_args.append(SimTypeDouble())
                lo_arg = arg_list[idx]
                assert isinstance(lo_arg, SimStackVariable)
                new_arg_list.append(
                    SimStackVariable(
                        lo_arg.offset,
                        8,
                        base="bp",
                        ident=lo_arg.ident,
                        name=lo_arg.name,
                        region=lo_arg.region,
                    )
                )
                skip_next = True
            else:
                new_func_args.append(func_args[idx])
                new_arg_list.append(arg_list[idx])

        return new_func_args, new_arg_list

    def _early_merge_adjacent_stack_args_to_doubles(
        self,
        arg_list: list[SimVariable],
    ) -> list[SimVariable]:
        """Merge adjacent 4-byte stack args into 8-byte doubles before SSA.

        This runs early (before SSA level 0) so that merged parameters get 8-byte
        VVars, preventing the Insert-from-two-halves pattern that produces ugly
        half-writes in the output.  The merge is only performed when a callee in
        this function is known to accept a double parameter.
        """
        proto = self.function.get_prototype(self.flavor)
        if proto is None or len(arg_list) < 2:
            return arg_list

        # Collect 4-byte integer stack arg offsets -> index
        param_offsets: dict[int, int] = {}
        for idx, arg in enumerate(arg_list):
            # Only merge args currently typed as integer (not already FP)
            if (
                isinstance(arg, SimStackVariable)
                and arg.size == 4
                and idx < len(proto.args)
                and not isinstance(proto.args[idx], (SimTypeFloat, SimTypeDouble))
            ):
                param_offsets[arg.offset] = idx

        if len(param_offsets) < 2:
            return arg_list

        # Check whether any callee expects a double parameter
        callee_uses_double = False
        for block_node in self.function.graph.nodes():
            try:
                vex = self.project.factory.block(block_node.addr, size=block_node.size).vex
            except SimTranslationError:
                continue
            if vex.jumpkind != "Ijk_Call" or not isinstance(vex.next, pyvex.IRExpr.Const):
                continue
            callee_func = self.project.kb.functions.function(addr=vex.next.con.value)
            callee_proto = callee_func.get_prototype(self.flavor) if callee_func is not None else None
            if callee_proto is None:
                continue
            for callee_arg_ty in callee_proto.args:
                if isinstance(callee_arg_ty, SimTypeDouble):
                    callee_uses_double = True
                    break
            if callee_uses_double:
                break

        if not callee_uses_double:
            return arg_list

        # Find adjacent 4-byte pairs
        merge_pairs: set[int] = set()
        sorted_offsets = sorted(param_offsets.keys())
        for i in range(len(sorted_offsets) - 1):
            lo_off = sorted_offsets[i]
            hi_off = sorted_offsets[i + 1]
            if hi_off == lo_off + 4:
                lo_idx = param_offsets[lo_off]
                hi_idx = param_offsets[hi_off]
                if hi_idx == lo_idx + 1:
                    merge_pairs.add(lo_idx)

        if not merge_pairs:
            return arg_list

        # Build merged arg_list and update the function prototype
        new_arg_list: list[SimVariable] = []
        new_proto_args: list[SimType] = []
        skip_next = False
        for idx in range(len(arg_list)):  # pylint:disable=consider-using-enumerate
            if skip_next:
                skip_next = False
                continue
            if idx in merge_pairs and idx + 1 < len(arg_list):
                lo_arg = arg_list[idx]
                assert isinstance(lo_arg, SimStackVariable)
                new_arg_list.append(
                    SimStackVariable(
                        lo_arg.offset,
                        8,
                        base="bp",
                        ident=lo_arg.ident,
                        name=lo_arg.name,
                        region=lo_arg.region,
                    )
                )
                new_proto_args.append(SimTypeDouble())
                skip_next = True
            else:
                new_arg_list.append(arg_list[idx])
                if idx < len(proto.args):
                    new_proto_args.append(proto.args[idx])

        new_proto = SimTypeFunction(new_proto_args, proto.returnty, variadic=proto.variadic).with_arch(
            self.project.arch
        )
        assert isinstance(new_proto, SimTypeFunction)
        self.function.set_prototype(self.flavor, new_proto)

        return new_arg_list

    def _prepare_function_variable_manager(self) -> dict[str, tuple[str | None, SimType | None]]:
        """
        Make sure kb.dec_variables holds a manager of this decompilation's flavor for the function. A manager produced
        by another flavor carries flavor-specific types (e.g., Rust enums under C), so it is replaced with a fresh one.

        :return:    User renames and manual types of the replaced manager, to be re-applied after recovery.
        """
        dvars = self.kb.dec_variables
        func_addr = self.function.addr
        user_edits = {}
        if dvars.has_function_manager(func_addr) and not dvars.has_function_manager_for_flavor(func_addr, self.flavor):
            user_edits = snapshot_user_edits(self.kb, func_addr)
            del dvars[func_addr]
            self._reset_variable_names = True
        dvars[func_addr].flavor = self.flavor
        return user_edits

    @timethis
    def _recover_and_link_variables(
        self,
        ail_graph,
        arg_list: list,
        arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]],
        vvar2vvar: dict[int, int],
        type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]],
    ):
        user_edits = self._prepare_function_variable_manager()

        # variable recovery
        # route recovery into kb.dec_variables: VariableRecoveryBase writes to the "variables" plugin of the KB
        # it is given
        tmp_kb = KnowledgeBase(self.project)
        tmp_kb.functions = self.kb.functions
        tmp_kb.register_plugin("variables", self.kb.dec_variables)
        stack_region_vars = self._seed_stack_regions(vvar2vvar, ail_graph, arg_vvars)
        # seed known global object boundaries so that variable recovery can group accesses that fall inside the same
        # global object (e.g. struct members) instead of splitting them apart.
        self._seed_global_variables(tmp_kb)
        vr = self.project.analyses.VariableRecoveryFast(
            self.function,  # pylint:disable=unused-variable
            fail_fast=self._fail_fast,  # type: ignore
            func_graph=ail_graph,
            entry_node_addr=self.entry_node_addr,
            kb=tmp_kb,  # type: ignore
            track_sp=False,
            func_args=arg_list,
            func_ret_var=self.func_ret_var,
            unify_variables=False,
            func_arg_vvars=arg_vvars,
            vvar_to_vvar=vvar2vvar,
            type_hints=type_hints,
            type_translator=GoTypeTranslator(self.project.arch) if self.flavor == Flavors.GO_FLAVOR else None,
            variable_map=self.variable_map,
            flavor=self.flavor,
            stack_region_vars=stack_region_vars,
            multi_value_returns=self.flavor == Flavors.GO_FLAVOR,
        )
        # get ground-truth types
        var_manager = tmp_kb.variables[self.function.addr]
        groundtruth = {}
        for variable in var_manager.variables_with_manual_types:
            vartype = var_manager.variable_to_types.get(variable, None)
            if vartype is not None:
                for tv in vr.var_to_typevars[variable]:
                    groundtruth[tv] = vartype
        global_manager = tmp_kb.variables.get_global_manager(self.flavor)
        for variable in global_manager.variables_with_manual_types:
            vartype = global_manager.variable_to_types.get(variable, None)
            if vartype is not None and variable in vr.var_to_typevars:
                for tv in vr.var_to_typevars[variable]:
                    groundtruth[tv] = vartype

        func_proto = self.function.get_prototype(self.flavor)
        if func_proto is not None:
            # untyped Go parameter words of a ground-truth prototype stay out of the ground truth
            untyped = (
                self._untyped_go_params() if self.function.is_prototype_groundtruth_for(self.flavor) else frozenset()
            )
            for arg_i, (_, variable) in arg_vvars.items():
                if arg_i < len(func_proto.args) and arg_i not in untyped:
                    arg_type = func_proto.args[arg_i]
                    # For non-guessed prototypes, inject all arg types as
                    # ground truth.  For guessed prototypes, skip FP types
                    # for register-passed FP args -- the CC normalizes all FP
                    # reg args to arch.bytes, losing the float/double
                    # distinction.  Typehoon's constraints from FP scalar
                    # operations are more precise there.
                    # For stack-based FP args, the CC determines width from
                    # load size (4=float, 8=double) and is reliable.
                    func_cc = self.function.calling_convention
                    is_fp_reg_arg = (
                        isinstance(variable, SimRegisterVariable)
                        and func_cc is not None
                        and func_cc.FP_ARG_REGS
                        and any(
                            self.project.arch.registers[r][0]
                            <= variable.reg
                            < self.project.arch.registers[r][0] + self.project.arch.registers[r][1]
                            for r in func_cc.FP_ARG_REGS
                            if r in self.project.arch.registers
                        )
                    )
                    # Only a prototype from outside the decompiler is ground truth for every argument (feeding the
                    # decompiler's own earlier guess back would freeze it across re-decompilations). A guessed
                    # prototype still contributes its stack-passed FP argument types, whose widths the CC read
                    # reliably from the load size.
                    if self.function.is_prototype_groundtruth_for(self.flavor) or (
                        isinstance(arg_type, (SimTypeFloat, SimTypeDouble)) and not is_fp_reg_arg
                    ):
                        for tv in vr.var_to_typevars[variable]:
                            groundtruth[tv] = arg_type

        # a union struct that callers pushed into this function is not this function's own earlier guess: pin it on
        # every argument the prototype did not pin, provided it still covers the layout this function's own accesses
        # established, so that the fields other functions saw reach every value derived from the argument
        for arg_i, (_, variable) in arg_vvars.items():
            if any(tv in groundtruth for tv in vr.var_to_typevars[variable]):
                continue
            pushed = self._pushed_union_for_argument(arg_i)
            if pushed is not None:
                for tv in vr.var_to_typevars[variable]:
                    groundtruth[tv] = pushed

        # types an optimization pass proved for virtual variables (vvar id -> SimType); ids may have been unified
        vvar_ground_truth: dict[int, SimType] = self.optimization_scratch.pop("vvar_ground_truth", None) or {}
        for varid, vartype in vvar_ground_truth.items():
            variable = var_manager.variable_by_vvar_id(vvar2vvar.get(varid, varid))
            if variable is not None and variable in vr.var_to_typevars:
                for tv in vr.var_to_typevars[variable]:
                    groundtruth[tv] = vartype

        # get maximum sizes of each stack variable, regardless of its original type
        stackvar_max_sizes = var_manager.get_stackvar_max_sizes(self.stack_items)
        tv_max_sizes = {}
        for v, s in stackvar_max_sizes.items():
            assert isinstance(v, SimStackVariable)
            if v in vr.var_to_typevars:
                for tv in vr.var_to_typevars[v]:
                    tv_max_sizes[tv] = s
            if v.offset in vr.stack_offset_typevars:
                tv = vr.stack_offset_typevars[v.offset]
                tv_max_sizes[tv] = s
        # TODO: Type inference for global variables
        # run type inference
        if self._must_struct:
            must_struct = set()
            for var, typevars in vr.var_to_typevars.items():
                if var.ident in self._must_struct:
                    must_struct |= typevars
        else:
            must_struct = None
        total_type_constraints = sum(len(tc) for tc in vr.type_constraints.values()) if vr.type_constraints else 0
        if total_type_constraints > self._max_type_constraints:
            l.warning(
                "The number of type constraints (%d) is greater than the threshold (%d). Skipping type inference.",
                total_type_constraints,
                self._max_type_constraints,
            )
        else:
            try:
                tp = self.project.analyses[self._typehoon_cls].prep(kb=tmp_kb, fail_fast=self._fail_fast)(
                    vr.type_constraints,
                    vr.func_typevar,
                    var_mapping=vr.var_to_typevars,
                    stack_offset_tvs=vr.stack_offset_typevars,
                    must_struct=must_struct,
                    ground_truth=groundtruth,
                    stackvar_max_sizes=tv_max_sizes,
                    constraint_set_degradation_threshold=self._type_constraint_set_degradation_threshold,
                    type_translator=vr.type_lifter,
                    tv_manager=vr.tv_manager,
                )
                tp.update_variable_types(
                    self.function.addr,
                    {
                        v: t
                        for v, t in vr.var_to_typevars.items()
                        if isinstance(
                            v, (SimRegisterVariable, SimStackVariable, SimConstantVariable, SimComboRegisterVariable)
                        )
                        or v is self.func_ret_var
                    },
                    vr.stack_offset_typevars,
                )
                tp.update_variable_types(
                    "global",
                    {
                        v: t
                        for v, t in vr.var_to_typevars.items()
                        if isinstance(v, SimMemoryVariable) and not isinstance(v, SimStackVariable)
                    },
                    flavor=self.flavor,
                )
                self.typehoon = tp
                # remember the layouts this function's own accesses give its arguments before any union or pin can
                # rewrite them; they are the only evidence later unions may build on
                self._record_own_argument_layouts(arg_vvars, var_manager, vr)
                # progressively unify partial struct layouts recovered for the same value across multiple callees, pin
                # the combined type onto the caller-side value, and back-propagate it to the involved callees.
                self._unify_callee_argument_structs(vr, var_manager, arg_vvars, self._value_sources(ail_graph))
                self._register_referenced_union_structs(var_manager, vr)
            except Exception:  # pylint:disable=broad-except
                if self._fail_fast:
                    raise
                l.warning(
                    "Typehoon analysis failed. Variables will not have types. Please report to GitHub.", exc_info=True
                )

        # for any left-over variables, assign Bottom type (which will get "corrected" into a default type in
        # VariableManager)
        bottype = SimTypeBottom().with_arch(self.project.arch)
        for var in var_manager._variables:
            if var not in var_manager.variable_to_types:
                var_manager.set_variable_type(var, bottype)

        # Unify SSA variables
        tmp_kb.variables.get_global_manager(self.flavor).assign_variable_names(
            labels=self.kb.labels, types={SimMemoryVariable}
        )
        liveness = self.project.analyses[SLivenessAnalysis].prep()(
            self.function,
            func_graph=ail_graph,
            entry=next(iter(bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr)),
            arg_vvars=[vvar for vvar, _ in arg_vvars.values()],
        )
        if arg_vvars is not None:
            for vvar, var in arg_vvars.values():
                var_manager.record_variable(ExternalCodeLocation(), var, 0, atom=vvar)
        var_manager.unify_variables(
            interference=liveness.interference_graph(vvar_ids=var_manager.same_offset_stack_vvarids())
        )
        var_manager.assign_unified_variable_names(
            labels=self.kb.labels,
            arg_names=list(func_proto.arg_names) if (func_proto := self.function.get_prototype(self.flavor)) else None,
            reset=self._reset_variable_names,
            func_blocks=list(ail_graph),
        )
        if user_edits:
            _, missing = restore_user_edits(self.kb, self.function.addr, user_edits)
            if missing:
                l.warning(
                    "Function %#x: %d user-edited variables could not be carried over to flavor %s.",
                    self.function.addr,
                    len(missing),
                    self.flavor,
                )

        # Link variables and struct member information to every statement and expression
        self._collect_stack_complex_types(var_manager)
        for block in ail_graph.nodes():
            self._link_variables_on_block(block, tmp_kb)

        # combo-register argument vvars only appear inside Reference expressions (created by
        # _rewrite_combo_reg_param_references), which variable recovery does not track, so no accesses were recorded
        # for them; link them to their argument variables directly. the variable map is keyed by expression idx and
        # every occurrence in the graph is the same expression object, so one call covers all of them.
        # stack-passed aggregates (Go's ABI0) are read through References too.
        if arg_vvars is not None:
            for vvar, var in arg_vvars.values():
                if vvar.parameter_category in (
                    ailment.Expr.VirtualVariableCategory.COMBO_REGISTER,
                    ailment.Expr.VirtualVariableCategory.STACK,
                ):
                    self._set_expr_variable(vvar, var, 0)

        if self._cache is not None:
            self._cache.variable_map = self.variable_map
            self._cache.arg_vvars = arg_vvars
            self._cache.type_constraints = vr.type_constraints
            self._cache.func_typevar = vr.func_typevar
            self._cache.var_to_typevar = vr.var_to_typevars
            self._cache.stack_offset_typevars = vr.stack_offset_typevars
            self._cache.stackvar_max_sizes = stackvar_max_sizes
            self._cache.max_tv_id = vr.tv_manager.max_tv_id

        return tmp_kb

    def _collect_stack_complex_types(self, variable_manager: VariableManagerInternal) -> None:
        """
        Collect the struct- and array-typed stack variables by stack offset. Each one is taken to own its bytes for the
        entire function (no stack slot reuse).
        """
        found: dict[int, tuple[SimStackVariable, int]] = {}
        for var in variable_manager.get_variables(sort="stack"):
            if not isinstance(var, SimStackVariable) or not isinstance(var.offset, int):
                continue
            ty = unpack_typeref(variable_manager.get_variable_type(var))
            if not isinstance(ty, (SimStruct, SimTypeArray)) or not ty.size:
                continue
            size = ty.size // self.project.arch.byte_width
            existing = found.get(var.offset)
            if existing is None or (size, existing[0].ident or "") > (existing[1], var.ident or ""):
                found[var.offset] = var, size
        self._stack_complex_types = found
        self._stack_complex_type_offsets = sorted(found)

    def _map_stackvar_to_struct_member(
        self,
        variable_manager: VariableManagerInternal,
        expr_or_stmt: ailment.Expr.Expression | ailment.Stmt.Statement,
        variable: SimVariable,
        stack_offset: int,
        size: int,
    ) -> bool:
        """
        Map a stack access that falls inside a struct- or array-typed stack variable to a member access of that
        variable.
        """
        idx = bisect.bisect_right(self._stack_complex_type_offsets, stack_offset)
        if idx == 0:
            return False
        base_offset = self._stack_complex_type_offsets[idx - 1]
        the_var, the_size = self._stack_complex_types[base_offset]
        if stack_offset + size > base_offset + the_size:
            return False
        unified = variable_manager.unified_variable(variable)
        if unified is not None and unified is variable_manager.unified_variable(the_var):
            # an access to the variable itself
            return False
        self.variable_map.set_struct_member(expr_or_stmt, the_var, stack_offset - base_offset)
        return True

    @property
    def _inference_tables(self) -> SimpleNamespace:
        """Session evidence belongs to one flavor's parameter mapping and variable managers."""
        by_flavor = getattr(self.kb.types, "_cross_function_inference", None)
        if by_flavor is None:
            by_flavor = {}
            self.kb.types._cross_function_inference = by_flavor  # pylint:disable=protected-access
        if self.flavor not in by_flavor:
            by_flavor[self.flavor] = SimpleNamespace()
        return by_flavor[self.flavor]

    @staticmethod
    def _pointee_struct(ty) -> SimStruct | None:
        """Return the struct a pointer points to (resolving TypeRefs), or None if it is not a pointer-to-struct."""
        if not isinstance(ty, SimTypePointer):
            return None
        pts_to = ty.pts_to
        seen = set()
        while isinstance(pts_to, TypeRef) and id(pts_to) not in seen:
            seen.add(id(pts_to))
            pts_to = pts_to.ty
        return pts_to if isinstance(pts_to, SimStruct) else None

    @staticmethod
    def _struct_of(ty) -> SimStruct | None:
        """Return the struct a (possibly TypeRef-wrapped) type denotes by value, or None."""
        seen = set()
        while isinstance(ty, TypeRef) and id(ty) not in seen:
            seen.add(id(ty))
            ty = ty.ty
        return ty if isinstance(ty, SimStruct) else None

    def _global_object_view(self, variable, current) -> bool:
        """
        Whether ``current`` is this function's view of a global *object* (accessed by value): a struct, or a scalar
        narrower than the object, which is then the member at offset 0 (a function that only touches the first
        member sees the whole object as that scalar).
        """
        if current is None or isinstance(current, SimTypePointer):
            return False
        if self._struct_of(current) is not None:
            return True
        size = getattr(variable, "size", None)
        try:
            width = current.size // self.project.arch.byte_width if current.size else None
        except Exception:  # pylint:disable=broad-except
            return False
        return width is not None and size is not None and size > width

    @staticmethod
    def _real_field_count(struct: SimStruct) -> int:
        """Number of fields that are not padding. ``SimStruct.offsets`` counts padding entries too, which must not be
        mistaken for evidence of a struct."""
        return sum(1 for name in struct.fields if not name.startswith("padding_"))

    @staticmethod
    def _struct_layout_signature(struct: SimStruct) -> tuple | None:
        """A name-independent signature of a struct's field layout, used to deduplicate identical layouts."""
        try:
            offsets = struct.offsets
            sig = tuple(
                sorted(
                    (offset, fld_ty.c_repr() if hasattr(fld_ty, "c_repr") else repr(fld_ty))
                    for fld_name, fld_ty in struct.fields.items()
                    if not fld_name.startswith("padding_") and (offset := offsets.get(fld_name)) is not None
                )
            )
        except Exception:  # pylint:disable=broad-except
            return None
        return sig or None

    @property
    def _own_arg_layouts(self) -> dict[tuple[int, int], SimType]:
        """
        Session-lifetime table of the argument types each decompiled function's *own* accesses imply, keyed by
        (function address, argument index). Kept on the types store next to the union-struct registry (deliberately
        not serialized). This is the only layout evidence argument-struct unions build on: reading a callee's current
        prototype instead would feed an earlier union back into the next one, and contamination would compound across
        functions.
        """
        table = getattr(self._inference_tables, "_own_arg_layouts", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_own_arg_layouts", table)  # pylint:disable=protected-access
        return table

    @property
    def _own_local_layouts(self) -> dict[tuple[int, int], list[SimType]]:
        """
        Session-lifetime table of the layouts a caller's own accesses give each local value it passes to callees,
        keyed by (function address, SSA value id). Recorded the first time the value is unioned; later decompilations
        of the same function see the local typed by the unions its callees carry and could no longer tell the
        caller's own fields apart, so they reuse the record.
        """
        table = getattr(self._inference_tables, "_own_local_layouts", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_own_local_layouts", table)  # pylint:disable=protected-access
        return table

    @property
    def _pushed_arg_unions(self) -> dict[tuple[int, int], SimTypePointer]:
        """
        Session-lifetime table of the union structs back-propagated into functions' arguments, keyed by (function
        address, argument index). The prototype itself is recomputed at the start of every decompilation, so this is
        what lets a pushed union survive until the function is decompiled again.
        """
        table = getattr(self._inference_tables, "_pushed_arg_unions", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_pushed_arg_unions", table)  # pylint:disable=protected-access
        return table

    @property
    def _arg_downward_evidence(self) -> dict[tuple[int, int], list[SimType]]:
        """
        Session-lifetime table of the direct layouts a function gathered for one of its arguments from below, keyed
        by (function address, argument index): the layout its own accesses imply plus what each callee it passes the
        argument to contributed (the callee's own entry in this table, recursively). A caller unions these instead of
        the callee's own layout alone, so that what a function deep in the call tree learned about an object reaches
        every caller above it. Evidence pushed into the function by its callers is never recorded here.
        """
        table = getattr(self._inference_tables, "_arg_downward_evidence", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_arg_downward_evidence", table)  # pylint:disable=protected-access
        return table

    def _pushed_union_for_argument(self, arg_idx: int) -> SimTypePointer | None:
        """The union callers pushed into this function's argument, if it still covers the function's own layout."""
        pushed = self._pushed_arg_unions.get((self.function.addr, arg_idx))
        if pushed is None:
            return None
        union_struct = self._pointee_struct(pushed)
        if union_struct is None or not self._is_minted_union_type(pushed):
            return None
        if not self._covers_own_layout(union_struct, self.function.addr, arg_idx):
            return None
        accessed = self._arg_accessed_fields.get((self.function.addr, arg_idx))
        if accessed and not self._union_covers_accesses(union_struct, accessed):
            return None
        return pushed

    def _global_manager(self):
        return self.kb.dec_variables.get_global_manager(self.flavor)

    @property
    def _global_union_contributors(self) -> dict[int, set[tuple[int, int]]]:
        """
        Session-lifetime record of every (callee, argument) that ever received a global's content, keyed by the
        global's address. Each function's Typehoon rewrites the global's stored type with its own view, so the union
        is recomputed in every function that touches the global, from the views recorded for it, and pushed back to
        all of these callees so they stay consistent.
        """
        table = getattr(self._inference_tables, "_global_union_contributors", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_global_union_contributors", table)  # pylint:disable=protected-access
        return table

    @staticmethod
    def _is_global_variable(variable) -> bool:
        return isinstance(variable, SimMemoryVariable) and not isinstance(variable, SimStackVariable)

    def _global_content_observations(self, observations) -> dict:
        """
        Observations keyed by the *content* of a global rather than by the global itself: an argument that is a load
        from a global pointer carries the type variable ``base.load.<ptr bits>@0``, while variable recovery maps the
        global variable to ``base``. Return a map from the base type variable to those observations.
        """
        out: dict = {}
        bits = self.project.arch.bits
        for tv, obs in observations.items():
            if not isinstance(tv, typevars.DerivedTypeVariable) or len(tv.labels) != 2:
                continue
            load, field = tv.labels
            if (
                isinstance(load, typevars.Load)
                and isinstance(field, typevars.HasField)
                and field.offset == 0
                and field.bits == bits
            ):
                out.setdefault(tv.type_var, []).extend(obs)
        return out

    def _minted_union_struct_names(self) -> set[str]:
        registry: dict[tuple, str] = getattr(self._inference_tables, "_union_struct_layouts", None) or {}
        return set(registry.values())

    @property
    def _union_struct_evidence(self) -> dict[str, list[SimType]]:
        """
        Session-lifetime provenance of every minted union struct: the direct layouts (recorded own-argument layouts
        and callers' own accesses) it was built from, keyed by the struct's canonical name. When a later union meets
        a minted struct, it expands it into these layouts instead of trusting or discarding it, so unions stay
        transitive across callers while never taking an earlier union itself as evidence.
        """
        table = getattr(self._inference_tables, "_union_struct_evidence", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_union_struct_evidence", table)  # pylint:disable=protected-access
        return table

    def _expand_union_evidence(self, ty) -> list[SimType]:
        """The direct layouts behind a minted union struct type (empty when the struct has no recorded provenance)."""
        struct = self._pointee_struct(ty)
        if struct is None:
            inner = ty.ty if isinstance(ty, TypeRef) else ty
            struct = inner if isinstance(inner, SimStruct) else None
        if struct is None:
            return []
        return list(self._union_struct_evidence.get(struct._name, ()))  # pylint:disable=protected-access

    def _is_minted_union_type(self, ty) -> bool:
        """Whether a (pointer-to-)struct type is one of the union structs minted by this decompiler session."""
        struct = self._pointee_struct(ty)
        if struct is None:
            inner = ty.ty if isinstance(ty, TypeRef) else ty
            struct = inner if isinstance(inner, SimStruct) else None
        return struct is not None and struct._name in self._minted_union_struct_names()  # pylint:disable=protected-access

    def _record_own_argument_layouts(self, arg_vvars, var_manager, vr=None) -> None:
        """
        Record, for each argument, the type this function's own accesses gave it. An argument whose type was pinned to
        a struct pointer through the prototype (a back-propagated union or a call-site constraint) carries no evidence
        of its own, so an earlier record for it is kept and nothing new is written.

        When the argument was solved as a pointer to a scalar (or an array of scalars) although the function accessed
        it at constant offsets other than 0 (``a->x * a->y`` reads the same as ``a[4] * a[5]``), the solved type has
        lost those offsets and would join a union as a member at offset 0. The record is then a layout of the accessed
        offsets instead, marked weak (see :attr:`_weak_layouts`).
        """
        if not arg_vvars:
            return
        proto = self.function.get_prototype(self.flavor)
        pinned = proto is not None and self.function.is_prototype_groundtruth_for(self.flavor)
        for arg_idx, (_, variable) in arg_vvars.items():
            if vr is not None:
                # the offsets the function's own code touches, whatever type the argument was pinned to
                accessed = self._accessed_fields(vr, variable)
                if accessed is None:
                    self._arg_accessed_fields.pop((self.function.addr, arg_idx), None)
                else:
                    self._arg_accessed_fields[(self.function.addr, arg_idx)] = accessed
            if pinned and arg_idx < len(proto.args) and self._pointee_struct(proto.args[arg_idx]) is not None:
                continue
            if self._pushed_union_for_argument(arg_idx) is not None:
                continue
            ty = var_manager.get_variable_type(variable)
            if ty is None or self._is_minted_union_type(ty):
                continue
            if vr is not None and self._pointee_struct(ty) is None:
                accessed = self._accessed_member_layout(vr, variable)
                if accessed is not None:
                    ty = accessed
            self._own_arg_layouts[(self.function.addr, arg_idx)] = ty

    @staticmethod
    def _accessed_fields(vr, variable) -> dict[int, int] | None:
        """
        The constant offsets (and the widest access in bits at each) at which this function loads from or stores to
        the pointer or object held in ``variable``, or None when it is indexed with a variable anywhere (an array).
        """
        tvs = set(vr.var_to_typevars.get(variable, ()))
        fields: dict[int, int] = {}
        if not tvs:
            return fields
        for constraints in vr.type_constraints.values():
            for constraint in constraints:
                for side in (getattr(constraint, "sub_type", None), getattr(constraint, "super_type", None)):
                    if not isinstance(side, typevars.DerivedTypeVariable) or side.type_var not in tvs:
                        continue
                    if any(isinstance(label, typevars.IsArray) for label in side.labels):
                        # indexed with a variable somewhere: this is an array, not a struct read as one
                        return None
                    if len(side.labels) != 2:
                        continue
                    access, field = side.labels
                    if not isinstance(access, (typevars.Load, typevars.Store)) or not isinstance(
                        field, typevars.HasField
                    ):
                        continue
                    if field.offset is None or field.bits is None or field.bits % 8 or field.bits > 64:
                        continue
                    fields[field.offset] = max(fields.get(field.offset, 0), field.bits)
        return fields

    def _accessed_member_layout(self, vr, variable) -> SimTypePointer | None:
        """
        A weak layout of the constant offsets at which this function loads from or stores to the pointer held in
        ``variable``, or None when it touches nothing but offset 0 (a plain ``*p``) or indexes it as an array.
        """
        fields = self._accessed_fields(vr, variable)
        if not fields or not any(offset != 0 for offset in fields):
            return None
        return self._weak_layout(fields)

    def _weak_layout(self, fields: dict[int, int]) -> SimTypePointer:
        """A weak layout (see :attr:`_weak_layouts`) of the given offset -> access width in bits."""
        # one object per distinct layout, so that repeated decompilations do not pile up copies in the records
        key = tuple(sorted(fields.items()))
        cache = self._weak_layout_cache
        ptr = cache.get(key)
        if ptr is None:
            sized = {8: SimTypeChar, 16: SimTypeShort, 32: SimTypeInt, 64: SimTypeLongLong}
            layout = {
                offset: (sized[bits](signed=False) if bits in sized else SimTypeNum(bits, signed=False)).with_arch(
                    self.project.arch
                )
                for offset, bits in key
            }
            ptr = pointer_to_layout(layout, self.project.arch)
            cache[key] = ptr
            self._weak_layouts.add(id(ptr))
        return ptr

    @property
    def _arg_accessed_fields(self) -> dict[tuple[int, int], dict[int, int]]:
        """
        Session-lifetime table of the constant offsets (with the access width in bits) each decompiled function's own
        code loads from or stores to through each of its arguments, keyed by (function address, argument index). A
        union is only pushed into a callee argument when it has a member at every one of these offsets, so a pushed
        union never hides one of the callee's own accesses.
        """
        table = getattr(self._inference_tables, "_arg_accessed_fields", None)
        if table is None:
            table = {}
            setattr(self._inference_tables, "_arg_accessed_fields", table)  # pylint:disable=protected-access
        return table

    def _covers_own_layout(self, union_struct: SimStruct, func_addr: int, arg_idx: int) -> bool:
        """
        Whether a union keeps everything a function's own layout for an argument established. A layout Typehoon solved
        as a struct needs each of its members at the same offset with at least its size. A weak layout is only the
        offsets the function touched, so it only needs each of them to land inside a member: the union may well have
        merged two of them into one wider member.
        """
        own = self._own_arg_layouts.get((func_addr, arg_idx))
        own_struct = self._pointee_struct(own)
        if own_struct is None:
            return True
        if id(own) not in self._weak_layouts:
            return self._layout_covers(union_struct, own_struct)
        offsets = own_struct.offsets
        accessed = {
            offsets[name]: (fld_ty.size or 8)
            for name, fld_ty in own_struct.fields.items()
            if not name.startswith("padding_") and name in offsets
        }
        return self._union_covers_accesses(union_struct, accessed)

    @staticmethod
    def _union_covers_accesses(union_struct: SimStruct, accessed: dict[int, int]) -> bool:
        """Whether every accessed (offset, bits) lies inside one non-padding member of ``union_struct``."""
        spans = []
        offsets = union_struct.offsets
        for name, fld_ty in union_struct.fields.items():
            if name.startswith("padding_") or name not in offsets:
                continue
            try:
                size = fld_ty.size // 8 if fld_ty.size else 1
            except Exception:  # pylint:disable=broad-except
                size = 1
            spans.append((offsets[name], offsets[name] + size))
        return all(any(lo <= off and off + bits // 8 <= hi for lo, hi in spans) for off, bits in accessed.items())

    @property
    def _weak_layouts(self) -> set[int]:
        """
        id() of the layouts recorded from raw access offsets because Typehoon solved the pointer as a scalar or array
        pointer. Such a layout cannot tell struct members from array elements, so it only joins a union that some
        other evidence already makes a struct; on its own it never mints one.
        """
        table = getattr(self._inference_tables, "_weak_layouts", None)
        if table is None:
            table = set()
            setattr(self._inference_tables, "_weak_layouts", table)  # pylint:disable=protected-access
        return table

    @property
    def _weak_layout_cache(self) -> dict[tuple, SimTypePointer]:
        """
        The weak layouts by their (offset, bits) fields. It also keeps every weak layout alive for the session, so
        that its id() in :attr:`_weak_layouts` stays unique.
        """
        cache = getattr(self._inference_tables, "_weak_layout_cache", None)
        if cache is None:
            cache = {}
            setattr(self._inference_tables, "_weak_layout_cache", cache)  # pylint:disable=protected-access
        return cache

    def _contributor_evidence(self, callee_addr: int, arg_idx: int, observed: SimType) -> list[SimType]:
        """
        The layouts a callee argument contributes to a union: what the callee and, transitively, its own callees
        learned about that argument when the callee was decompiled (see :attr:`_arg_downward_evidence`); without such
        a record, the callee's own recorded layout, and otherwise the type observed at the call site, expanded into
        its provenance when it is itself a union struct.

        Only evidence gathered below the callee is used. The callee's prototype may carry a union pushed into it by
        some other caller, which is about that caller's object; reading it here would carry one caller's struct into
        another's.
        """
        down = self._arg_downward_evidence.get((callee_addr, arg_idx))
        if down:
            evidence = list(down)
        else:
            own = self._own_arg_layouts.get((callee_addr, arg_idx))
            if own is not None:
                evidence = [own]
            elif self._is_minted_union_type(observed):
                evidence = self._expand_union_evidence(observed)
            else:
                evidence = [observed]
        # the offsets the callee's own code touches, recorded whatever its argument was pinned to: a union built
        # without them could not be pushed back into the callee without hiding one of its accesses
        accessed = self._arg_accessed_fields.get((callee_addr, arg_idx))
        if accessed:
            weak = self._weak_layout(accessed)
            if all(x is not weak for x in evidence):
                evidence.append(weak)
        return evidence

    def _caller_evidence(self, variable, current, arg_vvars, contaminated: set[int]) -> list[SimType]:
        """
        The layouts the caller's own accesses give a value. For the caller's own arguments this is the recorded own
        layout, plus the provenance of a union struct the function's callers pushed into its prototype for that
        argument (the callers saw the same object, so what they assembled is evidence about it and has to reach the
        callees this function passes the argument on to). For a local already typed as a union struct it is that
        struct's provenance. For any other local it is the inferred type minus any field that a union struct among the
        callee prototypes already carried, because Typehoon copies callee prototype layouts into the locals passed to
        them.
        """
        if arg_vvars:
            for arg_idx, (_, arg_var) in arg_vvars.items():
                if arg_var is variable:
                    evidence = []
                    own = self._own_arg_layouts.get((self.function.addr, arg_idx))
                    if own is not None:
                        evidence.append(own)
                    # the union pushed from above is pinned on the argument (its solved type) and recorded in the
                    # pushed-union table; the prototype itself is recomputed when the decompilation starts
                    known = {id(x) for x in evidence}
                    for pushed in (current, self._pushed_union_for_argument(arg_idx)):
                        if pushed is None or not self._is_minted_union_type(pushed):
                            continue
                        for layout in self._expand_union_evidence(pushed):
                            if id(layout) not in known:
                                evidence.append(layout)
                                known.add(id(layout))
                    return evidence
        if not isinstance(current, SimTypePointer):
            return []
        if self._is_minted_union_type(current):
            return self._expand_union_evidence(current)
        struct = self._pointee_struct(current)
        if struct is None or not contaminated:
            return [current]
        offsets = struct.offsets
        kept: dict[int, SimType] = {}
        for fld_name, fld_ty in struct.fields.items():
            if fld_name.startswith("padding_"):
                continue
            offset = offsets.get(fld_name)
            if offset is None or offset in contaminated:
                continue
            kept[offset] = fld_ty
        if not kept:
            return []
        return [pointer_to_layout(kept, self.project.arch)]

    def _sanitize_union_struct_fields(self, union_struct: SimStruct) -> None:
        """
        Replace pointer-to-struct fields with ``void *`` unless they point to a struct minted by union
        canonicalization. Field types are copied from callee prototype structs, whose nested struct references carry
        per-function type names (struct_0, struct_1, ...); importing those into another function's output collides
        with that function's own per-function names.
        """
        registry: dict[tuple, str] = getattr(self._inference_tables, "_union_struct_layouts", None) or {}
        minted_names = set(registry.values())
        for fld_name, fld_ty in list(union_struct.fields.items()):
            nested = self._pointee_struct(fld_ty)
            if nested is not None and nested._name not in minted_names:  # pylint:disable=protected-access
                union_struct.fields[fld_name] = SimTypePointer(SimTypeBottom(label="void")).with_arch(self.project.arch)

    def _canonicalize_union_struct(self, union_struct: SimStruct) -> TypeRef:
        """
        Return a project-wide canonical TypeRef for the given struct layout: reuse a previously-unioned struct with an
        identical layout if one exists, otherwise register the given struct under a fresh unique name. This keeps
        repeated unions of the same layout (across values, functions, and re-decompilations) from proliferating
        duplicate typedefs. Only structs minted by this canonicalization are candidates for reuse — reusing
        translator- or user-named structs by structural equality risks name collisions with per-function type names.
        """
        # session-lifetime registry of layouts we minted, kept on the types store (deliberately not serialized)
        registry: dict[tuple, str] | None = getattr(self._inference_tables, "_union_struct_layouts", None)
        if registry is None:
            registry = {}
            setattr(self._inference_tables, "_union_struct_layouts", registry)  # pylint:disable=protected-access

        signature = self._struct_layout_signature(union_struct)
        if signature is not None and signature in registry:
            existing_name = registry[signature]
            if existing_name in self.kb.types:
                existing = self.kb.types.get_own(existing_name)
                if isinstance(existing.ty, SimStruct):
                    return existing

        # deterministic naming: kb.types.unique_type_name() falls back to random names once the fruit pool is
        # exhausted, which would make decompilation output non-deterministic on binaries with many unioned structs
        ctr = len(registry)
        while f"ustruct_{ctr}" in self.kb.types:
            ctr += 1
        name = f"ustruct_{ctr}"
        union_struct._name = name  # pylint:disable=protected-access
        ref = TypeRef(name, union_struct).with_arch(self.project.arch)
        self.kb.types[name] = ref
        if signature is not None:
            registry[signature] = name
        return ref

    def _register_referenced_union_structs(self, var_manager, vr=None) -> None:
        """
        Ensure canonical union structs referenced by this function's variable types or prototype are present in the
        per-function type store, which the code generator emits typedefs from. Union structs are registered in the
        project-wide ``kb.types`` when minted; without this, a function whose variables reference one (e.g. through a
        back-propagated callee prototype) would use the type name without ever declaring it.
        """
        registry: dict[tuple, str] = getattr(self._inference_tables, "_union_struct_layouts", None) or {}
        minted_names = set(registry.values())
        if not minted_names:
            return
        worklist: list = list(var_manager.variable_to_types.values())
        if vr is not None:
            global_manager = self._global_manager()
            worklist += [global_manager.get_variable_type(v) for v in vr.var_to_typevars if self._is_global_variable(v)]
        own_proto = self.function.get_prototype(self.flavor)
        if own_proto is not None:
            worklist += list(own_proto.args or ())
            worklist.append(own_proto.returnty)
        # expression types come straight from the Typehoon solution (e.g. the type of a value stored into a field), so
        # every solved type is a candidate as well
        if self.typehoon is not None and self.typehoon.simtypes_solution:
            worklist += list(self.typehoon.simtypes_solution.values())
        # casts at call sites carry the callees' argument types, which may name union structs too
        callgraph = self.kb.functions.callgraph
        if self.function.addr in callgraph:
            for callee_addr in callgraph.successors(self.function.addr):
                if self.kb.functions.contains_addr(callee_addr):
                    callee_proto = self.kb.functions.get_by_addr(callee_addr).get_prototype(self.flavor)
                    if callee_proto is not None:
                        worklist += list(callee_proto.args or ())
        # walk field types transitively: a union struct referenced only as the type of another struct's field still
        # shows up in the output (e.g. as a cast on a field store) and needs its typedef
        seen: set[int] = set()
        while worklist:
            ty = worklist.pop()
            if ty is None:
                continue
            struct = self._pointee_struct(ty)
            if struct is None:
                inner = ty.ty if isinstance(ty, TypeRef) else ty
                struct = inner if isinstance(inner, SimStruct) else None
            if struct is None or id(struct) in seen:
                continue
            seen.add(id(struct))
            name = struct._name  # pylint:disable=protected-access
            if name in minted_names and name not in var_manager.types and name in self.kb.types:
                var_manager.types[name] = self.kb.types.get_own(name)
            worklist.extend(struct.fields.values())

    @staticmethod
    def _layouts_consistent(structs: list[SimStruct]) -> bool:
        """
        Whether several layouts describe the same object: at every offset that more than one layout populates the
        fields must have the same size, and no field may start inside another layout's field.
        """
        spans: dict[int, int] = {}
        for struct in structs:
            offsets = struct.offsets
            for name, fld_ty in struct.fields.items():
                if name.startswith("padding_"):
                    continue
                offset = offsets.get(name)
                if offset is None:
                    continue
                try:
                    size = fld_ty.size // 8 if fld_ty.size else 1
                except Exception:  # pylint:disable=broad-except
                    size = 1
                if offset in spans:
                    if spans[offset] != size:
                        return False
                    continue
                for other_off, other_size in spans.items():
                    if other_off < offset < other_off + other_size or offset < other_off < offset + size:
                        return False
                spans[offset] = size
        return True

    def _union_of_evidence(self, candidates: list[SimType]) -> tuple[TypeRef, SimStruct] | None:
        """Union candidate layouts into a canonical union struct, or None when the evidence does not make a struct."""
        # layouts recorded from raw access offsets (weak) may complete a struct, but never make one on their own
        weak = self._weak_layouts
        if not any(id(c) not in weak and self._pointee_struct(c) is not None for c in candidates):
            return None
        union = union_pointer_struct_types(candidates, self.project.arch)
        union_struct = self._pointee_struct(union)
        if union_struct is None:
            return None
        # only synthesize a struct when there is genuine multi-field evidence; a single field at one offset is just
        # a scalar pointer (e.g. a char*), and turning it into a struct would clobber better scalar-pointer types.
        if self._real_field_count(union_struct) < 2:
            return None
        # drop nested references to per-function-named structs: carrying e.g. a callee-local "struct_1 *" field
        # into the caller collides with the caller's own per-function type names
        self._sanitize_union_struct_fields(union_struct)
        # reuse a project-wide canonical struct for this layout (or register a fresh one) so identical unions
        # across values, functions, and re-decompilations share a single typedef
        canonical_ref = self._canonicalize_union_struct(union_struct)
        # remember what the struct was built from; a later union that meets it expands it into these layouts
        provenance = self._union_struct_evidence.setdefault(canonical_ref.name, [])
        known = {id(x) for x in provenance}
        for layout in candidates:
            if id(layout) not in known and not self._is_minted_union_type(layout):
                provenance.append(layout)
                known.add(id(layout))
        return canonical_ref, union_struct

    @staticmethod
    def _value_sources(ail_graph) -> dict[int, set[int]]:
        """
        For every SSA value defined by a phi or a plain copy of another value, the values it is made of. A value
        reaches an argument when the argument is among its sources, transitively (see :meth:`_reaching_values`).
        """
        sources: dict[int, set[int]] = defaultdict(set)
        if ail_graph is None:
            return sources
        for block in ail_graph:
            for stmt in block.statements:
                if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, ailment.Expr.VirtualVariable)):
                    continue
                src = stmt.src
                if isinstance(src, ailment.Expr.Phi):
                    for _, vvar in src.src_and_vvars:
                        if vvar is not None:
                            sources[stmt.dst.varid].add(vvar.varid)
                elif isinstance(src, ailment.Expr.VirtualVariable):
                    sources[stmt.dst.varid].add(src.varid)
        return sources

    @staticmethod
    def _reaching_values(value_id: int, sources: dict[int, set[int]]) -> set[int]:
        """Every value ``value_id`` may be: itself and, transitively, the sources of the phis and copies it comes from."""
        seen = {value_id}
        stack = [value_id]
        while stack:
            for src in sources.get(stack.pop(), ()):
                if src not in seen:
                    seen.add(src)
                    stack.append(src)
        return seen

    def _argument_derived_observations(self, observations, arg_vvars, value_sources) -> dict[int, list]:
        """
        Call-site observations whose value may be one of this function's arguments without being the argument's own
        SSA value, keyed by id() of the argument's variable.
        """
        derived: dict[int, list] = defaultdict(list)
        if not value_sources or not arg_vvars:
            return derived
        arg_by_value = {vvar.varid: arg_var for vvar, arg_var in arg_vvars.values() if vvar is not None}
        for entries in observations.values():
            for entry in entries:
                value_id = entry[3]
                if not isinstance(value_id, int) or value_id in arg_by_value:
                    continue
                for src in self._reaching_values(value_id, value_sources):
                    arg_var = arg_by_value.get(src)
                    if arg_var is not None:
                        derived[id(arg_var)].append(entry)
        return derived

    def _unify_callee_argument_structs(self, vr, var_manager, arg_vvars=None, value_sources=None) -> None:
        """
        Progressively unify partial struct layouts recovered for the same caller value across multiple callees.

        For each caller value that is passed as a pointer argument to one or more callees, union the layouts the
        callees' own accesses imply (plus the layout the caller's own accesses imply) into a single struct, pin it onto
        the caller value, and back-propagate the combined struct to the involved callees so subsequent decompilations
        stay consistent and become progressively more complete. Only direct evidence is unioned: a struct minted by an
        earlier union is never an input to the next one, so contamination cannot compound across functions.

        Observations are grouped by the SSA value that reached the call site. Each value gets its own union and its
        own back-propagation; the caller variable, which variable recovery may have shared between several values, is
        only pinned when those per-value unions agree with each other.
        """
        # even a function that passes no pointer to any callee may touch a global whose layout other functions have
        # already assembled, so there is no early exit on an empty observation set
        observations = getattr(vr, "arg_struct_observations", None) or {}
        arch = self.project.arch
        global_content = self._global_content_observations(observations)
        arg_index = {id(arg_var): arg_idx for arg_idx, (_, arg_var) in (arg_vvars or {}).items()}
        derived = self._argument_derived_observations(observations, arg_vvars, value_sources)
        for variable, tvs in vr.var_to_typevars.items():
            is_global = self._is_global_variable(variable)
            groups: dict = {}
            per_tv = [(tv, list(observations.get(tv, ()))) for tv in tvs]
            if id(variable) in derived:
                # values that may be this argument (a loop pointer that starts at it, a copy of it) are passed to
                # callees under another variable; what those callees learned is about this argument too
                per_tv.append((None, derived[id(variable)]))
            for tv, observed_here in per_tv:
                if is_global:
                    # the value passed to callees is the global's content; every call site loads the same object
                    observed_here += [(a, i, t, ("global", variable.addr)) for a, i, t, _ in global_content.get(tv, ())]
                for callee_addr, arg_idx, simtype, value_id in observed_here:
                    key = value_id if value_id is not None else ("tv", tv)
                    group = groups.setdefault(key, {"observed": [], "contributors": [], "contaminated": set()})
                    group["contributors"].append((callee_addr, arg_idx))
                    if self._is_minted_union_type(simtype):
                        # fields a previous union pushed into this callee are not evidence, and Typehoon has copied
                        # them into the caller's local as well; remember them so the caller's own type can be cleaned
                        pushed = self._pointee_struct(simtype)
                        group["contaminated"].update(
                            off for name, off in pushed.offsets.items() if not name.startswith("padding_")
                        )
                    group["observed"].extend(self._contributor_evidence(callee_addr, arg_idx, simtype))
            type_manager = self._global_manager() if is_global else var_manager
            current = type_manager.get_variable_type(variable)
            # a global struct accessed by value: every function sees the members it touches; union the views the
            # same way as for a pointer, with the object itself as the layout
            by_value = False
            if (
                is_global
                and current is not None
                and self._struct_of(current) is None
                and self._pointee_struct(current) is None
            ):
                # a scalar or array view (Typehoon may also solve it as a pointer to an array) of an object this
                # function touched at constant offsets (g.x and g.y read like g[0] and g[1]): its members are the
                # offsets it accessed (weak evidence). A pointer global only ever loads its value at offset 0 and
                # gets no such layout.
                accessed = self._accessed_member_layout(vr, variable)
                if accessed is not None:
                    by_value = True
                    current = accessed
            if (
                is_global
                and not by_value
                and not isinstance(current, SimTypePointer)
                and self._global_object_view(variable, current)
            ):
                by_value = True
                current = SimTypePointer(self._struct_of(current) or current).with_arch(arch)
            if is_global and (("global", variable.addr) in self._own_local_layouts or by_value):
                # a global that took part in a union before: this function's view joins the recorded ones even when
                # it passes the global to no callee, and the result goes back to every callee that ever received it
                group = groups.setdefault(
                    ("global", variable.addr), {"observed": [], "contributors": [], "contaminated": set()}
                )
                group["contributors"] += sorted(self._global_union_contributors.get(variable.addr, ()))
            if not groups:
                continue
            if id(variable) in arg_index:
                # what this function and its callees learned about the argument, for the callers above it: its own
                # layout and every callee's contribution, never what a caller pushed in
                arg_idx = arg_index[id(variable)]
                own = self._own_arg_layouts.get((self.function.addr, arg_idx))
                down = [own] if own is not None else []
                known = {id(x) for x in down}
                for group in groups.values():
                    for layout in group["observed"]:
                        if id(layout) not in known:
                            down.append(layout)
                            known.add(id(layout))
                self._arg_downward_evidence[(self.function.addr, arg_idx)] = down
            unions: list[tuple[TypeRef, SimStruct, list[tuple[int, int]]]] = []
            for key, group in groups.items():
                candidates = list(group["observed"])
                # include the layout the caller's own accesses imply so caller-side fields are preserved in the union
                caller_evidence = self._caller_evidence(variable, current, arg_vvars, group["contaminated"])
                if isinstance(key, int) or is_global:
                    # keep the layouts seen for this value on earlier decompilations: once the local is typed by the
                    # unions its callees carry, the caller's own fields can no longer be told apart from them. For a
                    # global the record also keeps the callee-side views, since every function that touches the
                    # global recomputes its union from this record alone.
                    record_key = ("global", variable.addr) if is_global else (self.function.addr, key)
                    recorded = self._own_local_layouts.setdefault(record_key, [])
                    known = {id(x) for x in recorded}
                    for layout in (caller_evidence + candidates) if is_global else caller_evidence:
                        if id(layout) not in known:
                            recorded.append(layout)
                            known.add(id(layout))
                    caller_evidence = list(recorded) if not is_global else []
                    if is_global:
                        candidates = list(recorded)
                candidates.extend(caller_evidence)
                if not candidates:
                    continue
                result = self._union_of_evidence(candidates)
                if result is None:
                    continue
                canonical_ref, union_struct = result
                unions.append((canonical_ref, union_struct, group["contributors"]))
            if not unions:
                continue

            # each value's union goes back to the callees that saw that value
            for canonical_ref, _, contributors in unions:
                if is_global:
                    self._global_union_contributors.setdefault(variable.addr, set()).update(contributors)
                self._propagate_arg_struct_to_callees(contributors, SimTypePointer(canonical_ref).with_arch(arch))

            # pin the caller variable only when every value it carried agrees on the layout
            if len(unions) == 1:
                canonical_ref, union_struct, _ = unions[0]
            else:
                if not self._layouts_consistent([us for _, us, _ in unions]):
                    continue
                result = self._union_of_evidence([SimTypePointer(us).with_arch(arch) for _, us, _ in unions])
                if result is None:
                    continue
                canonical_ref, union_struct = result
            union_ptr = SimTypePointer(canonical_ref).with_arch(arch)

            # skip when what we have is already at least as detailed: strictly more fields, or a layout that already
            # holds every member of the union. A union that adds nothing must not rename the value's own struct (it
            # would also lose nested struct pointers to the field sanitizer); it has already been recorded and pushed.
            current_struct = self._pointee_struct(current)
            if current_struct is not None and (
                self._real_field_count(current_struct) > self._real_field_count(union_struct)
                or self._layout_covers(current_struct, union_struct)
            ):
                continue

            type_manager.set_variable_type(variable, canonical_ref if by_value else union_ptr, all_unified=True)

    @staticmethod
    def _layout_covers(big: SimStruct, small: SimStruct) -> bool:
        """Whether every non-padding field of ``small`` exists in ``big`` at the same offset with at least its size."""

        def sizes(struct: SimStruct) -> dict[int, int]:
            offsets = struct.offsets
            out: dict[int, int] = {}
            for name, fld_ty in struct.fields.items():
                if name.startswith("padding_") or offsets.get(name) is None:
                    continue
                try:
                    out[offsets[name]] = fld_ty.size // 8 if fld_ty.size else 1
                except Exception:  # pylint:disable=broad-except
                    out[offsets[name]] = 1
            return out

        big_sizes = sizes(big)
        return all(offset in big_sizes and big_sizes[offset] >= size for offset, size in sizes(small).items())

    def _propagate_arg_struct_to_callees(self, contributors: list[tuple[int, int]], union_ptr: SimTypePointer) -> None:
        """
        Upgrade callee prototype argument types to the unioned struct. A callee's argument is only rewritten when the
        union covers the layout the callee's own accesses imply: a union that lost one of the callee's fields (an
        overlapping caller-side field, a different value) would otherwise be pinned onto the callee as ground truth
        and take that field away from it.
        """
        union_struct = self._pointee_struct(union_ptr)
        if union_struct is None:
            return
        for callee_addr, arg_idx in set(contributors):
            if not self.kb.functions.contains_addr(callee_addr):
                continue
            callee = self.kb.functions.get_by_addr(callee_addr)
            proto = callee.get_prototype(self.flavor)
            if proto is None or arg_idx >= len(proto.args):
                continue
            # never rewrite library, PLT, SimProcedure, signature-matched, or user-specified prototypes: a rewritten
            # library prototype (e.g. strcmp) becomes ground truth for every later caller and spreads the struct to
            # every string passed to it
            if not callee.is_prototype_refinable_for(self.flavor):
                continue
            # never take a field away from the callee: the union must cover what its own accesses established
            if not self._covers_own_layout(union_struct, callee_addr, arg_idx):
                continue
            # nor hide an access: whatever type the callee's argument was solved as, every offset its own code touches
            # must land inside a member of the union, or the callee would render it as a dereference of padding
            accessed = self._arg_accessed_fields.get((callee_addr, arg_idx))
            if accessed and not self._union_covers_accesses(union_struct, accessed):
                continue
            # skip when the callee already has strictly more detail, or the exact same canonical struct; an
            # equal-count layout under a different name is still rewritten so all contributors share one typedef
            existing_struct = self._pointee_struct(proto.args[arg_idx])
            if existing_struct is not None and (
                self._real_field_count(existing_struct) > self._real_field_count(union_struct)
                or (
                    self._real_field_count(existing_struct) == self._real_field_count(union_struct)
                    and existing_struct._name == union_struct._name  # pylint:disable=protected-access
                )
            ):
                continue
            self._pushed_arg_unions[(callee_addr, arg_idx)] = union_ptr
            new_args = list(proto.args)
            new_args[arg_idx] = union_ptr
            callee.set_prototype(
                self.flavor,
                SimTypeFunction(new_args, proto.returnty, arg_names=proto.arg_names, variadic=proto.variadic).with_arch(
                    self.project.arch
                ),
            )

    def _seed_global_variables(self, var_kb) -> None:
        """
        Seed the global variable manager of ``var_kb`` with the boundaries of known global data objects, so that
        variable recovery groups accesses landing inside the same object (e.g. struct members) instead of creating one
        synthetic global per accessed address.

        Boundaries are taken from the object symbols of the main loaded object. Previously-inferred types are not copied
        here; they are supplied to type inference as ground truth in :meth:`_recover_and_link_variables`.
        """
        global_manager = var_kb.variables.get_global_manager(self.flavor)

        for symbol in self.project.loader.main_object.symbols:
            if symbol.type != SymbolType.TYPE_OBJECT or not symbol.size:
                continue
            addr = symbol.rebased_addr
            if global_manager.get_global_variables(addr):
                continue
            variable = SimMemoryVariable(
                addr, symbol.size, name=symbol.name, ident=global_manager.next_variable_ident("global")
            )
            variable.renamed = True
            global_manager.set_variable("global", addr, variable)

    def _set_expr_variable(self, expr, variable, offset) -> None:
        self.variable_map.set_variable(expr, variable, offset)

    def _set_store_variable(self, stmt, variable, offset) -> None:
        self.variable_map.set_variable(stmt, variable, offset)

    def _set_reference_variable(self, expr, variable, offset) -> None:
        self.variable_map.set_reference_variable(expr, variable, offset)

    def _set_reference_values(self, expr, reference_values) -> None:
        self.variable_map.set_reference_values(expr, reference_values)

    def _link_variables_on_block(self, block, kb):
        """
        Link atoms (AIL expressions) in the given block to corresponding variables identified previously.

        :param ailment.Block block: The AIL block to work on.
        :return:                    None
        """

        variable_manager = kb.variables[self.function.addr]
        global_variables = kb.variables.get_global_manager(self.flavor)

        for stmt_idx, stmt in enumerate(block.statements):
            if isinstance(stmt, ailment.Stmt.Store):
                # find a memory variable
                mem_vars = variable_manager.find_variables_by_atom(block.addr, stmt_idx, stmt, block_idx=block.idx)
                if len(mem_vars) == 1:
                    var, offset = next(iter(mem_vars))
                    self._set_store_variable(stmt, var, offset)
                    if isinstance(var, SimStackVariable):
                        self._map_stackvar_to_struct_member(
                            variable_manager, stmt, var, var.offset + (offset or 0), stmt.size
                        )
                else:
                    # check if the dest address is a variable
                    stmt: ailment.Stmt.Store
                    # special handling for constant addresses
                    if isinstance(stmt.addr, ailment.Expr.Const):
                        # global variable?
                        variables = global_variables.get_global_variables(stmt.addr.value)
                        if variables:
                            var = cast(SimMemoryVariable, _pick_var(variables))  # the global region
                            self._set_store_variable(stmt, var, stmt.addr.value - var.addr)
                    else:
                        self._link_variables_on_expr(
                            variable_manager, global_variables, block, stmt_idx, stmt, stmt.addr
                        )
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.data)

            elif isinstance(stmt, (ailment.Stmt.Assignment, ailment.Stmt.WeakAssignment)):
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.dst)
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.src)

            elif isinstance(stmt, ailment.Stmt.CAS):
                for expr in [
                    stmt.addr,
                    stmt.data_lo,
                    stmt.data_hi,
                    stmt.expd_lo,
                    stmt.expd_hi,
                    stmt.old_lo,
                    stmt.old_hi,
                ]:
                    if expr is not None:
                        self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr)

            elif isinstance(stmt, ailment.Stmt.ConditionalJump):
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.condition)

            elif isinstance(stmt, ailment.Stmt.Jump) and not isinstance(stmt.target, ailment.Expr.Const):
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.target)

            elif isinstance(stmt, ailment.Stmt.SideEffectStatement):
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.expr)
                if stmt.ret_expr:
                    self._link_variables_on_expr(
                        variable_manager, global_variables, block, stmt_idx, stmt, stmt.ret_expr
                    )

            elif isinstance(stmt, ailment.Stmt.Return):
                assert isinstance(stmt, ailment.Stmt.Return)
                self._link_variables_on_return(variable_manager, global_variables, block, stmt_idx, stmt)

    def _link_variables_on_return(
        self, variable_manager, global_variables, block: ailment.Block, stmt_idx: int, stmt: ailment.Stmt.Return
    ):
        if stmt.ret_exprs:
            for ret_expr in stmt.ret_exprs:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, ret_expr)

    def _link_variables_on_call(
        self,
        variable_manager,
        global_variables,
        block,
        stmt_idx,
        stmt,
        call_expr: ailment.expression.Call,
    ):
        if not isinstance(call_expr.target, ailment.Expr.Const):
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, call_expr.target)
        if call_expr.args:
            for arg in call_expr.args:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, arg)

    def _link_variables_on_expr(
        self, variable_manager: VariableManagerInternal, global_variables, block, stmt_idx, stmt, expr
    ):
        """
        Link atoms (AIL expressions) in the given expression to corresponding variables identified previously.

        :param variable_manager:    Variable manager of the function.
        :param ailment.Block block: AIL block.
        :param int stmt_idx:        ID of the statement.
        :param stmt:                The AIL statement that `expr` belongs to.
        :param expr:                The AIl expression to work on.
        :return:                    None
        """

        if isinstance(expr, ailment.Expr.Register):
            # find a register variable
            reg_vars = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            final_reg_vars = set()
            if len(reg_vars) > 1:
                # take phi variables
                for reg_var in reg_vars:
                    if variable_manager.is_phi_variable(reg_var[0]):
                        final_reg_vars.add(reg_var)
            else:
                final_reg_vars = reg_vars
            if len(final_reg_vars) >= 1:
                reg_var, offset = _pick_var_and_offset(final_reg_vars)
                self._set_expr_variable(expr, reg_var, offset)

        elif isinstance(expr, ailment.Expr.VirtualVariable):
            vars_ = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(vars_) >= 1:
                var, offset = _pick_var_and_offset(vars_)
                self._set_expr_variable(expr, var, offset)
                if expr.was_stack:
                    self._map_stackvar_to_struct_member(variable_manager, expr, var, expr.stack_offset, expr.size)

            if expr.was_combo_reg:
                for reg_vvar in expr.reg_vvars:
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, reg_vvar)

        elif isinstance(expr, ailment.Expr.Load):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) == 0:
                # if it's a constant addr, maybe it's referencing an extern location
                base_addr, offset = self.parse_variable_addr(expr.addr)
                if offset is not None and isinstance(offset, ailment.Expr.Expression):
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, offset)
                if base_addr is not None:
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, base_addr)

                # if we are accessing the variable directly (offset == 0), we link the variable onto this expression
                if (
                    offset == 0 or (isinstance(offset, ailment.Expr.Const) and offset.value == 0)
                ) and self.variable_map.reference_variable(base_addr) is not None:
                    self._set_expr_variable(
                        expr,
                        self.variable_map.reference_variable(base_addr),
                        self.variable_map.reference_variable_offset(base_addr),
                    )

                if base_addr is None and offset is None:
                    # this is a local variable
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.addr)
                    if self.variable_map.reference_variable(expr.addr) is not None:
                        # copy over the variable to this expr since the variable on a constant is supposed to be a
                        # reference variable.
                        self._set_expr_variable(
                            expr,
                            self.variable_map.reference_variable(expr.addr),
                            self.variable_map.reference_variable_offset(expr.addr),
                        )
            else:
                if len(variables) > 1:
                    l.error(
                        "More than one variable are available for atom %s. Consider fixing it using phi nodes.", expr
                    )
                var, offset = _pick_var_and_offset(variables)
                self._set_expr_variable(expr, var, offset)
                if isinstance(var, SimStackVariable):
                    self._map_stackvar_to_struct_member(
                        variable_manager, expr, var, var.offset + (offset or 0), expr.size
                    )

        elif isinstance(expr, ailment.Expr.BinaryOp):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = _pick_var_and_offset(variables)
                self._set_expr_variable(expr, var, offset)
            else:
                self._link_variables_on_expr(
                    variable_manager, global_variables, block, stmt_idx, stmt, expr.operands[0]
                )
                self._link_variables_on_expr(
                    variable_manager, global_variables, block, stmt_idx, stmt, expr.operands[1]
                )

        elif isinstance(expr, ailment.Expr.UnaryOp):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = _pick_var_and_offset(variables)
                self._set_expr_variable(expr, var, offset)
            else:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.operand)

        elif isinstance(expr, (ailment.Expr.Convert, ailment.Expr.Reinterpret)):
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.operand)

        elif isinstance(expr, ailment.Expr.Extract):
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.base)
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.offset)
        elif isinstance(expr, ailment.Expr.Insert):
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.base)
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.offset)
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.value)

        elif isinstance(expr, ailment.Expr.ITE):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = _pick_var_and_offset(variables)
                self._set_expr_variable(expr, var, offset)
            else:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.cond)
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.iftrue)
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.iffalse)

        elif isinstance(expr, ailment.Expr.BasePointerOffset):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = _pick_var_and_offset(variables)
                self._set_expr_variable(expr, var, offset)

        elif isinstance(expr, ailment.Expr.Const) and expr.is_int:
            # custom string?
            if self.variable_map.custom_string(expr):
                s = self.kb.custom_strings[expr.value]
                ty = (
                    expr.tags["type"]
                    if "type" in expr.tags
                    else SimTypePointer(SimTypeChar()).with_arch(self.project.arch)
                )
                self._set_reference_values(expr, {ty: s})
            else:
                variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
                # variable recovery records a constant inside a mapped segment as a constant variable only when it is
                # an operand of a non-pointer operator (a mask, a shift amount, a multiplier): never link it to the
                # global or symbol at that address
                is_number = bool(variables) and self.project.loader.find_segment_containing(expr.value_int) is not None
                # global variable?
                global_vars = set() if is_number else global_variables.get_global_variables(expr.value_int)
                if not global_vars and not is_number and self.project.loader.find_object_containing(expr.value_int):
                    # detect if there is a related symbol
                    symbol = self.project.loader.find_symbol(expr.value)
                    if symbol is not None:
                        # Create a new global variable if there isn't one already
                        global_vars = global_variables.get_global_variables(symbol.rebased_addr)
                        if not global_vars:
                            global_var = SimMemoryVariable(symbol.rebased_addr, symbol.size, name=symbol.name)
                            global_var.renamed = True
                            global_variables.add_variable("global", global_var.addr, global_var)
                            global_vars = {global_var}
                if global_vars:
                    global_var = cast(SimMemoryVariable, _pick_var(global_vars))
                    # the constant may point inside a multi-word global
                    delta = expr.value_int - global_var.addr if isinstance(global_var.addr, int) else 0
                    self._set_reference_variable(expr, global_var, delta if 0 <= delta < (global_var.size or 1) else 0)
                elif variables:
                    var, offset = _pick_var_and_offset(variables)
                    self._set_expr_variable(expr, var, offset)

        elif isinstance(expr, ailment.Expr.Call):
            self._link_variables_on_call(variable_manager, global_variables, block, stmt_idx, stmt, expr)

        elif isinstance(expr, ailment.Expr.VEXCCallExpression):
            for operand in expr.operands:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, operand)

        elif isinstance(expr, ailment.Expr.DirtyExpression):
            for operand in expr.operands:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, operand)
            if expr.maddr:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.maddr)
            if expr.guard:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.guard)
        elif isinstance(expr, Struct):
            for field in expr.fields.values():
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, field)

        elif isinstance(expr, RustEnum):
            for field in expr.fields:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, field)

        elif isinstance(expr, Array):
            for ele in expr.elements:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, ele)

        elif isinstance(expr, ailment.Expr.Phi):
            for _, vvar in expr.src_and_vvars:
                if vvar is not None:
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, vvar)

        elif isinstance(expr, Let):
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.src)

        elif isinstance(expr, FunctionLikeMacro):
            for arg in expr.args:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, arg)

    def _function_graph_to_ail_graph(self, func_graph, blocks_by_addr_and_size=None):
        if blocks_by_addr_and_size is None:
            blocks_by_addr_and_size = self._blocks_by_addr_and_size
        assert blocks_by_addr_and_size is not None

        graph = networkx.DiGraph()

        entry_node = next(iter(node for node in func_graph if node.addr == self.entry_node_addr[0]), None)
        if entry_node is None:
            raise AngrDecompilationError(
                f"Entry node with address {self.entry_node_addr[0]:#x} not found in the function graph"
            )

        # add the entry node into the graph
        ail_block = blocks_by_addr_and_size.get((entry_node.addr, entry_node.size))
        if ail_block is None:
            raise AngrDecompilationError(f"AIL block at address {entry_node.addr:#x} not found")
        graph.add_node(ail_block)

        # get all descendants and only include them in the AIL graph.
        # this way all unreachable blocks will be excluded from the AIL graph.
        descendants = networkx.descendants(func_graph, entry_node) | {entry_node}
        for src_node, dst_node, data in networkx.subgraph_view(
            func_graph, filter_node=lambda n: n in descendants
        ).edges(data=True):
            src = blocks_by_addr_and_size.get((src_node.addr, src_node.size))
            dst = blocks_by_addr_and_size.get((dst_node.addr, dst_node.size))

            if src is not None and dst is not None:
                graph.add_edge(src, dst, **data)

        return graph

    def _duplicate_orphaned_cond_jumps(self, ail_graph: networkx.DiGraph[ailment.Block]) -> networkx.DiGraph:
        """
        Find conditional jumps that are orphaned (e.g., being the only instruction of the block). If these blocks have
        multiple predecessors, duplicate them to all predecessors. This is a workaround for cases where these
        conditional jumps rely on comparisons in more than one predecessor and we cannot resolve ccalls into
        comparisons.

        This pass runs before any SSA transformations.

        # 140017162     jz      short 1400171e1
        """

        cc_reg_offsets: set[int] = {
            self.project.arch.registers[name][0]
            for name in ("cc_op", "cc_dep1", "cc_dep2", "cc_ndep")
            if name in self.project.arch.registers
        }
        for block in list(ail_graph):
            if len(block.statements) > 1 and self._is_orphaned_cond_jump_block(block, cc_reg_offsets):
                preds = list(ail_graph.predecessors(block))
                if len(preds) > 1 and block not in preds:
                    has_ccall = any(
                        isinstance(stmt, ailment.Stmt.Assignment)
                        and isinstance(stmt.src, ailment.Expr.VEXCCallExpression)
                        for stmt in block.statements
                    )
                    if has_ccall:
                        # duplicate this block to its predecessors!
                        preds = sorted(preds, key=lambda x: x.addr)
                        succs = sorted(ail_graph.successors(block), key=lambda x: x.addr)
                        # FIXME: We should track block IDs globally and ensure block IDs do not collide
                        block_idx_start = block.idx + 1
                        for pred in preds[1:]:
                            ail_graph.remove_edge(pred, block)
                            new_block = block.deep_copy(self._ail_manager)
                            new_block.idx = block_idx_start
                            block_idx_start += 1
                            ail_graph.add_edge(pred, new_block)
                            for succ in succs:
                                ail_graph.add_edge(new_block, succ if succ is not block else new_block)

        return ail_graph

    @staticmethod
    def _is_orphaned_cond_jump_block(block: ailment.Block, cc_reg_offsets: set[int], max_extra_insns: int = 2) -> bool:
        """
        The block is the conditional jump instruction alone, or it is preceded by at most *max_extra_insns* instructions
        that only write registers other than the flag thunk (e.g., ``lea esp, [esp+8]; jne``), so its condition still
        reads the flags computed in its predecessors.
        """
        last_ins = block.statements[-1].tags.get("ins_addr")
        if block.statements[0].tags.get("ins_addr") == last_ins:
            return True
        if not isinstance(block.statements[-1], ailment.Stmt.ConditionalJump):
            return False
        extra_insns = set()
        for stmt in block.statements:
            ins_addr = stmt.tags.get("ins_addr")
            if ins_addr == last_ins or isinstance(stmt, ailment.Stmt.Label):
                continue
            if not isinstance(stmt, ailment.Stmt.Assignment):
                return False
            if isinstance(stmt.dst, ailment.Expr.Register):
                if stmt.dst.reg_offset in cc_reg_offsets:
                    return False
            elif not isinstance(stmt.dst, ailment.Expr.Tmp):
                return False
            extra_insns.add(ins_addr)
        return len(extra_insns) <= max_extra_insns

    def _split_tail_exiting_head_controlled_loops(
        self, ail_graph: networkx.DiGraph[ailment.Block]
    ) -> networkx.DiGraph[ailment.Block]:
        """
        Split single-block loops that may exit from both a conditional jump at their head and a conditional jump at
        their tail (due to how VEX lifts repne scasb / repe cmpsb on x86).

        This pass runs before any SSA transformations.
        """

        block_addrs = {block.addr for block in ail_graph}
        for block in list(ail_graph):
            if not block.statements or not isinstance(block.statements[-1], ailment.Stmt.ConditionalJump):
                continue
            if not ail_graph.has_edge(block, block):
                continue
            cond_stmt_idx = next(
                (
                    i
                    for i, stmt in enumerate(block.statements[:-1])
                    if isinstance(stmt, ailment.Stmt.ConditionalJump) and is_head_controlled_loop_jump(block, stmt)
                ),
                None,
            )
            if cond_stmt_idx is None:
                continue
            head_stmts = block.statements[:cond_stmt_idx]

            # copy the head statements into the split block
            if not all(
                isinstance(stmt, ailment.Stmt.Label)
                or (isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.dst, ailment.Expr.Tmp))
                for stmt in head_stmts
            ):
                continue
            cond_stmt = block.statements[cond_stmt_idx]
            assert isinstance(cond_stmt, ailment.Stmt.ConditionalJump)
            assert block.original_size is not None
            exit_is_true_target = isinstance(cond_stmt.true_target, ailment.Expr.Const)
            exit_is_false_target = isinstance(cond_stmt.false_target, ailment.Expr.Const)
            if exit_is_true_target == exit_is_false_target:
                continue
            exit_target, exit_target_idx = (
                (cond_stmt.true_target, cond_stmt.true_target_idx)
                if exit_is_true_target
                else (cond_stmt.false_target, cond_stmt.false_target_idx)
            )
            if block.addr <= exit_target.value_int < block.addr + block.original_size:
                continue
            exit_block = next(
                (
                    succ
                    for succ in ail_graph.succ[block]
                    if succ is not block and succ.addr == exit_target.value_int and succ.idx == exit_target_idx
                ),
                None,
            )
            if exit_block is None:
                l.warning(
                    "Cannot split the head-controlled loop block at %#x: exit target %#x:%d not found in the graph.",
                    block.addr,
                    exit_target.value_int,
                    exit_target_idx,
                )
                continue
            body_addr = block.addr + 1
            if body_addr in block_addrs or block.original_size < 2:
                l.warning("Cannot split the head-controlled loop block at %#x: %#x is taken.", block.addr, body_addr)
                continue
            block_addrs.add(body_addr)

            body = block.deep_copy(self._ail_manager)
            body.addr = body_addr
            body.statements = [
                stmt for stmt in body.statements[:cond_stmt_idx] if not isinstance(stmt, ailment.Stmt.Label)
            ] + body.statements[cond_stmt_idx + 1 :]

            body_target = ailment.Expr.Const(
                self._ail_manager.next_atom(), body_addr, exit_target.bits, **exit_target.tags
            )
            new_guard = ailment.Stmt.ConditionalJump(
                cond_stmt.idx,
                cond_stmt.condition,
                cond_stmt.true_target if exit_is_true_target else body_target,
                cond_stmt.false_target if exit_is_false_target else body_target,
                true_target_idx=cond_stmt.true_target_idx,
                false_target_idx=cond_stmt.false_target_idx,
                **cond_stmt.tags,
            )
            head = block.copy(statements=[*head_stmts, new_guard])

            succs = list(ail_graph.succ[block])
            preds = [pred for pred in ail_graph.pred[block] if pred is not block]
            ail_graph.remove_node(block)
            ail_graph.add_edge(head, body)
            ail_graph.add_edge(head, exit_block)
            for pred in preds:
                ail_graph.add_edge(pred, head)
            for succ in succs:
                ail_graph.add_edge(body, head if succ is block else succ)

        return ail_graph

    def _rewrite_jump_rax_calls(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Rewrite calls to special functions (e.g., guard_dispatch_icall_nop) into `call rax`.
        """

        if self.project.arch.name != "AMD64":
            return ail_graph
        if self._cfg is None:
            return ail_graph

        for block in ail_graph:
            if not block.statements:
                continue
            assert block.addr is not None
            last_stmt = block.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.SideEffectStatement) and isinstance(
                last_stmt.expr, ailment.Expr.Call
            ):
                # we can't examine the call target at this point because constant propagation hasn't run yet; we consult
                # the CFG instead
                callsite_node = self._cfg.get_any_node(block.addr, anyaddr=True)
                if callsite_node is None:
                    continue
                callees = self._cfg.get_successors(callsite_node, jumpkind="Ijk_Call")
                if len(callees) != 1:
                    continue
                callee = callees[0].addr
                if self.kb.functions.contains_addr(callee):
                    callee_func = self.kb.functions.get_by_addr(callee)
                    if callee_func.info.get("jmp_rax", False) is True:
                        old_call = last_stmt.expr
                        new_target = ailment.Expr.Register(
                            self._ail_manager.next_atom(),
                            self.project.arch.registers["rax"][0],
                            64,
                            ins_addr=last_stmt.tags["ins_addr"],
                        )
                        old_cc = self.variable_map.calling_convention(old_call)
                        old_proto = self.variable_map.prototype(old_call)
                        call_stmt = last_stmt.copy_with(
                            expr=ailment.Expr.Call(
                                old_call.idx,
                                new_target,
                                args=old_call.args,
                                arg_vvars=old_call.arg_vvars,
                                bits=old_call.bits,
                                **old_call.tags,
                            )
                        )
                        if old_cc is not None:
                            self.variable_map.set_calling_convention(call_stmt.expr, old_cc)
                        if old_proto is not None:
                            self.variable_map.set_prototype(call_stmt.expr, old_proto)
                        block.statements[-1] = call_stmt

        return ail_graph

    @staticmethod
    def _resolve_tmp(expr: ailment.Expr.Expression, tmp_defs: dict, depth: int = 5) -> ailment.Expr.Expression:
        """Recursively resolve a Tmp expression through its definitions."""
        while depth > 0 and isinstance(expr, ailment.Expr.Tmp) and expr.tmp_idx in tmp_defs:
            expr = tmp_defs[expr.tmp_idx]
            depth -= 1
        return expr

    @staticmethod
    def _expr_contains_cmpf(expr: ailment.Expr.Expression, tmp_defs: dict, depth: int = 10) -> bool:
        """Check if an expression tree (resolving Tmps) contains a CmpF operation."""
        if isinstance(expr, ailment.Expr.Tmp) and tmp_defs is not None:
            expr = Clinic._resolve_tmp(expr, tmp_defs, depth=depth)
        if isinstance(expr, ailment.Expr.BinaryOp) and expr.op == "CmpF":
            return True
        if isinstance(expr, ailment.Expr.BinaryOp):
            return any(Clinic._expr_contains_cmpf(op, tmp_defs, depth - 1) for op in expr.operands)
        if isinstance(expr, ailment.Expr.UnaryOp):
            return Clinic._expr_contains_cmpf(expr.operand, tmp_defs, depth - 1)
        if isinstance(expr, ailment.Expr.Convert):
            return Clinic._expr_contains_cmpf(expr.operand, tmp_defs, depth - 1)
        return False

    @staticmethod
    def _is_cmpf_ite(ite: ailment.Expr.ITE, tmp_defs: dict | None = None) -> bool:
        """Check if an ITE's condition derives from a CmpF operation.

        CMOV instructions emitted by GCC for floating-point equality checks use
        bit extractions from CmpF results as the condition.  The X87CmpF peephole
        optimization can simplify these ITE expressions into CmpEQ, but only if
        they remain as ITE expressions (not converted to diamond control flow).
        """
        if tmp_defs is None:
            return False
        return Clinic._expr_contains_cmpf(ite.cond, tmp_defs)

    @staticmethod
    def _is_fptag_nan_ite(ite: ailment.Expr.ITE, tmp_defs: dict | None = None, arch=None) -> bool:
        """Check if an ITE is an x87 fptag validity check that peephole passes will simplify.

        Two forms are recognized: a branch that is a NaN constant (the classic empty-tag
        placeholder), or a condition that reads the x87 fptag register (the placeholder branch
        only becomes a NaN after later simplification, so the condition is the stable signal).
        ITE operands may be Tmp expressions (possibly chained), resolved through *tmp_defs*.
        """
        for branch in (ite.iftrue, ite.iffalse):
            expr = branch
            if tmp_defs is not None:
                expr = Clinic._resolve_tmp(expr, tmp_defs)
            if isinstance(expr, ailment.Expr.Const) and isinstance(expr.value, float) and math.isnan(expr.value):
                return True
        return arch is not None and Clinic._expr_reads_fptag(ite.cond, tmp_defs, arch)

    @staticmethod
    def _expr_reads_fptag(expr: ailment.Expr.Expression, tmp_defs: dict | None, arch) -> bool:
        """True if *expr* reads a register within the x87 fptag range (directly or as a Cmp operand)."""
        fptag = arch.registers.get("fptag")
        if fptag is None:
            return False
        lo, hi = fptag[0], fptag[0] + fptag[1]
        e = Clinic._resolve_tmp(expr, tmp_defs) if tmp_defs is not None else expr
        if isinstance(e, ailment.Expr.Register) and lo <= e.reg_offset < hi:
            return True
        if isinstance(e, ailment.Expr.BinaryOp) and e.op.startswith("Cmp"):
            return any(Clinic._expr_reads_fptag(op, tmp_defs, arch) for op in e.operands)
        return False

    @staticmethod
    def _fold_bool_ites(ail_graph) -> None:
        """
        ``x = c ? 1 : 0`` (arm64 cset, csinc) is the condition itself: rewrite it to a conversion of the condition
        instead of a diamond, so the propagator can fold it into the branch that tests x.
        """
        for block in ail_graph:
            changed = False
            stmts = list(block.statements)
            for i, stmt in enumerate(stmts):
                if not (isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE)):
                    continue
                ite = stmt.src
                if ite.cond.bits != 1 or not (
                    isinstance(ite.iftrue, ailment.Expr.Const) and isinstance(ite.iffalse, ailment.Expr.Const)
                ):
                    continue
                mask = (1 << ite.bits) - 1
                arms = (ite.iftrue.value & mask, ite.iffalse.value & mask)
                if arms not in ((1, 0), (0, 1)):
                    continue
                cond = ite.cond
                if arms == (0, 1):
                    cond = ailment.Expr.UnaryOp(cond.idx, "Not", cond, bits=1, **cond.tags)
                conv = ailment.Expr.Convert(ite.idx, 1, ite.bits, False, cond, **ite.tags)
                stmts[i] = ailment.Stmt.Assignment(stmt.idx, stmt.dst, conv, **stmt.tags)
                changed = True
            if changed:
                block.statements = stmts

    def _rewrite_ite_expressions(self, ail_graph):
        cfg = self._cfg
        self._fold_bool_ites(ail_graph)
        block_and_ite_ins_addrs = []
        for block in ail_graph:
            if cfg is not None and block.addr in cfg.jump_tables:
                continue

            ite_ins_addrs = []
            cas_ins_addrs = set()
            # the first ITE of an instruction is the one _create_triangle_for_ite_expression rewrites, so it alone
            # decides (x87 fistp: the fptag check precedes the saturation ITE)
            seen_ite_ins_addrs = set()
            tmp_defs = BlockDefs(block.statements).tmps
            for stmt in block.statements:
                if isinstance(stmt, ailment.Stmt.CAS):
                    # we do not rewrite ITE statements that are caused by CAS statements
                    cas_ins_addrs.add(stmt.tags["ins_addr"])
                elif isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                    ins_addr = stmt.tags["ins_addr"]
                    if ins_addr in seen_ite_ins_addrs or ins_addr in cas_ins_addrs:
                        continue
                    seen_ite_ins_addrs.add(ins_addr)
                    if not self._is_fptag_nan_ite(stmt.src, tmp_defs, self.project.arch) and not self._is_cmpf_ite(
                        stmt.src, tmp_defs
                    ):
                        ite_ins_addrs.append(ins_addr)

            if ite_ins_addrs:
                block_and_ite_ins_addrs.append((block, ite_ins_addrs))

        if len(block_and_ite_ins_addrs) > self._rewrite_ites_to_diamond_max_cases:
            l.debug(
                "Too many ITE expressions (%d) to convert to diamond shapes in this function. The maximum "
                "allowed is %d. Skipping.",
                len(block_and_ite_ins_addrs),
                self._rewrite_ites_to_diamond_max_cases,
            )
            return

        for block, ite_ins_addrs in block_and_ite_ins_addrs:
            if ite_ins_addrs:
                block_addr = block.addr
                for ite_ins_addr in ite_ins_addrs:
                    block_addr = self._create_triangle_for_ite_expression(ail_graph, block_addr, ite_ins_addr)
                    if block_addr is None or block_addr >= block.addr + block.original_size:
                        break
        # a triangle relifts its head from the binary, which brings a folded ITE back
        self._fold_bool_ites(ail_graph)

    def _create_triangle_for_ite_expression(self, ail_graph, block_addr: int, ite_ins_addr: int):
        ite_insn_only_block = self.project.factory.block(ite_ins_addr, num_inst=1)
        ite_insn_size = ite_insn_only_block.size
        assert ite_insn_size is not None
        if ite_insn_size <= 2:  # we need an address for true_block and another address for false_block
            return None
        if ite_insn_only_block.vex.exit_statements:
            return None

        # relift the head and the ITE instruction
        new_head = self.project.factory.block(
            block_addr, size=ite_ins_addr - block_addr + ite_insn_size, cross_insn_opt=False
        )
        new_head_ail = ailment.IRSBConverter.convert(new_head.vex, self._ail_manager)
        # remove all statements between the ITE expression and the very end of the block. Earlier instructions in
        # the head may keep ITEs of their own (x87 fptag checks), so match on the instruction address.
        ite_expr_stmt_idx = None
        ite_expr_stmt = None
        for idx, stmt in enumerate(new_head_ail.statements):
            if (
                isinstance(stmt, ailment.Stmt.Assignment)
                and isinstance(stmt.src, ailment.Expr.ITE)
                and stmt.tags.get("ins_addr") == ite_ins_addr
            ):
                ite_expr_stmt_idx = idx
                ite_expr_stmt = stmt
                break
        if ite_expr_stmt_idx is None:
            return None
        assert ite_expr_stmt is not None

        ite_expr: ailment.Expr.ITE = ite_expr_stmt.src  # type: ignore
        new_head_ail.statements = new_head_ail.statements[:ite_expr_stmt_idx]
        # build the conditional jump
        true_block_addr = ite_ins_addr + 1
        false_block_addr = ite_ins_addr + 2
        cond_jump_stmt = ailment.Stmt.ConditionalJump(
            ite_expr_stmt.idx,
            ite_expr.cond,
            ailment.Expr.Const(
                self._ail_manager.next_atom(), true_block_addr, self.project.arch.bits, **ite_expr_stmt.tags
            ),
            ailment.Expr.Const(
                self._ail_manager.next_atom(), false_block_addr, self.project.arch.bits, **ite_expr_stmt.tags
            ),
            **ite_expr_stmt.tags,
        )
        new_head_ail.statements.append(cond_jump_stmt)

        # build the true block
        true_block = self.project.factory.block(ite_ins_addr, num_inst=1)
        true_block_ail = ailment.IRSBConverter.convert(true_block.vex, self._ail_manager)
        true_block_ail.addr = true_block_addr

        ite_expr_stmt_idx = None
        ite_expr_stmt = None
        for idx, stmt in enumerate(true_block_ail.statements):
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                ite_expr_stmt_idx = idx
                ite_expr_stmt = stmt
                break
        if ite_expr_stmt_idx is None:
            return None
        assert ite_expr_stmt is not None and isinstance(ite_expr_stmt.src, ailment.Expr.ITE)

        true_block_ail.statements[ite_expr_stmt_idx] = ailment.Stmt.Assignment(
            ite_expr_stmt.idx, ite_expr_stmt.dst, ite_expr_stmt.src.iftrue, **ite_expr_stmt.tags
        )

        # build the false block
        false_block = self.project.factory.block(ite_ins_addr, num_inst=1, cross_insn_opt=False)
        false_block_ail = ailment.IRSBConverter.convert(false_block.vex, self._ail_manager)
        false_block_ail.addr = false_block_addr

        ite_expr_stmt_idx = None
        ite_expr_stmt = None
        for idx, stmt in enumerate(false_block_ail.statements):
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                ite_expr_stmt_idx = idx
                ite_expr_stmt = stmt
                break
        if ite_expr_stmt_idx is None:
            return None
        assert ite_expr_stmt is not None and isinstance(ite_expr_stmt.src, ailment.Expr.ITE)

        false_block_ail.statements[ite_expr_stmt_idx] = ailment.Stmt.Assignment(
            ite_expr_stmt.idx, ite_expr_stmt.dst, ite_expr_stmt.src.iffalse, **ite_expr_stmt.tags
        )

        original_block = next(iter(b for b in ail_graph if b.addr == block_addr))

        original_block_in_edges = list(ail_graph.in_edges(original_block, data=True))
        original_block_out_edges = list(ail_graph.out_edges(original_block, data=True))

        # build the target block if the target block does not exist in the current function
        end_block_addr = ite_ins_addr + ite_insn_size
        if block_addr < end_block_addr < block_addr + original_block.original_size:
            end_block = self.project.factory.block(
                ite_ins_addr + ite_insn_size,
                size=block_addr + original_block.original_size - (ite_ins_addr + ite_insn_size),
                cross_insn_opt=False,
            )
            end_block_ail = ailment.IRSBConverter.convert(end_block.vex, self._ail_manager)
        else:
            try:
                end_block_ail = next(iter(b for b in ail_graph if b.addr == end_block_addr))
            except StopIteration:
                return None

        # last check: if the first instruction of the end block has Sar, then we bail (due to the peephole optimization
        # SarToSignedDiv)
        for stmt in end_block_ail.statements:
            if stmt.tags["ins_addr"] > end_block_ail.addr:
                break
            if (  # pylint:disable=no-member
                isinstance(stmt, ailment.Stmt.Assignment)
                and isinstance(stmt.src, ailment.Expr.BinaryOp)
                and stmt.src.op == "Sar"
            ):
                return None

        # corner-case: the last statement of original_block might have been patched by _remove_redundant_jump_blocks.
        # we detect such case and fix it in new_head_ail
        if not self._remove_redundant_jump_blocks_repatch_relifted_block(original_block, end_block_ail):
            return None

        if self._insert_labels:
            # labels are inserted before ITEs are rewritten; relifted blocks need their own
            if original_block.statements and isinstance(original_block.statements[0], ailment.Stmt.Label):
                new_head_ail.statements.insert(0, original_block.statements[0])
            else:
                self._insert_block_label(new_head_ail)
            self._insert_block_label(true_block_ail)
            self._insert_block_label(false_block_ail)
            if end_block_ail not in ail_graph:
                self._insert_block_label(end_block_ail)

        ail_graph.remove_node(original_block)

        if end_block_ail not in ail_graph:
            # newly created. add it and the necessary edges into the graph
            for _, dst, data in original_block_out_edges:
                if dst is original_block:
                    ail_graph.add_edge(end_block_ail, new_head_ail, **data)
                else:
                    ail_graph.add_edge(end_block_ail, dst, **data)

        # in edges
        for src, _, data in original_block_in_edges:
            if src is original_block:
                # loop
                ail_graph.add_edge(end_block_ail, new_head_ail, **data)
            else:
                ail_graph.add_edge(src, new_head_ail, **data)

        # triangle
        ail_graph.add_edge(new_head_ail, true_block_ail)
        ail_graph.add_edge(new_head_ail, false_block_ail)
        ail_graph.add_edge(true_block_ail, end_block_ail)
        ail_graph.add_edge(false_block_ail, end_block_ail)

        return end_block_ail.addr

    def _fix_abnormal_switch_case_heads(self, ail_graph: networkx.DiGraph) -> None:
        """
        Detect the existence of switch-case heads whose indirect jump node has more than one predecessor, and attempt
        to fix those cases by altering the graph.
        """

        if self._cfg is None:
            return

        if not self._cfg.jump_tables:
            return

        node_dict: defaultdict[int, list[ailment.Block]] = defaultdict(list)
        for node in ail_graph:
            node_dict[node.addr].append(node)

        candidates = []
        for block_addr in self._cfg.jump_tables:
            block_nodes = node_dict[block_addr]
            for block_node in block_nodes:
                if ail_graph.in_degree[block_node] > 1:
                    # it may be okay for a switch head to have multiple predecessors
                    # if it does a conditional indirect jump
                    jump_stmt = block_node.statements[-1]
                    if isinstance(jump_stmt, ailment.statement.ConditionalJump) and (
                        isinstance(jump_stmt.true_target, ailment.expression.Const)
                        ^ isinstance(jump_stmt.false_target, ailment.expression.Const)
                    ):
                        continue
                    # the dispatch block decodes a niche-encoded index itself; its predecessors are not bounds checks
                    if has_niche_decoded_index(self.project.factory.block(block_addr).vex):
                        continue
                    # found it
                    candidates.append(block_node)

        if not candidates:
            return

        sorted_nodes = GraphUtils.quasi_topological_sort_nodes(ail_graph)
        node_to_rank = {node: rank for rank, node in enumerate(sorted_nodes)}
        for candidate in candidates:
            # determine the "intended" switch-case head using topological order
            preds = list(ail_graph.predecessors(candidate))
            preds = sorted(preds, key=lambda n_: node_to_rank[n_])
            intended_head = preds[0]
            other_heads = preds[1:]

            # I've seen cases where there is one more block between the actual intended head and the candidate.
            # binary 7995a0325b446c462bdb6ae10b692eee2ecadd8e888e9d7729befe4412007afb, block 0x140032760
            while ail_graph.out_degree[intended_head] == 1 and ail_graph.in_degree[intended_head] == 1:
                intended_head = next(iter(ail_graph.predecessors(intended_head)))

            # now here is the tricky part. there are two cases:
            # Case 1: the intended head and the other heads share the same suffix (of instructions)
            #    Example:
            #       ; binary 736cb27201273f6c4f83da362c9595b50d12333362e02bc7a77dd327cc6b045a
            #       0041DA97 mov     ecx, [esp+2Ch+var_18]  ; this is the intended head
            #       0041DA9B mov     ecx, [ecx]
            #       0041DA9D cmp     ecx, 9
            #       0041DAA0 jbe     loc_41D5A8
            #
            #       0041D599 mov     ecx, [ecx]             ; this is the other head
            #       0041D59B mov     [esp+2Ch+var_10], eax
            #       0041D59F cmp     ecx, 9
            #       0041D5A2 ja      loc_41DAA6             ; fallthrough to 0x41d5a8
            # given the overlap of two instructions at the end of both blocks, we will alter the second block to remove
            # the overlapped instructions and add an unconditional jump so that it jumps to 0x41da9d.
            # this is the most common case created by jump threading optimization in compilers. it's easy to handle.

            # Case 2 & 3: the intended head and the other heads do not share the same suffix of instructions. in this
            # case, we have two choices:
            #   Case 2: The intended head has two successors, but at least one unintended head has only one successor.
            #           we cannot reliably convert the blocks into a properly structured switch-case construct. we will
            #           last instruction of all other heads to jump to the cmp instruction in the intended head, but do
            #           not remove any other instructions in these other heads. this is unsound, but is the best we can
            #           do in this case.
            #   Case 3: The intended head has only one successor (which is the indirect jump node). during structuring,
            #           we expect it will be structured as a no-default-node switch-case construct. in this case, we
            #           can simply remove the edges from all other heads to the jump node and only leave the edge from
            #           the intended head to the jump node. we will see goto statements in the output, but this will
            #           lead to correct structuring result.

            overlaps = [self._get_overlapping_suffix_instructions(intended_head, head) for head in other_heads]
            if overlaps and (overlap := min(overlaps)) > 0:
                # Case 1
                self._fix_abnormal_switch_case_heads_case1(ail_graph, candidate, intended_head, other_heads, overlap)
            elif ail_graph.out_degree[intended_head] == 2:
                # Case 2
                l.warning("Switch-case at %#x has multiple head nodes but cannot be fixed soundly.", candidate.addr)
                # find the comparison instruction in the intended head
                comparison_stmt = None
                if "cc_op" in self.project.arch.registers:
                    comparison_stmt = next(
                        iter(
                            stmt
                            for stmt in intended_head.statements
                            if isinstance(stmt, ailment.Stmt.Assignment)
                            and isinstance(stmt.dst, ailment.Expr.Register)
                            and stmt.dst.reg_offset == self.project.arch.registers["cc_op"][0]
                        ),
                        None,
                    )
                intended_head_block = self.project.factory.block(intended_head.addr, size=intended_head.original_size)
                if comparison_stmt is not None:
                    cmp_rpos = len(intended_head_block.instruction_addrs) - intended_head_block.instruction_addrs.index(
                        comparison_stmt.tags["ins_addr"]
                    )
                else:
                    cmp_rpos = min(len(intended_head_block.instruction_addrs), 2)
                self._fix_abnormal_switch_case_heads_case2(
                    ail_graph,
                    candidate,
                    intended_head,
                    other_heads,
                    intended_head_split_insns=cmp_rpos,
                    other_head_split_insns=0,
                )
            else:
                # Case 3
                self._fix_abnormal_switch_case_heads_case3(
                    candidate,
                    other_heads,
                )

    def _get_overlapping_suffix_instructions(self, ailblock_0: ailment.Block, ailblock_1: ailment.Block) -> int:
        # we first compare their ending conditional jumps
        if not self._get_overlapping_suffix_instructions_compare_conditional_jumps(ailblock_0, ailblock_1):
            return 0

        # we re-lift the blocks and compare the instructions
        block_0 = self.project.factory.block(ailblock_0.addr, size=ailblock_0.original_size)
        block_1 = self.project.factory.block(ailblock_1.addr, size=ailblock_1.original_size)

        i0 = len(block_0.capstone.insns) - 2
        i1 = len(block_1.capstone.insns) - 2
        overlap = 1
        while i0 >= 0 and i1 >= 0:
            same = self._get_overlapping_suffix_instructions_compare_instructions(
                block_0.capstone.insns[i0], block_1.capstone.insns[i1]
            )
            if not same:
                break
            overlap += 1
            i0 -= 1
            i1 -= 1

        return overlap

    @staticmethod
    def _get_overlapping_suffix_instructions_compare_instructions(insn_0, insn_1) -> bool:
        return insn_0.mnemonic == insn_1.mnemonic and insn_0.op_str == insn_1.op_str

    @staticmethod
    def _get_overlapping_suffix_instructions_compare_conditional_jumps(
        ailblock_0: ailment.Block, ailblock_1: ailment.Block
    ) -> bool:
        if len(ailblock_0.statements) == 0 or len(ailblock_1.statements) == 0:
            return False

        # 12 | 0x41d5a2 | t17 = (t4 <= 0x9<32>)
        # 13 | 0x41d5a2 | t16 = Conv(1->32, t17)
        # 14 | 0x41d5a2 | t14 = t16
        # 15 | 0x41d5a2 | t18 = Conv(32->1, t14)
        # 16 | 0x41d5a2 | t9 = t18
        # 17 | 0x41d5a2 | if (t9) { Goto 0x41d5a8<32> } else { Goto 0x41daa6<32> }

        last_stmt_0 = ailblock_0.statements[-1]
        last_stmt_1 = ailblock_1.statements[-1]
        if not (
            isinstance(last_stmt_0, ailment.Stmt.ConditionalJump)
            and isinstance(last_stmt_1, ailment.Stmt.ConditionalJump)
        ):
            return False

        last_cmp_stmt_0 = next(
            iter(
                stmt
                for stmt in reversed(ailblock_0.statements)
                if isinstance(stmt, ailment.Stmt.Assignment)
                and isinstance(stmt.src, ailment.Expr.BinaryOp)
                and stmt.src.op in ailment.Expr.BinaryOp.COMPARISON_NEGATION
                and stmt.tags["ins_addr"] == last_stmt_0.tags["ins_addr"]
            ),
            None,
        )
        last_cmp_stmt_1 = next(
            iter(
                stmt
                for stmt in reversed(ailblock_1.statements)
                if isinstance(stmt, ailment.Stmt.Assignment)
                and isinstance(stmt.src, ailment.Expr.BinaryOp)
                and stmt.src.op in ailment.Expr.BinaryOp.COMPARISON_NEGATION
                and stmt.tags["ins_addr"] == last_stmt_1.tags["ins_addr"]
            ),
            None,
        )
        return (
            last_cmp_stmt_0 is not None
            and last_cmp_stmt_1 is not None
            and last_cmp_stmt_0.src.op == last_cmp_stmt_1.src.op
            and last_cmp_stmt_0.src.operands[1].likes(last_cmp_stmt_1.src.operands[1])
        )

    def _fix_abnormal_switch_case_heads_case1(
        self,
        ail_graph: networkx.DiGraph,
        indirect_jump_node: ailment.Block,
        intended_head: ailment.Block,
        other_heads: list[ailment.Block],
        overlap: int,
    ) -> None:
        self._fix_abnormal_switch_case_heads_case2(
            ail_graph,
            indirect_jump_node,
            intended_head,
            other_heads,
            intended_head_split_insns=overlap,
            other_head_split_insns=overlap,
        )

    def _fix_abnormal_switch_case_heads_case2(
        self,
        ail_graph: networkx.DiGraph,
        indirect_jump_node: ailment.Block,
        intended_head: ailment.Block,
        other_heads: list[ailment.Block],
        intended_head_split_insns: int = 1,
        other_head_split_insns: int = 0,
    ) -> None:
        # split the intended head into two
        intended_head_block = self.project.factory.block(intended_head.addr, size=intended_head.original_size)
        split_ins_addr = intended_head_block.instruction_addrs[-intended_head_split_insns]
        # note that the two blocks can be fully overlapping, so block_0 will be empty...
        intended_head_block_0 = (
            self.project.factory.block(
                intended_head.addr, size=split_ins_addr - intended_head.addr, cross_insn_opt=False
            )
            if split_ins_addr != intended_head.addr
            else None
        )
        intended_head_block_1 = self.project.factory.block(
            split_ins_addr,
            size=intended_head.addr + intended_head.original_size - split_ins_addr,
            cross_insn_opt=False,
        )
        intended_head_0 = self._convert_vex(intended_head_block_0) if intended_head_block_0 is not None else None
        intended_head_1 = self._convert_vex(intended_head_block_1)

        # corner-case: the last statement of intended_head might have been patched by _remove_redundant_jump_blocks. we
        # detect such case and fix it in intended_head_1
        self._remove_redundant_jump_blocks_repatch_relifted_block(intended_head, intended_head_1)

        # adjust the graph accordingly
        preds = list(ail_graph.predecessors(intended_head))
        succs = list(ail_graph.successors(intended_head))
        ail_graph.remove_node(intended_head)

        if intended_head_0 is None:
            # perfect overlap; the first block is empty
            for pred in preds:
                if pred is intended_head:
                    ail_graph.add_edge(intended_head_1, intended_head_1)
                else:
                    ail_graph.add_edge(pred, intended_head_1)
            for succ in succs:
                if succ is intended_head:
                    ail_graph.add_edge(intended_head_1, intended_head_1)
                else:
                    ail_graph.add_edge(intended_head_1, succ)
        else:
            ail_graph.add_edge(intended_head_0, intended_head_1)
            for pred in preds:
                if pred is intended_head:
                    ail_graph.add_edge(intended_head_1, intended_head_0)
                else:
                    ail_graph.add_edge(pred, intended_head_0)
            for succ in succs:
                if succ is intended_head:
                    ail_graph.add_edge(intended_head_1, intended_head_0)
                else:
                    ail_graph.add_edge(intended_head_1, succ)

        # split other heads
        for o in other_heads:
            if other_head_split_insns > 0:
                o_block = self.project.factory.block(o.addr, size=o.original_size)
                o_split_addr = o_block.instruction_addrs[-other_head_split_insns]
                new_o_block = (
                    self.project.factory.block(o.addr, size=o_split_addr - o.addr, cross_insn_opt=False)
                    if o_split_addr != o.addr
                    else None
                )
                new_head = self._convert_vex(new_o_block) if new_o_block is not None else None
            else:
                new_head = o

            if new_head is None:
                # the head is removed - let's replace it with a jump to the target
                jump_stmt = ailment.Stmt.Jump(
                    self._ail_manager.next_atom(),
                    ailment.Expr.Const(self._ail_manager.next_atom(), intended_head_1.addr, self.project.arch.bits),
                    target_idx=intended_head_1.idx,
                    ins_addr=o.addr,
                )
                new_head = ailment.Block(o.addr, 1, statements=[jump_stmt], idx=o.idx)
            else:
                if (
                    new_head.statements
                    and isinstance(new_head.statements[-1], ailment.Stmt.Jump)
                    and isinstance(new_head.statements[-1].target, ailment.Expr.Const)
                ):
                    # update the jump target
                    new_head.statements[-1] = ailment.Stmt.Jump(
                        new_head.statements[-1].idx,
                        ailment.Expr.Const(self._ail_manager.next_atom(), intended_head_1.addr, self.project.arch.bits),
                        target_idx=intended_head_1.idx,
                        **new_head.statements[-1].tags,
                    )

            # adjust the graph accordingly
            preds = list(ail_graph.predecessors(o))
            succs = list(ail_graph.successors(o))
            ail_graph.remove_node(o)
            for pred in preds:
                if pred is o:
                    ail_graph.add_edge(new_head, new_head)
                else:
                    ail_graph.add_edge(pred, new_head)
            for succ in succs:
                if succ is o:
                    ail_graph.add_edge(new_head, new_head)
                elif succ is indirect_jump_node:
                    ail_graph.add_edge(new_head, intended_head_1)
                else:
                    # it should be going to the default node. ignore it
                    pass

    def _fix_abnormal_switch_case_heads_case3(
        self, indirect_jump_node: ailment.Block, other_heads: list[ailment.Block]
    ) -> None:
        # remove all edges from other_heads to the indirect jump node
        for other_head in other_heads:
            # delay the edge removal so that we don't mess up the SSA analysis
            self.edges_to_remove.append(
                ((other_head.addr, other_head.idx), (indirect_jump_node.addr, indirect_jump_node.idx))
            )

    def _remove_redundant_jump_blocks(self, ail_graph, entry_node_addr: ailment.Address):
        def first_conditional_jump(block: ailment.Block) -> ailment.Stmt.ConditionalJump | None:
            for stmt in block.statements:
                if isinstance(stmt, ailment.Stmt.ConditionalJump):
                    return stmt
            return None

        # LibVEX clears ITSTATE before every Thumb branch. These writes are dead and must not hide a jump-only block.
        itstate_offset = self.project.arch.registers["itstate"][0] if "itstate" in self.project.arch.registers else None

        def is_itstate_clear(stmt: ailment.Stmt.Statement) -> bool:
            return (
                itstate_offset is not None
                and isinstance(stmt, ailment.Stmt.Assignment)
                and isinstance(stmt.dst, ailment.Expr.Register)
                and stmt.dst.reg_offset == itstate_offset
                and isinstance(stmt.src, ailment.Expr.Const)
            )

        def jump_only_target(block: ailment.Block) -> int | None:
            if not block.statements:
                return None
            last_stmt = block.statements[-1]
            if not (isinstance(last_stmt, ailment.Stmt.Jump) and isinstance(last_stmt.target, ailment.Expr.Const)):
                return None
            if not all(is_itstate_clear(stmt) for stmt in block.statements[:-1]):
                return None
            return last_stmt.target.value

        # note that blocks don't have labels inserted at this point
        for node in list(ail_graph.nodes):
            # the entry block stays even when it only jumps: later stages look it up by entry_node_addr
            if (node.addr, node.idx) == entry_node_addr:
                continue
            jump_target = jump_only_target(node)
            if jump_target is not None:
                succs = list(ail_graph.successors(node))
                if len(succs) == 1 and succs[0].addr == jump_target:
                    preds = list(ail_graph.predecessors(node))
                    if len(preds) == 1 and ail_graph.out_degree[preds[0]] == 2:
                        # remove this node
                        for pred in preds:
                            if pred.statements:
                                last_stmt = pred.statements[-1]
                                if isinstance(last_stmt, ailment.Stmt.Jump):
                                    new_stmt = update_jump_target(last_stmt, node.addr, succs[0].addr)
                                    if new_stmt is not None:
                                        last_stmt = new_stmt
                                        pred.statements[-1] = last_stmt
                                elif isinstance(last_stmt, ailment.Stmt.ConditionalJump):
                                    new_stmt = update_conditional_jump_target(last_stmt, node.addr, succs[0].addr)
                                    if new_stmt is not None:
                                        last_stmt = new_stmt
                                        pred.statements[-1] = last_stmt
                                    # if both branches jump to the same location, we replace it with a jump
                                    if (
                                        isinstance(last_stmt.true_target, ailment.Expr.Const)
                                        and isinstance(last_stmt.false_target, ailment.Expr.Const)
                                        and last_stmt.true_target.value == last_stmt.false_target.value
                                    ):
                                        last_stmt = ailment.Stmt.Jump(
                                            last_stmt.idx,
                                            last_stmt.true_target,
                                            target_idx=last_stmt.true_target.idx,
                                            ins_addr=last_stmt.tags["ins_addr"],
                                        )
                                        pred.statements[-1] = last_stmt
                                first_cond_jump = first_conditional_jump(pred)
                                if first_cond_jump is not None and first_cond_jump is not last_stmt:
                                    new_stmt = update_conditional_jump_target(first_cond_jump, node.addr, succs[0].addr)
                                    if new_stmt is not None:
                                        replace_statement(pred, first_cond_jump, new_stmt)
                            ail_graph.add_edge(pred, succs[0])
                        ail_graph.remove_node(node)

    @staticmethod
    def _remove_redundant_jump_blocks_repatch_relifted_block(
        patched_block: ailment.Block, new_block: ailment.Block
    ) -> bool:
        """
        The last statement of patched_block might have been patched by _remove_redundant_jump_blocks. In this case, we
        fix the last instruction for new_block, which is a newly lifted (from VEX) block that ends at the same address
        as patched_block.

        :param patched_block:   Previously patched block.
        :param new_block:       Newly lifted block.
        :return:                False if new_block cannot stand in for patched_block, in which case the caller must
                                not rewrite the graph; True otherwise.
        """

        if not patched_block.statements or not new_block.statements:
            # graph recovery emits a zero-size block for a fall-through that no instruction backs. Such a block
            # has no last statement to repatch, so it cannot carry the transfer patched_block ends with.
            return False

        if (
            isinstance(patched_block.statements[-1], ailment.Stmt.Jump)
            and isinstance(patched_block.statements[-1].target, ailment.Expr.Const)
            and isinstance(new_block.statements[-1], ailment.Stmt.Jump)
            and isinstance(new_block.statements[-1].target, ailment.Expr.Const)
            and not patched_block.statements[-1].likes(new_block.statements[-1])
        ):
            new_block.statements[-1] = new_block.statements[-1].copy_with(target=patched_block.statements[-1].target)
        if (
            isinstance(patched_block.statements[-1], ailment.Stmt.ConditionalJump)
            and isinstance(patched_block.statements[-1].true_target, ailment.Expr.Const)
            and isinstance(patched_block.statements[-1].false_target, ailment.Expr.Const)
            and isinstance(new_block.statements[-1], ailment.Stmt.ConditionalJump)
            and isinstance(new_block.statements[-1].true_target, ailment.Expr.Const)
            and isinstance(new_block.statements[-1].false_target, ailment.Expr.Const)
            and not patched_block.statements[-1].likes(new_block.statements[-1])
        ):
            new_block.statements[-1] = new_block.statements[-1].copy_with(
                true_target=patched_block.statements[-1].true_target,
                false_target=patched_block.statements[-1].false_target,
            )

        return True

    def _insert_block_labels(self, ail_graph):
        for node in ail_graph.nodes:
            self._insert_block_label(node)

    def _insert_block_label(self, node: ailment.Block) -> None:
        lbl = ailment.Stmt.Label(
            self._ail_manager.next_atom(), f"LABEL_{node.addr:x}", ins_addr=node.addr, block_idx=node.idx
        )
        node.statements.insert(0, lbl)

    @staticmethod
    def _collect_externs(ail_graph, kb, variable_map: VariableMap, flavor: str | None):
        global_vars = kb.dec_variables.get_global_manager(flavor).get_variables()
        walker = ailment.AILBlockRewriter()
        variables = set()

        def handle_expr(
            expr_idx: int,
            expr: ailment.expression.Expression,
            stmt_idx: int,
            stmt: ailment.statement.Statement | None,
            block: ailment.Block | None,
        ):
            for v in [
                variable_map.variable(expr),
                variable_map.reference_variable(expr),
            ]:
                if v and v in global_vars:
                    variables.add(v)
            return ailment.AILBlockRewriter._handle_expr(walker, expr_idx, expr, stmt_idx, stmt, block)

        def handle_Store(stmt_idx: int, stmt: ailment.statement.Store, block: ailment.Block | None):
            store_var = variable_map.variable(stmt)
            if store_var and store_var in global_vars:
                variables.add(store_var)
            return ailment.AILBlockRewriter._handle_Store(walker, stmt_idx, stmt, block)

        walker.stmt_handlers[ailment.statement.Store] = handle_Store
        walker._handle_expr = handle_expr
        AILGraphWalker(ail_graph, walker.walk).walk()
        return variables

    def _rewrite_indirect_register_accesses(self, ail_graph):
        """
        Resolve IRegister expressions (VEX GetI/PutI indexed register-array accesses, e.g. x87 fpreg[ftop]) into
        concrete Register expressions wherever the array index is a constant. Unresolved IRegisters are left for the
        IRegReplacer optimization pass.
        """
        if IRegisterResolver.has_iregisters(ail_graph):
            IRegisterResolver(
                self.project,
                self.kb,
                self.function,
                ail_graph,
                callee_deltas=self._x87_callee_deltas,
                call_st0=self._x87_call_st0,
                call_ftop=self._x87_call_ftop,
            ).resolve()
        return ail_graph

    @staticmethod
    def _collect_data_refs(ail_graph) -> dict[int, list[DataRefDesc]]:
        # pylint:disable=unused-argument
        walker = ailment.AILBlockRewriter()
        data_refs: dict[int, list[DataRefDesc]] = defaultdict(list)

        def handle_Const(
            expr_idx: int,
            expr: ailment.expression.Const,
            stmt_idx: int,
            stmt: ailment.statement.Statement | None,
            block: ailment.Block | None,
        ):
            assert block is not None
            if isinstance(expr.value, int) and "ins_addr" in expr.tags:
                data_refs[block.addr].append(
                    DataRefDesc(expr.value, 1, block.addr, stmt_idx, expr.tags["ins_addr"], MemoryDataSort.Unknown)
                )
            if "deref_src_addr" in expr.tags:
                data_refs[block.addr].append(
                    DataRefDesc(
                        expr.tags["deref_src_addr"],
                        expr.size,
                        block.addr,
                        stmt_idx,
                        expr.tags["ins_addr"],
                        MemoryDataSort.Unknown,
                    )
                )
            return expr

        def handle_Load(
            expr_idx: int,
            expr: ailment.expression.Load,
            stmt_idx: int,
            stmt: ailment.statement.Statement | None,
            block: ailment.Block | None,
        ):
            assert block is not None
            if isinstance(expr.addr, ailment.expression.Const):
                addr = expr.addr
                if isinstance(addr.value, int) and "ins_addr" in addr.tags:
                    data_refs[block.addr].append(
                        DataRefDesc(
                            addr.value,
                            expr.size,
                            block.addr,
                            stmt_idx,
                            addr.tags["ins_addr"],
                            MemoryDataSort.Integer if expr.size == 4 else MemoryDataSort.Unknown,
                        )
                    )
                if "deref_src_addr" in addr.tags:
                    data_refs[block.addr].append(
                        DataRefDesc(
                            addr.tags["deref_src_addr"],
                            expr.size,
                            block.addr,
                            stmt_idx,
                            addr.tags["ins_addr"],
                            MemoryDataSort.Integer if expr.size == 4 else MemoryDataSort.Unknown,
                        )
                    )
                return expr

            return ailment.AILBlockRewriter._handle_Load(walker, expr_idx, expr, stmt_idx, stmt, block)

        def handle_Store(stmt_idx: int, stmt: ailment.statement.Store, block: ailment.Block | None):
            assert block is not None
            if isinstance(stmt.addr, ailment.expression.Const):
                addr = stmt.addr
                if isinstance(addr.value, int) and "ins_addr" in addr.tags:
                    data_refs[block.addr].append(
                        DataRefDesc(
                            addr.value,
                            stmt.size,
                            block.addr,
                            stmt_idx,
                            addr.tags["ins_addr"],
                            MemoryDataSort.Integer if stmt.size == 4 else MemoryDataSort.Unknown,
                        )
                    )
                if "deref_src_addr" in addr.tags:
                    data_refs[block.addr].append(
                        DataRefDesc(
                            addr.tags["deref_src_addr"],
                            stmt.size,
                            block.addr,
                            stmt_idx,
                            addr.tags["ins_addr"],
                            MemoryDataSort.Integer if stmt.size == 4 else MemoryDataSort.Unknown,
                        )
                    )
                return stmt

            return ailment.AILBlockRewriter._handle_Store(walker, stmt_idx, stmt, block)

        walker.stmt_handlers[ailment.statement.Store] = handle_Store
        walker.expr_handlers[ailment.expression.Load] = handle_Load
        walker.expr_handlers[ailment.expression.Const] = handle_Const
        AILGraphWalker(ail_graph, walker.walk).walk()
        return data_refs

    def _next_atom(self) -> int:
        return self._ail_manager.next_atom()

    def parse_variable_addr(self, addr: ailment.Expr.Expression) -> tuple[Any, Any]:
        if isinstance(addr, ailment.Expr.Const):
            return addr, 0
        if isinstance(addr, ailment.Expr.BinaryOp) and addr.op == "Add":
            op0, op1 = addr.operands
            if (
                isinstance(op0, ailment.Expr.Const)
                and self.project.loader.find_object_containing(op0.value_int) is not None
            ):
                return op0, op1
            if (
                isinstance(op1, ailment.Expr.Const)
                and self.project.loader.find_object_containing(op1.value_int) is not None
            ):
                return op1, op0
            return op0, op1  # best-effort guess
        return None, None

    def new_block_addr(self) -> int:
        """
        Return a block address that does not conflict with any existing blocks.

        :return:    The block address.
        """
        if self._new_block_addrs:
            new_addr = max(self._new_block_addrs) + 1
        else:
            new_addr = max(self.function.block_addrs_set) + 2048
        self._new_block_addrs.add(new_addr)
        return new_addr

    @staticmethod
    @timethis
    def remove_empty_nodes(graph: networkx.DiGraph) -> networkx.DiGraph:
        def handle_node(node: ailment.Block):
            if not node.statements:
                preds = [pred for pred in graph.predecessors(node) if pred is not node]
                succs = [succ for succ in graph.successors(node) if succ is not node]
                if len(preds) == 1 and len(succs) == 1:
                    pred = preds[0]
                    succ = succs[0]
                    value_updated = False
                    # update the last statement of pred
                    if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                        new_stmt = update_conditional_jump_target(pred.statements[-1], node.addr, succ.addr)
                        if new_stmt is not None:
                            pred.statements[-1] = new_stmt
                            value_updated = True

                    if value_updated:
                        graph.add_edge(pred, succ)
                        raise RemoveNodeNotice
                elif len(preds) >= 1 and len(succs) == 1:
                    succ = succs[0]
                    branch_updates = 0
                    for pred in preds:
                        # test how many last statements of pred can potentially be updated
                        if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                            last_stmt = pred.statements[-1]
                            if (
                                isinstance(last_stmt.true_target, ailment.Expr.Const)
                                and last_stmt.true_target.value == node.addr
                            ):
                                branch_updates += 1
                            if (
                                isinstance(last_stmt.false_target, ailment.Expr.Const)
                                and last_stmt.false_target.value == node.addr
                            ):
                                branch_updates += 1

                    if branch_updates == len(preds):
                        # actually do the update
                        for pred in preds:
                            graph.add_edge(pred, succ)
                            if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                                new_stmt = update_conditional_jump_target(pred.statements[-1], node.addr, succ.addr)
                                if new_stmt is not None:
                                    pred.statements[-1] = new_stmt
                        raise RemoveNodeNotice
                elif not preds or not succs:
                    raise RemoveNodeNotice

        AILGraphWalker(graph, handle_node, replace_nodes=True).walk()
        return graph

    def _find_regs_compared_against_sp(self, func_graph):
        # TODO: Implement this function for architectures beyond amd64
        extra_regs = set()
        if self.project.arch.name == "AMD64":
            for node in func_graph.nodes:
                block = self.project.factory.block(node.addr, size=node.size).capstone
                for insn in block.insns:
                    if insn.mnemonic == "cmp":
                        capstone_reg_offset = None
                        if (
                            insn.operands[0].type == capstone.x86.X86_OP_REG
                            and insn.operands[0].reg == capstone.x86.X86_REG_RSP
                            and insn.operands[1].type == capstone.x86.X86_OP_REG
                        ):
                            capstone_reg_offset = insn.operands[1].reg
                        elif (
                            insn.operands[1].type == capstone.x86.X86_OP_REG
                            and insn.operands[1].reg == capstone.x86.X86_REG_RSP
                            and insn.operands[0].type == capstone.x86.X86_OP_REG
                        ):
                            capstone_reg_offset = insn.operands[0].reg

                        if capstone_reg_offset is not None:
                            reg_name = insn.reg_name(capstone_reg_offset)
                            extra_regs.add(self.project.arch.registers[reg_name][0])

        return extra_regs

    def _find_regs_saving_sp(self, func_graph):
        # Functions with a dynamic stack allocation (VLA / alloca) save the stack pointer into a
        # callee-saved register on entry (``mov reg, rsp``) and restore it on exit (``mov rsp, reg``).
        # Unless that register is tracked, the tracker cannot resolve sp after the restore and reports
        # the whole function as inconsistent, leaking raw sp virtual variables into the output. Track
        # any register that both receives a copy of sp and is later used to restore it.
        # TODO: Implement this function for architectures beyond amd64
        if self.project.arch.name != "AMD64":
            return set()

        saved_to = set()
        restored_from = set()
        for node in func_graph.nodes:
            block = self.project.factory.block(node.addr, size=node.size).capstone
            for insn in block.insns:
                if insn.mnemonic != "mov" or len(insn.operands) != 2:
                    continue
                dst, src = insn.operands
                if dst.type != capstone.x86.X86_OP_REG or src.type != capstone.x86.X86_OP_REG:
                    continue
                if src.reg == capstone.x86.X86_REG_RSP and dst.reg != capstone.x86.X86_REG_RBP:
                    saved_to.add(insn.reg_name(dst.reg))
                elif dst.reg == capstone.x86.X86_REG_RSP:
                    restored_from.add(insn.reg_name(src.reg))

        return {
            self.project.arch.registers[reg_name][0]
            for reg_name in saved_to & restored_from
            if reg_name in self.project.arch.registers
        }

    def _rewrite_rust_probestack_call(self, ail_graph):
        for node in ail_graph:
            if not node.statements or ail_graph.out_degree[node] != 1:
                continue
            last_stmt = node.statements[-1]
            if (
                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
                and isinstance(last_stmt.expr.target, ailment.Expr.Const)
            ):
                func = (
                    self.project.kb.functions.get_by_addr(last_stmt.expr.target.value)
                    if self.project.kb.functions.contains_addr(last_stmt.expr.target.value)
                    else None
                )
                if func is not None and func.info.get("is_rust_probestack", False) is True:
                    # get rid of this call
                    node.statements = node.statements[:-1]
                    if self.project.arch.call_pushes_ret and node.statements:
                        last_stmt = node.statements[-1]
                        succ = next(iter(ail_graph.successors(node)))
                        if (
                            isinstance(last_stmt, ailment.Stmt.Store)
                            and isinstance(last_stmt.addr, ailment.Expr.StackBaseOffset)
                            and isinstance(last_stmt.addr.offset, int)
                            and last_stmt.addr.offset < 0
                            and isinstance(last_stmt.data, ailment.Expr.Const)
                            and last_stmt.data.value == succ.addr
                        ) or (
                            isinstance(last_stmt, ailment.Stmt.Assignment)
                            and isinstance(last_stmt.dst, ailment.Expr.VirtualVariable)
                            and last_stmt.dst.was_stack
                            and last_stmt.dst.stack_offset < 0
                            and isinstance(last_stmt.src, ailment.Expr.Const)
                            and last_stmt.src.value == succ.addr
                        ):
                            # remove the statement that pushes the return address
                            node.statements = node.statements[:-1]
                    break
        return ail_graph

    def _rewrite_windows_chkstk_call(self, ail_graph) -> networkx.DiGraph:
        if not (self.project.simos is not None and self.project.simos.name == "Win32"):
            return ail_graph

        for node in ail_graph:
            if not node.statements or ail_graph.out_degree[node] != 1:
                continue
            last_stmt = node.statements[-1]
            if (
                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
                and isinstance(last_stmt.expr.target, ailment.Expr.Const)
            ):
                func = (
                    self.project.kb.functions.get_by_addr(last_stmt.expr.target.value)
                    if self.project.kb.functions.contains_addr(last_stmt.expr.target.value)
                    else None
                )
                if func is not None and is_stack_probe(func):
                    # get rid of this call
                    self._remove_trailing_call(ail_graph, node)
                    break
        return ail_graph

    def _remove_trailing_call(self, ail_graph: networkx.DiGraph, node: ailment.Block) -> None:
        """
        Remove the call statement at the end of a block, together with the push of its return address.
        """
        node.statements = node.statements[:-1]
        if self.project.arch.call_pushes_ret and node.statements:
            last_stmt = node.statements[-1]
            succ = next(iter(ail_graph.successors(node)))
            if (
                isinstance(last_stmt, ailment.Stmt.Store)
                and isinstance(last_stmt.addr, ailment.Expr.StackBaseOffset)
                and isinstance(last_stmt.addr.offset, int)
                and last_stmt.addr.offset < 0
                and isinstance(last_stmt.data, ailment.Expr.Const)
                and last_stmt.data.value == succ.addr
            ) or (
                isinstance(last_stmt, ailment.Stmt.Assignment)
                and isinstance(last_stmt.dst, ailment.Expr.VirtualVariable)
                and last_stmt.dst.was_stack
                and last_stmt.dst.stack_offset < 0
                and isinstance(last_stmt.src, ailment.Expr.Const)
                and last_stmt.src.value == succ.addr
            ):
                # remove the statement that pushes the return address
                node.statements = node.statements[:-1]

    def _guard_check_icall_slots(self) -> set[int]:
        """
        Addresses of the Windows Control-Flow-Guard check-function pointers (e.g., __guard_check_icall_fptr).
        """
        if self.project.arch.name not in {"AMD64", "X86"}:
            return set()
        obj = self.project.loader.find_object_containing(self.function.addr)
        load_config = getattr(obj, "load_config", None)
        if not load_config:
            return set()
        return {
            v
            for k in ("GuardCFCheckFunctionPointer", "GuardXFGCheckFunctionPointer")
            if (v := load_config.get(k, None))
        }

    def _remove_guard_check_icall_calls(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Remove Windows Control-Flow-Guard check calls, together with their argument.

        The check validates the target of the indirect call that follows it and either returns or terminates the
        process, so it has no effect on the decompiled code. The check pointer statically points to a `ret` stub that
        the linker may share with unrelated empty functions, so _fix_special_call_calling_conventions identifies the
        checks by the pointer they go through instead of by their callee.
        """
        if not self._guard_check_icall_ins_addrs:
            return ail_graph

        for node in ail_graph:
            if not node.statements or ail_graph.out_degree[node] != 1:
                continue
            last_stmt = node.statements[-1]
            if (
                isinstance(last_stmt, ailment.Stmt.SideEffectStatement)
                and isinstance(last_stmt.expr, ailment.Expr.Call)
                and last_stmt.tags.get("ins_addr", None) in self._guard_check_icall_ins_addrs
            ):
                self._remove_trailing_call(ail_graph, node)

        return ail_graph

    def _is_call_through_pointer_slot(self, node: ailment.Block, call_ins_addr: int, slots: set[int]) -> bool:
        """
        Check if the call instruction at `call_ins_addr` is `call [slot]`, or `call reg` where reg was last loaded
        with `mov reg, [slot]` in the same block.
        """

        assert node.addr is not None and node.original_size is not None
        try:
            insns = self.project.factory.block(node.addr, size=node.original_size).capstone.insns
        except SimTranslationError:
            return False
        idx = next((i for i, insn in enumerate(insns) if insn.address == call_ins_addr), None)
        if idx is None or insns[idx].mnemonic != "call":
            return False

        def mem_operand_addr(insn, op) -> int | None:
            if op.type != capstone.x86.X86_OP_MEM or op.mem.index != 0 or op.mem.segment != 0:
                return None
            if op.mem.base == capstone.x86.X86_REG_RIP:
                return insn.address + insn.size + op.mem.disp
            if op.mem.base == 0:
                return op.mem.disp & ((1 << self.project.arch.bits) - 1)
            return None

        call_insn = insns[idx]
        op = call_insn.operands[0]
        if op.type == capstone.x86.X86_OP_MEM:
            return mem_operand_addr(call_insn, op) in slots
        if op.type != capstone.x86.X86_OP_REG:
            return False
        target_reg = op.reg
        for insn in reversed(insns[:idx]):
            _, regs_written = insn.insn.regs_access()
            if target_reg not in regs_written:
                continue
            return (
                insn.mnemonic == "mov"
                and len(insn.operands) == 2
                and insn.operands[0].type == capstone.x86.X86_OP_REG
                and insn.operands[0].reg == target_reg
                and mem_operand_addr(insn, insn.operands[1]) in slots
            )
        return False

    def _rewrite_alloca(self, ail_graph):
        # pylint:disable=too-many-boolean-expressions
        alloca_node = None
        sp_equal_to = None

        for node in ail_graph:
            if ail_graph.in_degree[node] == 2 and ail_graph.out_degree[node] == 2:
                succs = ail_graph.successors(node)
                if node in succs and len(node.statements) >= 6:
                    # self loop!
                    stmt0 = node.statements[1]  # skip the LABEL statement
                    stmt1 = node.statements[2]
                    last_stmt = node.statements[-1]
                    if (
                        (
                            isinstance(stmt0, ailment.Stmt.Assignment)
                            and isinstance(stmt0.dst, ailment.Expr.Register)
                            and isinstance(stmt0.src, ailment.Expr.StackBaseOffset)
                            and stmt0.src.offset == -0x1000
                        )
                        and (
                            isinstance(stmt1, ailment.Stmt.Store)
                            and isinstance(stmt1.addr, ailment.Expr.StackBaseOffset)
                            and stmt1.addr.offset == -0x1000
                            and isinstance(stmt1.data, ailment.Expr.Load)
                            and isinstance(stmt1.data.addr, ailment.Expr.StackBaseOffset)
                            and stmt1.data.addr.offset == -0x1000
                        )
                        and (
                            isinstance(last_stmt, ailment.Stmt.ConditionalJump)
                            and isinstance(last_stmt.condition, ailment.Expr.BinaryOp)
                            and last_stmt.condition.op == "CmpEQ"
                            and isinstance(last_stmt.condition.operands[0], ailment.Expr.StackBaseOffset)
                            and last_stmt.condition.operands[0].offset == -0x1000
                            and isinstance(last_stmt.condition.operands[1], ailment.Expr.Register)
                            and isinstance(last_stmt.false_target, ailment.Expr.Const)
                            and last_stmt.false_target.value == node.addr
                        )
                    ):
                        # found it!
                        assert self.project.arch.sp_offset is not None
                        alloca_node = node
                        sp_equal_to = ailment.Expr.BinaryOp(
                            self._ail_manager.next_atom(),
                            "Sub",
                            [
                                ailment.Expr.Register(
                                    self._ail_manager.next_atom(),
                                    self.project.arch.sp_offset,
                                    self.project.arch.bits,
                                ),
                                last_stmt.condition.operands[1],
                            ],
                            False,
                        )
                        break

        if alloca_node is not None and sp_equal_to is not None:
            stmt0 = alloca_node.statements[1]
            statements: list[ailment.Statement] = [
                ailment.Stmt.SideEffectStatement(
                    stmt0.idx,
                    ailment.Expr.Call(stmt0.idx, "alloca", args=[sp_equal_to], **stmt0.tags),
                    **stmt0.tags,
                )
            ]
            new_node = ailment.Block(alloca_node.addr, alloca_node.original_size, statements=statements)
            # replace the node
            preds = [pred for pred in ail_graph.predecessors(alloca_node) if pred is not alloca_node]
            succs = [succ for succ in ail_graph.successors(alloca_node) if succ is not alloca_node]
            ail_graph.remove_node(alloca_node)
            for pred in preds:
                ail_graph.add_edge(pred, new_node)
            for succ in succs:
                ail_graph.add_edge(new_node, succ)

    #
    # Variable-length array (VLA) recovery
    #

    @staticmethod
    def _vla_is_noop_touch(stmt) -> bool:
        # a stack-probe page touch writes back exactly the byte it read: STORE(a, LOAD(a')) with a ~ a'
        return (
            isinstance(stmt, ailment.Stmt.Store)
            and isinstance(stmt.data, ailment.Expr.Load)
            and stmt.addr.likes(stmt.data.addr)
        )

    @staticmethod
    def _vla_is_stack_ref(expr) -> bool:
        # ``&stack_slot`` (post variable-recovery) or a raw StackBaseOffset
        if isinstance(expr, ailment.Expr.StackBaseOffset):
            return True
        return (
            isinstance(expr, ailment.Expr.UnaryOp)
            and expr.op == "Reference"
            and isinstance(expr.operand, ailment.Expr.VirtualVariable)
            and expr.operand.was_stack
        )

    @staticmethod
    def _vla_find_size_source(expr, defs):
        # walk a rounded allocation-size expression back to the innermost memory Load — the source
        # dimension (e.g. the ``e->bs`` field load feeding ``((bs + 15) >> 4) * 16``). Returns a tuple of
        # (the id of the virtual variable whose definition yields that Load, the Load itself). AIL
        # expressions are re-wrapped by intermediate passes, so we track the owning varid during the walk
        # rather than matching the Load object by identity afterwards.
        seen = set()
        # (sub-expression, id of the vvar it was reached through)
        stack: list[tuple[Any, int | None]] = [(expr, None)]
        while stack:
            e, owner = stack.pop()
            if isinstance(e, ailment.Expr.Load):
                return owner, e
            if isinstance(e, ailment.Expr.VirtualVariable):
                if e.varid in defs and e.varid not in seen:
                    seen.add(e.varid)
                    stack.append((defs[e.varid], e.varid))
            elif isinstance(e, (ailment.Expr.Convert, ailment.Expr.UnaryOp)):
                stack.append((e.operand, owner))
            elif isinstance(e, ailment.Expr.BinaryOp):
                for operand in e.operands:
                    stack.append((operand, owner))
        return None, None

    def _is_sp_vvar(self, vv) -> TypeGuard[ailment.Expr.VirtualVariable]:
        return (
            isinstance(vv, ailment.Expr.VirtualVariable) and vv.was_reg and vv.reg_offset == self.project.arch.sp_offset
        )

    def _excise_vla(self, ail_graph) -> None:
        """
        Detect GCC's inline stack-probe alloca idiom and excise the probe machinery.

        GCC lowers ``uint8_t blk[e->bs];`` to: align rsp (``and rsp, ~0xfff``), a page-touch probe loop,
        and a remainder ``sub rsp, round16(bs)`` — the resulting stack-pointer value is the buffer. angr
        would otherwise leak that value as raw stack-pointer virtual variables (``vvar_*{r48}``) and render
        the page probe as ``*(p) = *(p)`` no-ops.

        This runs at ``_rewrite_alloca`` time (before SSA-level-1 / variable recovery), while the idiom is
        still in its clean, un-simplified form: the probe self-loop still carries its page touch and the
        buffer base is a plain ``StackBaseOffset - <size>`` subtraction. We remove the probe loop and every
        no-op touch, and record the buffer virtual-variable ids and the size value's id for ``_bind_vla`` to
        turn into a named variable-length array once variable recovery has run.
        """
        if self.project.arch.name != "AMD64":
            return

        # 1. locate the probe self-loop: a self-edge block whose body contains a no-op page touch
        probe_node = None
        for node in ail_graph:
            if node in ail_graph.successors(node) and any(self._vla_is_noop_touch(s) for s in node.statements):
                probe_node = node
                break
        if probe_node is None:
            return

        # 2. collect every register-SSA definition, then find the alloca base: an SP-category vvar
        #    defined as ``<stack ref> - <non-constant>`` (the aligned buffer pointer)
        defs = {
            stmt.dst.varid: stmt.src
            for node in ail_graph
            for stmt in node.statements
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.dst, ailment.Expr.VirtualVariable)
        }
        base_varid = None
        size_load = None
        for node in ail_graph:
            for stmt in node.statements:
                if (
                    isinstance(stmt, ailment.Stmt.Assignment)
                    and self._is_sp_vvar(stmt.dst)
                    and isinstance(stmt.src, ailment.Expr.BinaryOp)
                    and stmt.src.op == "Sub"
                    and self._vla_is_stack_ref(stmt.src.operands[0])
                    and not isinstance(stmt.src.operands[1], ailment.Expr.Const)
                ):
                    base_varid = stmt.dst.varid
                    _, size_load = self._vla_find_size_source(stmt.src.operands[1], defs)
                    break
            if base_varid is not None:
                break
        if base_varid is None or size_load is None:
            return

        # 3. grow the buffer-pointer set: the base plus any SP vvar defined as ``buffer ± const``
        buffer_ids = {base_varid}
        changed = True
        while changed:
            changed = False
            for node in ail_graph:
                for stmt in node.statements:
                    if not (
                        isinstance(stmt, ailment.Stmt.Assignment)
                        and self._is_sp_vvar(stmt.dst)
                        and stmt.dst.varid not in buffer_ids
                    ):
                        continue
                    src = stmt.src
                    ref = None
                    if isinstance(src, ailment.Expr.VirtualVariable):
                        ref = src.varid
                    elif (
                        isinstance(src, ailment.Expr.BinaryOp)
                        and src.op in ("Add", "Sub")
                        and isinstance(src.operands[0], ailment.Expr.VirtualVariable)
                        and isinstance(src.operands[1], ailment.Expr.Const)
                    ):
                        ref = src.operands[0].varid
                    if ref in buffer_ids:
                        buffer_ids.add(stmt.dst.varid)
                        changed = True

        # 4. remove every no-op page touch (the probe loop's and the remainder's)
        for node in ail_graph:
            stmts = [s for s in node.statements if not self._vla_is_noop_touch(s)]
            if len(stmts) != len(node.statements):
                node.statements = stmts

        # 5. remove the (now no-op) probe self-loop: drop its self-edge, empty it, and let
        #    remove_empty_nodes splice it out and repair the guard's conditional jump
        probe_node.statements = []
        if ail_graph.has_edge(probe_node, probe_node):
            ail_graph.remove_edge(probe_node, probe_node)
        self.remove_empty_nodes(ail_graph)

        # splicing the loop out collapses the entry guard into ``if (c) goto X else goto X``; turn any such
        # redundant conditional jump into a plain goto so structuring does not choke on it
        for node in ail_graph:
            if node.statements and isinstance(node.statements[-1], ailment.Stmt.ConditionalJump):
                cj = node.statements[-1]
                if (
                    isinstance(cj.true_target, ailment.Expr.Const)
                    and isinstance(cj.false_target, ailment.Expr.Const)
                    and cj.true_target.value == cj.false_target.value
                ):
                    node.statements[-1] = ailment.Stmt.Jump(
                        cj.idx, cj.true_target, target_idx=cj.true_target_idx, **cj.tags
                    )

        # record for _bind_vla (post variable-recovery). The size Load is stored as-is: codegen resolves its
        # inner pointer through the varid-keyed variable map, so the snapshot renders correctly (e.g. e->bs)
        # regardless of the intervening simplifications.
        self._vla_allocas.append((frozenset(buffer_ids), size_load))

    def _bind_vla(self, ail_graph) -> None:
        """
        Turn each excised alloca (recorded by :meth:`_excise_vla`) into a named variable-length array.

        Runs after variable recovery. For every recorded buffer, mint one array variable, delete the
        leftover buffer-pointer address arithmetic, map every surviving use of the buffer virtual variables
        to it, and attach its runtime dimension (the recorded size ``Load``, e.g. ``e->bs``) so codegen
        renders ``uint8_t <name>[e->bs]``.
        """
        if not self._vla_allocas:
            return

        varman = self.kb.dec_variables[self.function.addr]
        reg_base = 0x100000

        for buffer_ids, size_load in self._vla_allocas:
            base_varid = min(buffer_ids)
            # leave the buffer unnamed so it is auto-named like any other local (the binary carries no name
            # for a stack VLA); the ident stays ``vvar_<int>`` so the naming pass can parse it below
            buf = SimRegisterVariable(
                reg_base + base_varid, self.project.arch.bytes, ident=f"vvar_{reg_base + base_varid}"
            )
            varman.add_variable("register", reg_base + base_varid, buf)
            varman.set_unified_variable(buf, buf)
            varman.set_variable_type(
                buf,
                SimTypeArray(SimTypeNum(8, signed=False), length=None).with_arch(self.project.arch),
                mark_manual=True,
            )
            varman.array_length_exprs[buf] = size_load

            # delete the leftover buffer-pointer address arithmetic (buf = <align>; buf -= 16; ...)
            for node in ail_graph:
                stmts = [
                    s
                    for s in node.statements
                    if not (
                        isinstance(s, ailment.Stmt.Assignment)
                        and isinstance(s.dst, ailment.Expr.VirtualVariable)
                        and s.dst.varid in buffer_ids
                    )
                ]
                if len(stmts) != len(node.statements):
                    node.statements = stmts

            # map every surviving buffer-vvar use to the array variable so codegen renders it as the array
            binder = _VLABufferBinder(buffer_ids, buf, self.variable_map)
            for node in ail_graph:
                binder.walk(node)

        # the default-naming pass already ran during variable recovery, before these buffers existed; re-run
        # it (reset=False keeps every existing name) so the new buffers get the next ``v<n>`` default names
        varman.assign_unified_variable_names(
            labels=self.kb.labels,
            arg_names=list(func_proto.arg_names) if (func_proto := self.function.get_prototype(self.flavor)) else None,
            reset=False,
            func_blocks=list(ail_graph),
        )

    def _collect_callsite_prototypes(self) -> dict[int, list[tuple[list[SimType | None], SimType | None]]]:
        if not self._variables_recovered:
            return {}

        variables = self.kb.dec_variables[self.function.addr]
        func_proto_candidates: defaultdict[int, list[tuple[list[SimType | None], SimType | None]]] = defaultdict(list)

        # pylint:disable=unused-argument
        def _handle_Call(
            expr_idx: int,
            expr: ailment.Expr.Call,
            stmt_idx: int,
            stmt: ailment.Stmt.Statement | None,
            block: ailment.Block | None,
        ):
            assert self.arg_vvars is not None

            if (
                isinstance(expr.target, ailment.Expr.Const)
                and expr.tags.get("is_prototype_guessed", True)
                and expr.args is not None
            ):
                # derive the actual prototype
                arg_types = []
                for arg_expr in expr.args:
                    arg_type = None
                    if self.variable_map.variable(arg_expr) is not None:
                        # the type is type(a)
                        t = None
                        if isinstance(arg_expr, ailment.Expr.VirtualVariable):
                            # a function arg
                            for func_arg_vvar, func_arg_simvar in self.arg_vvars.values():
                                if (
                                    arg_expr.likes(func_arg_vvar)
                                    and func_arg_simvar is not None
                                    and func_arg_simvar.ident.startswith("arg_")
                                ):
                                    # FIXME: Parsing arg_idx out of argument ident is hacky
                                    arg_idx = int(func_arg_simvar.ident[4:])
                                    func_proto = self.function.get_prototype(self.flavor)
                                    assert func_proto is not None
                                    if arg_idx < len(func_proto.args):
                                        t = func_proto.args[arg_idx]
                                        break

                        if t is None:
                            # maybe not a function arg
                            v = self.variable_map.variable(arg_expr)
                            if v is not None:
                                t = variables.get_variable_type(v)

                        if t is not None:
                            arg_type = t
                    elif isinstance(arg_expr, ailment.Expr.UnaryOp) and arg_expr.op == "Reference":
                        # &a; the type becomes a pointer to type(a)
                        inner = arg_expr.operand
                        v = self.variable_map.variable(inner)
                        if v is not None:
                            t = variables.get_variable_type(v)
                            if t is not None:
                                arg_type = SimTypePointer(t)

                    arg_types.append(arg_type)

                func_proto_candidates[expr.target.value_int].append((arg_types, None))

        def _visit_ail_node(node: ailment.Block):
            w = AILBlockViewer()
            w.expr_handlers[ailment.Expr.Call] = _handle_Call
            w.walk(node)

        AILGraphWalker(self._ail_graph, _visit_ail_node).walk()

        return dict(func_proto_candidates)

    @staticmethod
    def _flatten_pointer_to_array(ty: SimType) -> SimType:
        """
        Convert a pointer-to-array type (``type[N]*``) into a plain pointer type (``type*``). This normalizes argument
        types observed at call sites so that pointers to arrays of different lengths can be joined together.
        """
        if isinstance(ty, SimTypePointer) and isinstance(ty.pts_to, SimTypeArray):
            return SimTypePointer(ty.pts_to.elem_type)
        return ty

    def constrain_callee_prototypes(self):
        """
        Constrain the types of callee function arguments based on facts that are observed at call sites. Note that this
        function will change the prototypes of (callee) functions in the knowledge base, which means it may affect
        the decompilation output of the current function if it is decompiled again.
        """

        func_proto_candidates = self._collect_callsite_prototypes()

        default_arg_type = SimTypeLongLong if self.project.arch.bits == 64 else SimTypeInt

        for func_addr, protos in func_proto_candidates.items():
            if not self.kb.functions.contains_addr(func_addr):
                continue
            func = self.kb.functions.get_by_addr(func_addr)
            if func.is_prototype_groundtruth_for(self.flavor):
                # already has a "good" prototype; don't overwrite it
                continue
            func_proto = func.get_prototype(self.flavor)

            # TODO: merge the return type
            # ret_types = [proto[1] for proto in protos]
            args_list = [proto[0] for proto in protos]

            # for each argument, we find the most precise type
            arg_count = min(len(args) for args in args_list)
            arg_result = {}

            for arg_i in range(arg_count):  # pylint:disable=consider-using-enumerate
                all_args: list[SimType] = [  # type: ignore
                    args_list[i][arg_i] for i in range(len(args_list)) if args_list[i][arg_i] is not None
                ]
                if not all_args:
                    continue
                # Among the observed argument types, keep the precise (informative) ones and merge them by computing
                # their join on the type lattice. A single precise type joins to itself; multiple precise types are
                # merged into their least general common supertype. We ignore the result when the join degrades to a
                # bottom type, i.e., the observations have no meaningful common supertype.
                precise_types = [
                    self._flatten_pointer_to_array(a).with_arch(self.project.arch)
                    for a in all_args
                    if isinstance(a, (SimTypePointer, SimStruct, SimTypeArray, SimCppClass))
                ]
                if precise_types:
                    joined = precise_types[0]
                    for a in precise_types[1:]:
                        joined = SimpleSolver.join_simtypes(joined, a, self.project.arch)
                    if not isinstance(joined, SimTypeBottom):
                        arg_result[arg_i] = joined

            if arg_result:
                # build a new function prototype
                new_arg_types = []
                func_arg_count = len(func_proto.args) if func_proto is not None and func_proto.args else max(arg_result)
                for i in range(func_arg_count):
                    if i in arg_result:
                        new_arg_types.append(arg_result[i])
                    else:
                        if func_proto is not None:
                            new_arg_types.append(func_proto.args[i])
                        else:
                            new_arg_types.append(default_arg_type())
                new_type = SimTypeFunction(
                    new_arg_types,
                    func_proto.returnty if func_proto is not None else default_arg_type(),
                    label=func_proto.label if func_proto is not None else None,
                    arg_names=func_proto.arg_names if func_proto is not None else None,
                    variadic=func_proto.variadic if func_proto is not None else False,
                ).with_arch(self.project.arch)
                func.set_prototype(self.flavor, new_type, source=PrototypeSource.CALLSITE_DECOMPILER)

    def _compute_reaching_definitions(self, func_args=None) -> SRDAModel:
        # Computing reaching definitions
        # TODO: Refactor this into a method of the upcoming AILFunctionGraph class.
        return SReachingDefinitions(
            self.project,
            subject=self.function,
            func_graph=self._ail_graph,
            func_args=func_args if func_args is not None else self.func_args,
            use_callee_saved_regs_at_return=not self._register_save_areas_removed,
        ).model

    def resolve_peephole_optimizations(self) -> None:
        """Retry resolving peephole-optimization names that were unresolvable at parse time (their defining module
        may have been imported since). Resolved classes move into ``peephole_optimizations``; names that still do not
        resolve stay in ``unresolvable_peephole_optimizations``."""
        if not self.unresolvable_peephole_optimizations:
            return
        assert self.peephole_optimizations is not None
        still_unresolvable = []
        for name in self.unresolvable_peephole_optimizations:
            cls_ = name_to_pass(name)
            if cls_ is None:
                still_unresolvable.append(name)
            else:
                self.peephole_optimizations.append(cls_)
        self.unresolvable_peephole_optimizations = still_unresolvable

    # -----------------------------------------------------------------------------------------------------------------
    # Protobuf serialization. Conventions:
    # - Heavy sub-objects manage their own formats; AIL-typed slots use the typed messages from ail_types.proto.
    # - Runtime back-references (project / kb / function / _cfg / _cache / typehoon / _spt) are not
    #   serialized; they are reattached at parse time from the caller's kwargs.
    # - parse_from_cmessage uses __new__ to bypass __init__, which would run the full decompilation pipeline.
    # -----------------------------------------------------------------------------------------------------------------

    @classmethod
    def _get_cmsg(cls):
        return clinic_pb2.Clinic()  # type: ignore  # pylint:disable=no-member

    def serialize_to_cmessage(self):
        msg = clinic_pb2.Clinic()  # type: ignore  # pylint:disable=no-member

        # Function and arch hints.
        if self.function is not None and self.function.addr is not None:
            msg.function_addr = self.function.addr
        if self.flavor is not None:
            msg.flavor = self.flavor

        # AIL-typed slots consumed by the decompiler's cache-reuse path and by post-decompilation consumers. The
        # internal AIL graphs (_ail_graph, _init_ail_graph) and the remaining regenerable/runtime state are not
        # serialized. unoptimized_graph is only serialized on request (Decompiler(save_unoptimized_graph=True)).
        # All graphs share one block pool: most of their blocks are byte-identical and get stored once.
        block_pool = BlockPool()
        if self.cc_graph is not None:
            msg.cc_graph.CopyFrom(pack_graph(self.cc_graph, pool=block_pool))
        if self.graph is not None:
            msg.graph.CopyFrom(pack_graph(self.graph, pool=block_pool))
        if self._save_unoptimized_graph and self.unoptimized_graph is not None:
            msg.unoptimized_graph.CopyFrom(pack_graph(self.unoptimized_graph, pool=block_pool))
        msg.block_pool.extend(block_pool.payloads)
        if self.arg_vvars is not None:
            msg.arg_vvars.CopyFrom(pack_arg_vvars(self.arg_vvars))

        # Already-Serializable sub-objects.
        if self.arg_list is not None:
            for sv in self.arg_list:
                msg.arg_list.add().payload = simvar_to_bytes_polymorphic(sv)
        for sv in self.externs:
            msg.externs.add().payload = simvar_to_bytes_polymorphic(sv)

        # CLEAN collections.
        if self.vvar_to_vvar is not None:
            for k, v in self.vvar_to_vvar.items():
                msg.vvar_to_vvar[k] = v
        msg.secondary_stackvars.extend(sorted(self.secondary_stackvars))
        if self._removed_vvar_ids is not None:
            msg._removed_vvar_ids_set = True
            msg.removed_vvar_ids.extend(sorted(self._removed_vvar_ids))
        msg._preserve_vvar_ids.extend(sorted(self._preserve_vvar_ids))
        for k, v in self._inlined_counts.items():
            msg._inlined_counts[k] = v
        msg._inlining_parents.extend(sorted(self._inlining_parents))
        if self._must_struct is not None:
            msg._must_struct_set = True
            msg._must_struct.extend(sorted(self._must_struct))
        if self._desired_variables is not None:
            msg._desired_variables_set = True
            msg._desired_variables.extend(sorted(self._desired_variables))
        for off, item in self.stack_items.items():
            msg.stack_items[off].offset = item.offset
            msg.stack_items[off].size = item.size
            msg.stack_items[off].name = item.name
            msg.stack_items[off].item_type = item.item_type.value
        for src, dst in self.edges_to_remove:
            pair = msg.edges_to_remove.add()
            pair.src.addr = src[0]
            if src[1] is not None:
                pair.src.idx = src[1]
            pair.dst.addr = dst[0]
            if dst[1] is not None:
                pair.dst.idx = dst[1]
        msg.copied_var_ids.extend(sorted(self.copied_var_ids))
        msg._new_block_addrs.extend(sorted(self._new_block_addrs))
        if self.entry_node_addr is not None:
            msg.entry_node_addr.addr = self.entry_node_addr[0]
            if self.entry_node_addr[1] is not None:
                msg.entry_node_addr.idx = self.entry_node_addr[1]

        # CLEAN scalars.
        msg.vvar_id_start = self.vvar_id_start
        msg._max_stack_depth = self._max_stack_depth
        msg._sp_shift = self._sp_shift
        msg._max_type_constraints = self._max_type_constraints
        msg._type_constraint_set_degradation_threshold = self._type_constraint_set_degradation_threshold
        msg._fold_callexprs_into_conditions = self._fold_callexprs_into_conditions
        msg._fold_expressions = self._fold_expressions
        msg._insert_labels = self._insert_labels
        msg._remove_dead_memdefs = self._remove_dead_memdefs
        msg._exception_edges = self._exception_edges
        msg._sp_tracker_track_memory = self._sp_tracker_track_memory
        msg._reset_variable_names = self._reset_variable_names
        msg._rewrite_ites_to_diamonds = self._rewrite_ites_to_diamonds
        msg._flatten_args = self._flatten_args
        msg._semvar_naming = self._semvar_naming
        msg._force_loop_single_exit = self._force_loop_single_exit
        msg._refine_loops_with_single_successor = self._refine_loops_with_single_successor
        msg._register_save_areas_removed = self._register_save_areas_removed
        msg._rewrite_ites_to_diamond_max_cases = self._rewrite_ites_to_diamond_max_cases
        msg._expose_loop_head_backedges = self._expose_loop_head_backedges
        msg._force_single_loop_entry = self._force_single_loop_entry
        msg._constrain_callee_prototypes = self._constrain_callee_prototypes
        msg._upgrade_hidden_ptrarg_to_retval = self._upgrade_hidden_ptrarg_to_retval
        msg._save_unoptimized_graph = self._save_unoptimized_graph

        msg._mode = self._mode.value
        msg._start_stage = self._start_stage.value
        msg._end_stage = self._end_stage.value
        msg._skip_stages.extend(s.value for s in self._skip_stages)

        # Pass class refs. peephole_optimizations=None means "use the default peephole set". Names that are still
        # unresolvable are re-serialized as-is so they are not lost across round-trips.
        msg.peephole_optimizations_use_default = self.peephole_optimizations is None
        if self.peephole_optimizations is not None:
            msg.peephole_optimizations.extend(pass_to_name(cls_) for cls_ in self.peephole_optimizations)
            msg.peephole_optimizations.extend(self.unresolvable_peephole_optimizations)
        if self._typehoon_cls is not None:
            # _typehoon_cls is the Typehoon class itself (not a registered pass); store its fully-qualified name
            msg._typehoon_cls = (
                f"{self._typehoon_cls.__module__}.{self._typehoon_cls.__qualname__}"
                if self._typehoon_cls.__module__ != "builtins"
                else ""
            )

        return msg

    @classmethod
    def parse_from_cmessage(
        cls,
        cmsg,
        *,
        project=None,
        kb=None,
        function=None,
        cfg=None,
        **kwargs,
    ):
        """Bypasses :meth:`Clinic.__init__` (which runs the analysis) and reconstructs the instance directly. Runtime
        back-references — project / kb / function / _cfg — come from kwargs.

        Only the state consumed by the decompiler's cache-reuse path and by post-decompilation consumers
        (cc_graph, graph, optionally unoptimized_graph) is serialized; regenerable and runtime-only state is
        restored to its default here. If ``function`` is None and ``kb`` is provided, the function is resolved by
        address from the cmessage."""
        msg = cmsg
        clinic = cls.__new__(cls)

        # Resolve function from address if not provided.
        if function is None and kb is not None and msg.HasField("function_addr"):
            function = kb.functions.function(msg.function_addr)

        # Initialize back-references and Analysis-base state. We bypass Analysis.__init__ so set the bare minimum.
        clinic.project = project
        clinic.kb = kb
        clinic.function = function
        clinic._cache = None
        clinic._ail_manager = None
        clinic._spt = None
        clinic.typehoon = None
        clinic._optimization_passes = []
        clinic.optimization_scratch = {}
        clinic.go_sigs_version = None
        clinic.go_sigs_deps = {}
        clinic.go_sigs_updated = False
        clinic.go_sigs_stale = False
        # the pattern selection is an input to the optimization passes, which a deserialized clinic never re-runs
        clinic._known_patterns = None
        clinic._recognize_known_patterns = True

        # AIL-typed slots consumed by the cache-reuse path and by post-decompilation consumers.
        clinic.cc_graph = parse_graph(msg.cc_graph, msg.block_pool) if msg.HasField("cc_graph") else None
        clinic.graph = parse_graph(msg.graph, msg.block_pool) if msg.HasField("graph") else None
        clinic.unoptimized_graph = (
            parse_graph(msg.unoptimized_graph, msg.block_pool) if msg.HasField("unoptimized_graph") else None
        )
        clinic.arg_vvars = parse_arg_vvars(msg.arg_vvars) if msg.HasField("arg_vvars") else None

        # Regenerable/runtime state that is not serialized; restored to its default.
        clinic._ail_graph = None
        clinic._init_ail_graph = None
        clinic._init_arg_vvars = None
        clinic._type_hints = []
        clinic._blocks_by_addr_and_size = None
        clinic.func_args = None
        clinic.func_ret_var = None
        clinic.data_refs = {}
        clinic.stack_items = {
            off: StackItem(item.offset, item.size, item.name, StackItemType(item.item_type))
            for off, item in msg.stack_items.items()
        }
        clinic._inline_functions = set()
        clinic.notes = {}
        clinic._func_graph = None
        clinic.reaching_definitions = None

        # Already-Serializable sub-objects.
        clinic.arg_list = [simvar_from_bytes_polymorphic(e.payload) for e in msg.arg_list] if msg.arg_list else None
        clinic.externs = {simvar_from_bytes_polymorphic(e.payload) for e in msg.externs}

        # cfg back-reference; decompilation variables live on kb.dec_variables, not on the clinic.
        clinic._variables_recovered = False
        clinic._cfg = cfg

        # Flavor.
        clinic.flavor = msg.flavor if msg.HasField("flavor") else Flavors.DEFAULT_FLAVOR

        # CLEAN collections.
        clinic.vvar_to_vvar = dict(msg.vvar_to_vvar) if msg.vvar_to_vvar else None
        clinic.secondary_stackvars = set(msg.secondary_stackvars)
        clinic._stackarg_offset_manager = StackArgOffsetManager(project.arch.bits if project is not None else 64)
        clinic._removed_vvar_ids = set(msg.removed_vvar_ids) if msg._removed_vvar_ids_set else None
        clinic._preserve_vvar_ids = set(msg._preserve_vvar_ids)
        clinic._inlined_counts = dict(msg._inlined_counts)
        clinic._inlining_parents = set(msg._inlining_parents)
        clinic._must_struct = set(msg._must_struct) if msg._must_struct_set else None
        clinic._desired_variables = set(msg._desired_variables) if msg._desired_variables_set else None
        clinic.edges_to_remove = [
            (
                (pair.src.addr, pair.src.idx),
                (pair.dst.addr, pair.dst.idx),
            )
            for pair in msg.edges_to_remove
        ]
        clinic.copied_var_ids = set(msg.copied_var_ids)
        clinic._new_block_addrs = set(msg._new_block_addrs)
        if msg.HasField("entry_node_addr"):
            clinic.entry_node_addr = (msg.entry_node_addr.addr, msg.entry_node_addr.idx)

        # CLEAN scalars.
        clinic.vvar_id_start = msg.vvar_id_start
        clinic._max_stack_depth = msg._max_stack_depth
        clinic._sp_shift = msg._sp_shift
        clinic._max_type_constraints = msg._max_type_constraints
        clinic._type_constraint_set_degradation_threshold = msg._type_constraint_set_degradation_threshold
        clinic._fold_callexprs_into_conditions = msg._fold_callexprs_into_conditions
        clinic._fold_expressions = msg._fold_expressions
        clinic._insert_labels = msg._insert_labels
        clinic._remove_dead_memdefs = msg._remove_dead_memdefs
        clinic._exception_edges = msg._exception_edges
        clinic._sp_tracker_track_memory = msg._sp_tracker_track_memory
        clinic._reset_variable_names = msg._reset_variable_names
        clinic._rewrite_ites_to_diamonds = msg._rewrite_ites_to_diamonds
        clinic._flatten_args = msg._flatten_args
        clinic._semvar_naming = msg._semvar_naming
        clinic._force_loop_single_exit = msg._force_loop_single_exit
        clinic._refine_loops_with_single_successor = msg._refine_loops_with_single_successor
        clinic._register_save_areas_removed = msg._register_save_areas_removed
        clinic._rewrite_ites_to_diamond_max_cases = msg._rewrite_ites_to_diamond_max_cases
        clinic._expose_loop_head_backedges = msg._expose_loop_head_backedges
        clinic._force_single_loop_entry = msg._force_single_loop_entry
        clinic._constrain_callee_prototypes = msg._constrain_callee_prototypes
        clinic._upgrade_hidden_ptrarg_to_retval = msg._upgrade_hidden_ptrarg_to_retval
        clinic._save_unoptimized_graph = msg._save_unoptimized_graph

        clinic._mode = ClinicMode(msg._mode) if msg._mode in {m.value for m in ClinicMode} else ClinicMode.DECOMPILE
        clinic._start_stage = ClinicStage(msg._start_stage)
        clinic._end_stage = ClinicStage(msg._end_stage)
        clinic._skip_stages = tuple(ClinicStage(s) for s in msg._skip_stages)

        # Pass class refs. peephole_optimizations=None means "use the default peephole set". Names that cannot be
        # resolved (their defining module is not imported) are kept in unresolvable_peephole_optimizations;
        # resolve_peephole_optimizations() retries them.
        clinic.unresolvable_peephole_optimizations = []
        if msg.peephole_optimizations_use_default:
            clinic.peephole_optimizations = None
        else:
            clinic.peephole_optimizations = []
            for n in msg.peephole_optimizations:
                cls_ = name_to_pass(n)
                if cls_ is None:
                    clinic.unresolvable_peephole_optimizations.append(n)
                else:
                    clinic.peephole_optimizations.append(cls_)
        if msg._typehoon_cls:
            # _typehoon_cls is the Typehoon class itself (not a registered pass). Resolve directly by FQN.
            module_name, _, cls_name = msg._typehoon_cls.rpartition(".")
            clinic._typehoon_cls = getattr(importlib.import_module(module_name), cls_name)
        else:
            clinic._typehoon_cls = Typehoon

        # The remainder of the public Clinic surface that isn't part of the serialized state — set sensible defaults so
        # attribute access doesn't crash.
        clinic.static_vvars = {}
        clinic.static_buffers = {}
        clinic.variable_map = VariableMap()

        return clinic


register_analysis(Clinic, "Clinic")
