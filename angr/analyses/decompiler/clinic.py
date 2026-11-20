# pylint:disable=too-many-boolean-expressions,protected-access
from __future__ import annotations

import bisect
import contextlib
import enum
import importlib
import itertools
import logging
import math
import os
from collections import defaultdict, namedtuple
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, NamedTuple, TypeGuard, cast

import capstone
import networkx
import pyvex
from archinfo.arch_arm import is_arm_arch

from angr import ailment
from angr.ailment import AILBlockRewriter, Assignment, BinaryOpKind, Block, Statement, UnaryOpKind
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
from angr.analyses.decompiler.frame_may_reads import frame_read_vvars
from angr.analyses.decompiler.vm_deobfuscation_simplifier import VMDeobfuscationSimplifierMixin
from angr.analyses.decompiler.vm_stack_select import fold_stack_select_loads
from angr.analyses.decompiler.peephole_optimizations import vm_peephole_optimizations
from angr.analyses.s_liveness import SLivenessAnalysis
from angr.analyses.s_reaching_definitions import SRDAView, SReachingDefinitions, VVarLocator
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel
from angr.analyses.stack_pointer_tracker import TOP, OffsetVal, Register, StackPointerTracker, vm_entry_sp_alignment
from angr.analyses.typehoon import Typehoon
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
from angr.errors import AngrDecompilationComplexityError, AngrDecompilationError, AngrRuntimeError, SimTranslationError
from angr.go.sim_type import GoSimType
from angr.go.typehoon.translator import GoTypeTranslator
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.cfg.memory_data import MemoryDataSort
from angr.knowledge_plugins.functions import Function
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.knowledge_plugins.key_definitions import atoms
from angr.knowledge_plugins.key_definitions.constants import OP_BEFORE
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
    SimTypeLong,
    SimTypeLongDouble,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeShort,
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
from angr.utils.go_runtime import is_go_stack_growth_function
from angr.utils.graph import GraphUtils
from angr.utils.ssa import (
    AILBlacklistExprTypeWalker,
    VVarUsesCollector,
    clobber_def_ids,
    get_vvar_deflocs,
    is_phi_assignment,
)
from angr.utils.ssa.tmp_uses_collector import TmpUsesCollector
from angr.utils.vvar_set import VVarSet
from angr.utils.types import dereference_simtype_by_lib, unpack_typeref
from angr.utils.vex import block_branch_ins_addr, block_ends_with_branch

from .ail_simplifier import AILSimplifier
from .ailgraph_walker import AILGraphWalker, RemoveNodeNotice
from .arm_system_registers import rewrite_system_register_accesses
from .cross_function_type_inference import CrossFunctionTypeInference
from .decompilation_options import DEFAULT_MAX_AIL_STATEMENTS
from .edits.cache import restore_user_edits, snapshot_user_edits
from .dead_global_stores import CallGlobalReads
from .ireg_resolver import IRegisterResolver
from .notes import DecompilationNote
from .optimization_passes import (
    CONDENSING_OPTS,
    DEFAULT_MAX_DUPLICATED_BRANCH_STMTS,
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
from .utils import (
    copy_expr_with_tags,
    replace_statement,
    type_fits_variable,
    update_conditional_jump_target,
    update_jump_target,
)
from .variable_map import VariableMap
from .vm_context_globals import (
    VMContextLayout,
    find_vm_context_layout,
    forward_vm_context_stores,
    promote_vm_context_slots,
    spin_lock_words,
)
from .variadic_call_reads import block_variadic_tags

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
    #: The devirtualization clean-up passes of PUSHAN.
    #: Clinic only runs these passes on a devirtualized VM body.
    VM_DEOBFUSCATION_SIMPLIFICATIONS = 13
    RECOVER_VARIABLES = 14
    SEMANTIC_VARIABLE_NAMING = 15
    COLLECT_EXTERNS = 16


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
            addr = ailment.Expr.UnaryOp(self._ail_manager.next_atom(), ailment.Expr.UnaryOpKind.Reference, combo_reg)
            if offset != 0:
                offset_expr = ailment.Expr.Const(self._ail_manager.next_atom(), offset, self.project.arch.bits)
                addr = ailment.Expr.BinaryOp(
                    self._ail_manager.next_atom(),
                    ailment.Expr.BinaryOpKind.Add,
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


class OuterTmpInliner(AILBlockRewriter):
    """
    Replace the tmps that statements before index `first` define with their definitions, so that the statements from
    index `first` can form a block of their own. We only replace a tmp whose definition is register arithmetic and
    whose registers are not overwritten before the use. `failed` is True if a tmp could not be replaced.
    """

    def __init__(self, statements: list[Statement], first: int):
        super().__init__()
        self._defs: dict[int, tuple[int, Expression]] = {}
        self._reg_writes: list[tuple[int, int, int]] = []
        self.failed = False
        for idx, stmt in enumerate(statements):
            if not isinstance(stmt, Assignment):
                continue
            if isinstance(stmt.dst, Tmp):
                if idx < first:
                    self._defs[stmt.dst.tmp_idx] = idx, stmt.src
            elif isinstance(stmt.dst, AILRegister):
                self._reg_writes.append((idx, stmt.dst.reg_offset, stmt.dst.size))

    def _inlinable(self, expr: Expression, def_idx: int, use_idx: int) -> bool:
        if isinstance(expr, ailment.Expr.Const):
            return True
        if isinstance(expr, AILRegister):
            return not any(
                def_idx < idx < use_idx and off < expr.reg_offset + expr.size and expr.reg_offset < off + size
                for idx, off, size in self._reg_writes
            )
        if isinstance(expr, Tmp):
            if expr.tmp_idx not in self._defs:
                return False
            inner_idx, inner = self._defs[expr.tmp_idx]
            return self._inlinable(inner, inner_idx, use_idx)
        if isinstance(expr, ailment.Expr.BinaryOp):
            return all(self._inlinable(operand, def_idx, use_idx) for operand in expr.operands)
        if isinstance(expr, (ailment.Expr.UnaryOp, ailment.Expr.Convert)):
            return self._inlinable(expr.operand, def_idx, use_idx)
        return False

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.tmp_idx not in self._defs:
            return expr
        if not self._inlinable(expr, stmt_idx, stmt_idx):
            self.failed = True
            return expr
        return self._defs[expr.tmp_idx][1]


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


def _stack_vvar_read_ranges(node, varid: int, size: int, out: list[tuple[int, int]], depth: int = 0) -> None:
    """
    Collect the byte ranges that an AIL statement or an AIL expression reads from the vvar `varid` as a value.
    The byte ranges are relative to the vvar.
    """
    if depth > 200:
        out.append((0, size))
        return
    if isinstance(node, ailment.Expr.VirtualVariable):
        if node.varid == varid:
            out.append((0, size))
        return
    if isinstance(node, ailment.Expr.UnaryOp) and node.op == "Reference":
        return
    if isinstance(node, ailment.Expr.Extract) and isinstance(node.offset, ailment.Expr.Const):
        base = node.base
        if isinstance(base, ailment.Expr.VirtualVariable):
            if base.varid == varid:
                out.append((node.offset.value, node.offset.value + node.bits // 8))
            return
    if isinstance(node, ailment.Expr.Insert):
        # the expression does not read the bytes of the base that the inserted values overwrite
        chain = []
        base = node
        while isinstance(base, ailment.Expr.Insert) and isinstance(base.offset, ailment.Expr.Const):
            chain.append(base)
            base = base.base
        if chain and isinstance(base, ailment.Expr.VirtualVariable):
            if base.varid == varid:
                ranges = [(0, size)]
                for ins in chain:
                    lo, hi = ins.offset.value, ins.offset.value + ins.value.bits // 8
                    ranges = [r for a, b in ranges for r in ((a, min(b, lo)), (max(a, hi), b)) if r[0] < r[1]]
                out.extend(ranges)
            for ins in chain:
                _stack_vvar_read_ranges(ins.value, varid, size, out, depth + 1)
            return
    if isinstance(node, ailment.Stmt.Assignment) and isinstance(node.dst, ailment.Expr.VirtualVariable):
        _stack_vvar_read_ranges(node.src, varid, size, out, depth + 1)
        return
    children = _direct_children(node)
    if children is None:
        # for any other node, a value read anywhere inside the node counts as a read of the whole vvar
        found = _StackReferenceCollector()
        if isinstance(node, ailment.Stmt.Statement):
            found.walk_statement(node)
        else:
            found.walk_expression(node)
        if varid in found.values:
            out.append((0, size))
        return
    for child in children:
        _stack_vvar_read_ranges(child, varid, size, out, depth + 1)


def _direct_children(node) -> list | None:
    """
    Return the direct sub-expressions of a common AIL expression or statement, or None for any other node.
    """
    if isinstance(node, ailment.Expr.Const):
        return []
    if isinstance(node, ailment.Expr.BinaryOp):
        return list(node.operands)
    if isinstance(node, (ailment.Expr.UnaryOp, ailment.Expr.Convert, ailment.Expr.Reinterpret)):
        return [node.operand]
    if isinstance(node, ailment.Expr.Load):
        return [node.addr]
    if isinstance(node, ailment.Expr.Extract):
        return [node.base, node.offset]
    if isinstance(node, ailment.Expr.Insert):
        return [node.base, node.offset, node.value]
    if isinstance(node, ailment.Expr.ITE):
        return [node.cond, node.iftrue, node.iffalse]
    if isinstance(node, ailment.Stmt.Store):
        return [node.addr, node.data]
    if isinstance(node, ailment.Stmt.ConditionalJump):
        return [node.condition]
    return None


class _StackReferenceCollector(AILBlockViewer):
    """
    Collect the IDs of the vvars whose addresses a statement takes and the IDs of the vvars that the statement reads
    as values.
    """

    def __init__(self):
        super().__init__()
        self.varids: set[int] = set()
        self.values: set[int] = set()

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.op == "Reference" and isinstance(expr.operand, ailment.Expr.VirtualVariable):
            self.varids.add(expr.operand.varid)
            return None
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        self.values.add(expr.varid)
        return super()._handle_VirtualVariable(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Assignment(self, stmt_idx, stmt, block):
        if isinstance(stmt.dst, ailment.Expr.VirtualVariable):
            # the assignment defines the vvar and does not read the vvar
            self._handle_expr(1, stmt.src, stmt_idx, stmt, block)
            return None
        return super()._handle_Assignment(stmt_idx, stmt, block)


class Clinic(VMDeobfuscationSimplifierMixin, Analysis, Serializable):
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
        max_duplicated_branch_stmts: int = DEFAULT_MAX_DUPLICATED_BRANCH_STMTS,
        calls_as_rets=None,
        allow_global_dead_ass_elim: bool = False,
        ail_propagator_init_values=None,
        vm_deobfuscation: bool = False,
        stack_dead_store_elimination: bool = False,
    ):
        if not func.normalized and mode == ClinicMode.DECOMPILE:
            raise ValueError("Decompilation must work on normalized function graphs.")

        self.function = func

        # `calls_as_rets` records the call sites that the VM deobfuscator rewrote from returns.
        # The stack arguments of these call sites are one slot higher than the calling convention says.
        self.calls_as_rets = calls_as_rets if calls_as_rets is not None else {}
        self.allow_global_dead_ass_elim = allow_global_dead_ass_elim
        self.ail_propagator_init_values = ail_propagator_init_values
        self.vm_deobfuscation = vm_deobfuscation
        self._vm_context_layout: VMContextLayout | None = None
        self._vm_lock_words: set[int] = set()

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
        # Stack vvars inside a struct- or array-typed stack variable. We collect them while linking.
        # varid -> [base offset, absolute offset, size, whether each occurrence is the variable itself, consistent,
        # occurrences, the unified variables of the occurrences that are not the variable itself]
        self._stack_vvar_struct_cover: dict[int, list] = {}
        # the unified variables of the occurrences of each stack vvar that is outside struct- and array-typed variables
        self._stack_vvars_outside_struct: dict[int, set[SimVariable]] = {}
        # stack Load and Store accesses, which we map after we decide the mapping of the stack vvars
        self._pending_stack_memory_members: list[tuple] = []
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
        # The address of a function is normally the address of its entry block. The VM deobfuscator can build a
        # function whose start point is an interior node of the recovered graph, so we use the address of the start
        # point when the two addresses differ.
        entry_addr = self.function.addr
        startpoint = self.function.startpoint
        if startpoint is not None and startpoint.addr != entry_addr:
            entry_addr = startpoint.addr
        self.entry_node_addr: ailment.Address = entry_addr, 0

        self._fold_callexprs_into_conditions = fold_callexprs_into_conditions
        self._fold_expressions = fold_expressions
        self._insert_labels = insert_labels
        # A devirtualized VM body has many dead stack stores that the deobfuscator could not remove at the VEX
        # level, so we always remove dead memory definitions for VM code.
        self._remove_dead_memdefs = True if vm_deobfuscation else remove_dead_memdefs
        # Frame slots that the VM accesses through its own stack pointer never become stack variables, so we enable
        # the stack dead store elimination for VM code. This elimination assumes that a callee only reads the frame
        # of its caller through pointers that the callee receives, so it is disabled by default.
        self._stack_dead_store_elimination = True if vm_deobfuscation else stack_dead_store_elimination
        self._exception_edges = exception_edges
        self._sp_tracker_track_memory = sp_tracker_track_memory
        self._cfg: CFGModel | None = cfg
        if peephole_optimizations is None and vm_deobfuscation:
            peephole_optimizations = vm_peephole_optimizations()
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
        # variables that the VM context forwarder created to name stored values
        self._vm_named_vvars: set[int] = set()
        self.vvar_to_vvar: dict[int, int] | None = None
        # vvars of VM code that the decompiled text keeps in their own locations
        self._slot_bound_vvars: set[int] | None = None
        # vvars of VM code whose values are read through their stack slots
        self._memory_vvars: set[int] | None = None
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
        self._max_duplicated_branch_stmts = max_duplicated_branch_stmts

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

    @property
    def ail_manager(self) -> ailment.Manager:
        """The AIL manager that owns the AIL graphs of this Clinic."""
        return self._ail_manager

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

        for block in ail_graph:
            self._lower_guarded_memory_accesses(block)
        if is_arm_arch(self.project.arch):
            self._rewrite_thumb_skip_exits(ail_graph)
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
        rewrite_system_register_accesses(self.project, self.function, ail_graph, self._ail_manager)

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

        if self.vm_deobfuscation:
            self._ail_graph = self._vm_seed_initial_values(self._ail_graph)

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
            ClinicStage.VM_DEOBFUSCATION_SIMPLIFICATIONS: self._stage_vm_deobfuscation_simplifications,
        }

        for stage in sorted(stages):
            if stage < self._start_stage or stage > self._end_stage or stage in self._skip_stages:
                continue
            stages[stage]()
            self._dump_stage(stage)

        self.decompiled_prototype = self.function.get_prototype(self.flavor)
        if self._upgrade_hidden_ptrarg_to_retval and self._variables_recovered:
            self._upgrade_msx64_cc_hidden_ptrarg_to_retval()

        # remove empty nodes from the graph
        self._ail_graph = self.remove_empty_nodes(self._ail_graph)
        # note that there are still edges to remove before we can structure this graph!

        self.cc_graph = self.copy_graph(self._ail_graph)
        return self._ail_graph

    def _dump_stage(self, stage: ClinicStage) -> None:
        """
        Write the AIL graph after `stage` to the directory that the environment variable `CLINIC_STAGE_DUMP` names.
        This method is for debugging the VM pipeline.
        """
        directory = os.environ.get("CLINIC_STAGE_DUMP")
        if not directory:
            return
        os.makedirs(directory, exist_ok=True)
        with open(f"{directory}/stage_{int(stage):02d}_{stage.name}.txt", "w") as fp:
            fp.write(f"nodes={self._ail_graph.number_of_nodes()} edges={self._ail_graph.number_of_edges()}\n")
            for block in sorted(self._ail_graph.nodes(), key=lambda b: (b.addr, b.idx or 0)):
                succs = ", ".join(f"{s.addr:x}" for s in self._ail_graph.successors(block))
                fp.write(f"-> [{succs}]\n{block.dbg_repr()}\n")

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
        # split the delay slots of MIPS branch-likely instructions off into their own blocks
        self._ail_graph = self._split_branch_likely_delay_slots(self._ail_graph)
        # rewrite jmp_rax function calls
        self._ail_graph = self._rewrite_jump_rax_calls(self._ail_graph)

    def _stage_transform_to_ssa_level0(self) -> None:
        self._update_progress(35.0, text="Transforming to partial-SSA form (registers)")
        assert self.func_args is not None
        self._ail_graph = self._transform_to_ssa_level0(self._ail_graph, self.func_args)
        if self.vm_deobfuscation:
            # the VM lock identifies the VM context, so we record it before simplification removes it
            self._vm_lock_words |= spin_lock_words(self._ail_graph)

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

    def _next_vvar_id(self) -> int:
        varid = self.vvar_id_start
        self.vvar_id_start += 1
        return varid

    def _forward_vm_context_globals(self, merge_copies: bool = False) -> bool:
        """
        Forward the values stored into the global context of a devirtualized VM to the loads that read them.
        See `vm_context_globals`.

        :param merge_copies: Whether block copies that were specialized apart may join their predecessors. The
                             Themida flag patterns expect the copies, so we only set it after the VM transforms.
        """
        if not self.vm_deobfuscation or self._ail_graph is None:
            return False
        if self._vm_context_layout is None:
            # simplification removes the lock operations that identify the VM context, so we only find the layout once
            self._vm_context_layout = find_vm_context_layout(self.project, self._ail_graph, self._vm_lock_words)
        if not self._vm_context_layout:
            return False
        call_reads = CallGlobalReads(self.project, self.variable_map)
        forwarded = forward_vm_context_stores(
            self._ail_graph,
            self._vm_context_layout,
            self._ail_manager,
            call_reads,
            self.function.addr,
            new_vvar_id=self._next_vvar_id,
            named_vvars=self._vm_named_vvars,
            merge_copies=merge_copies,
        )
        return forwarded > 0

    def _promote_vm_context_slots(self, stack_addresses_only: bool = False) -> bool:
        """
        Turn the private VM context slots that forwarding cannot resolve into SSA variables. See `vm_context_globals`.
        """
        if not self.vm_deobfuscation or self._ail_graph is None or not self._vm_context_layout:
            return False
        promoted = promote_vm_context_slots(
            self._ail_graph,
            self._vm_context_layout,
            self._ail_manager,
            self._next_vvar_id,
            self.function.addr,
            named_vvars=self._vm_named_vvars,
            stack_addresses_only=stack_addresses_only,
        )
        return promoted > 0

    @timethis
    def _eliminate_dead_stack_stores(self) -> None:
        """
        Remove the stores to frame slots that nothing reads.

        This method is only useful when StackPointerTracker cannot resolve the frame. A devirtualized VM body
        computes its own stack pointer, so its frame slots never become stack variables.
        """
        if not self._stack_dead_store_elimination or self._ail_graph is None:
            return

        from angr.analyses.decompiler.stack_dead_store_eliminator import StackDeadStoreEliminator

        eliminator = StackDeadStoreEliminator(
            self.project.arch,
            self._ail_graph,
            sp_shift=self._sp_shift,
            ail_manager=self._ail_manager,
            entry_sp_alignment=self._entry_sp_alignment(),
            call_sp_adjustments=self._spt.call_sp_adjustments if self._spt is not None else None,
        )
        self._ail_graph, removed = eliminator.run()
        if eliminator.bailed_reason is not None:
            l.debug("Dead stack store elimination skipped: %s.", eliminator.bailed_reason)
        elif removed:
            l.debug("Dead stack store elimination removed %d stores.", removed)

    def _stage_transform_to_ssa_level1(self) -> None:
        changed = self._forward_vm_context_globals()
        # a VM stack pointer in the VM context must become a stack address before we build stack variables
        changed |= self._promote_vm_context_slots(stack_addresses_only=True)
        if changed:
            self._simplify_function(
                self._ail_graph,
                remove_dead_memdefs=False,
                unify_variables=False,
                narrow_expressions=False,
                fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
                arg_vvars=self.arg_vvars,
            )
        self._update_progress(37.0, text="Transforming to partial-SSA form (stack variables)")
        # rewrite (qualified) stack variables into SSA form
        assert self.func_args is not None
        self._ail_graph = self._transform_to_ssa_level1(self._ail_graph, self.func_args)
        if self.vm_deobfuscation:
            arch = self.project.arch
            bp = None if self.function.info.get("bp_as_gpr", False) else arch.bp_offset
            frame_regs = tuple(off for off in (arch.sp_offset, bp) if off is not None)
            fold_stack_select_loads(self._ail_graph, self._ail_manager, frame_regs)

        # Run simplification passes
        self._update_progress(49.0, text="Running simplifications 1.5")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stage=OptimizationPassStage.AFTER_SSA_LEVEL1_TRANSFORMATION,
            arg_vvars=self.arg_vvars,
            simplify_changed_blocks=True,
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
        # we must record the frame escapes before the dead assignments of argument registers are removed
        self._record_callsite_frame_escapes()
        self._rewrite_alloca(self._ail_graph)
        # recognize & excise GCC's variable-length-array probe idiom while it is still in its clean form
        self._excise_vla(self._ail_graph)

        self._eliminate_dead_stack_stores()

        # Run simplification passes
        self._update_progress(40.0, text="Running simplifications 1")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stack_pointer_tracker=self._spt,
            stack_items=self.stack_items,
            stage=OptimizationPassStage.AFTER_SINGLE_BLOCK_SIMPLIFICATION,
            simplify_changed_blocks=True,
        )

        # jumps whose targets only became constant during simplification (e.g., MIPS `jr $t9` through the GOT) may be
        # tail jumps to other functions; turn them into calls before call sites are made
        self._replace_resolved_tail_jumps_with_calls(self._ail_graph)
        # The function-level simplification may resolve more tail jumps, so we keep the definitions of the arguments
        # of these jumps
        preserve_vvar_ids = self._preserve_vvar_ids | self._unresolved_exit_jump_arg_vvar_ids(self._ail_graph)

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
            preserve_vvar_ids=preserve_vvar_ids,
        )

        # Run simplification passes
        self._update_progress(47.0, text="Running simplifications 2")
        simplified, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stage=OptimizationPassStage.BEFORE_SSA_LEVEL1_TRANSFORMATION,
            simplify_changed_blocks=True,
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
                preserve_vvar_ids=preserve_vvar_ids,
            )

        # tail jumps whose targets the function-level simplification resolved (e.g., through a GOT pointer set up in an
        # earlier block)
        tail_call_blocks = self._replace_resolved_tail_jumps_with_calls(self._ail_graph)
        if tail_call_blocks:
            _, _stackarg_offset_manager, _removed_vvar_ids = self._make_callsites(
                self._ail_graph,
                self.func_args,
                stack_pointer_tracker=self._spt,
                preserve_vvar_ids=self._preserve_vvar_ids,
                only_blocks=tail_call_blocks,
            )
            self._stackarg_offset_manager.merge(_stackarg_offset_manager)
            self._removed_vvar_ids |= _removed_vvar_ids

        # propagation has resolved more frame addresses since the first run, so we eliminate dead stack stores again
        self._eliminate_dead_stack_stores()

    def _record_callsite_frame_escapes(self) -> None:
        """
        Tag every call to a callee without a declared prototype with `frame_escapes`, which are the frame addresses in
        the ABI argument registers and the outgoing stack argument slots of the call.
        The callee may take more arguments than the recovered ones.
        """
        assert self._ail_graph is not None
        calls = []
        for block in self._ail_graph:
            if not block.statements:
                continue
            stmt = block.statements[-1]
            if isinstance(stmt, ailment.Stmt.SideEffectStatement):
                call = stmt.expr
            elif isinstance(stmt, Assignment):
                call = stmt.src
            else:
                continue
            if not isinstance(call, ailment.Expr.Call) or isinstance(call.target, str):
                continue
            cc = self._undeclared_callee_cc(block, call)
            if cc is not None:
                calls.append((block, stmt, call, cc))
        if not calls:
            return

        from angr.analyses.s_propagator import _frame_addr  # pylint:disable=import-outside-toplevel

        arch = self.project.arch
        mask = (1 << arch.bits) - 1
        vvar_values: dict[int, ailment.Expr.Expression] = {}
        for block in self._ail_graph:
            for stmt in block.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, ailment.Expr.VirtualVariable):
                    vvar_values[stmt.dst.varid] = stmt.src

        def _signed(v: int, bits: int) -> int:
            return v - (1 << bits) if v >= 1 << (bits - 1) else v

        def _offsets(expr, seen: set[int]) -> set[int]:
            addr = _frame_addr(expr, ())
            if addr is not None:
                off = addr[0] if addr[0] is not None else addr[1]
                return set() if off is None else {_signed(off & mask, arch.bits)}
            if isinstance(expr, ailment.Expr.VirtualVariable):
                if expr.varid in seen or expr.varid not in vvar_values:
                    return set()
                seen.add(expr.varid)
                return _offsets(vvar_values[expr.varid], seen)
            if isinstance(expr, ailment.Expr.Phi):
                return set().union(*(_offsets(vvar, seen) for _, vvar in expr.src_and_vvars if vvar is not None))
            if isinstance(expr, ailment.Expr.Convert):
                return _offsets(expr.operand, seen) if expr.to_bits >= expr.from_bits else set()
            if isinstance(expr, ailment.Expr.BinaryOp) and expr.op in ("Add", "Sub"):
                op0, op1 = expr.operands
                if expr.op == "Add" and isinstance(op0, ailment.Expr.Const):
                    op0, op1 = op1, op0
                if isinstance(op1, ailment.Expr.Const) and isinstance(op1.value, int):
                    delta = _signed(op1.value, op1.bits)
                    return {o + delta if expr.op == "Add" else o - delta for o in _offsets(op0, seen)}
            return set()

        arg_ty = (SimTypeInt if arch.bits == 32 else SimTypeLongLong)().with_arch(arch)
        for block, stmt, call, cc in calls:
            last = len(block.statements) - 1
            ins_addr = call.tags.get("ins_addr", None)
            sp_base = None
            if self._spt is not None and ins_addr is not None:
                sp_base = self._spt.offset_before(ins_addr, arch.sp_offset)
                if sp_base is TOP:
                    sp_base = None
            if ins_addr in self.calls_as_rets:
                sp_diff = arch.bytes
            else:
                sp_diff = -arch.bytes if arch.call_pushes_ret else 0
            offsets: set[int] = set()
            session = cc.arg_session(arg_ty)
            while True:
                try:
                    loc = cc.next_arg(session, arg_ty)
                except (TypeError, ValueError, NotImplementedError):
                    break
                if isinstance(loc, SimRegArg):
                    for value, node, idx in self._reg_values_before_call(block, loc.check_offset(arch), loc.size):
                        if (
                            isinstance(value, ailment.Expr.Load)
                            and isinstance(value.addr, ailment.Expr.StackBaseOffset)
                            and value.size == arch.bytes
                        ):
                            # the value is loaded from a stack slot, so we use the data that the block stored there
                            value = self._stack_store_data_before(node, idx, value.addr.offset & mask)
                        if value is not None:
                            offsets |= _offsets(value, set())
                elif isinstance(loc, SimStackArg) and sp_base is not None:
                    # outgoing stack argument slots that the block writes
                    data = self._stack_store_data_before(block, last, (sp_base + loc.stack_offset + sp_diff) & mask)
                    if data is None:
                        break
                    offsets |= _offsets(data, set())
                else:
                    break
            # the arguments of the call already carry their frame offsets
            offsets.difference_update(*(_offsets(arg, set()) for arg in call.args or ()))
            if not offsets:
                continue
            call = ailment.Expr.Call(
                call.idx,
                call.target,
                args=call.args,
                bits=call.bits,
                arg_vvars=call.arg_vvars,
                **{**call.tags, "frame_escapes": sorted(offsets)},
            )
            if isinstance(stmt, Assignment):
                block.statements[last] = Assignment(stmt.idx, stmt.dst, call, **stmt.tags)
            else:
                block.statements[last] = ailment.Stmt.SideEffectStatement(
                    stmt.idx, call, ret_expr=stmt.ret_expr, fp_ret_expr=stmt.fp_ret_expr, **stmt.tags
                )

    def _reg_values_before_call(
        self, block: Block, reg_offset: int, size: int
    ) -> list[tuple[ailment.Expr.Expression, Block, int]]:
        """
        Find the values that the reaching definitions of a register assign before the call that ends `block`, together
        with the block and the statement index of each definition.
        A path with another call on it gives no value because argument registers do not survive a call.
        """
        assert self._ail_graph is not None
        values = []
        seen = {block}
        queue = [(block, len(block.statements) - 1)]
        while queue:
            node, end = queue.pop()
            for idx in range(end - 1, -1, -1):
                stmt = node.statements[idx]
                if isinstance(stmt, Assignment):
                    dst = stmt.dst
                    if (
                        isinstance(dst, ailment.Expr.VirtualVariable)
                        and dst.was_reg
                        and dst.reg_offset < reg_offset + size
                        and reg_offset < dst.reg_offset + dst.size
                    ):
                        if dst.reg_offset == reg_offset and dst.size == size and not self._has_real_call(stmt):
                            values.append((stmt.src, node, idx))
                        break
                if self._has_real_call(stmt):
                    break
            else:
                for pred in self._ail_graph.predecessors(node):
                    if pred not in seen:
                        seen.add(pred)
                        queue.append((pred, len(pred.statements)))
        return values

    @staticmethod
    def _has_real_call(stmt: Statement) -> bool:
        if isinstance(stmt, ailment.Stmt.SideEffectStatement):
            return not (isinstance(stmt.expr, ailment.Expr.Call) and isinstance(stmt.expr.target, str))
        if isinstance(stmt, (Assignment, ailment.Stmt.Store, ailment.Stmt.Return, ailment.Stmt.ConditionalJump)):
            walker = AILBlacklistExprTypeWalker((ailment.Expr.Call,))
            walker.walk_statement(stmt)
            return walker.has_blacklisted_exprs
        return False

    def _undeclared_callee_cc(self, block: Block, call: ailment.Expr.Call) -> SimCC | None:
        """
        Get the calling convention to assume for `call`. Return None when the prototype of the callee is declared by
        the user, a SimProcedure, a signature or a library, or is recovered from the body of the callee.
        """
        callsite_protos = self.kb.callsite_prototypes
        if callsite_protos.is_prototype_manual(block.addr, flavor=self.flavor):
            return None
        cc = None
        if isinstance(call.target, ailment.Expr.Const) and self.kb.functions.contains_addr(call.target.value):
            func = self.kb.functions.get_by_addr(call.target.value)
            if func.get_prototype(self.flavor) is not None and (
                func.is_prototype_groundtruth_for(self.flavor)
                or func.prototype_libname is not None
                or not (func.is_simprocedure or func.is_plt)
            ):
                return None
            cc = func.calling_convention
        if cc is None:
            cc = callsite_protos.get_cc(block.addr, flavor=self.flavor)
        if cc is None:
            cc_cls = default_cc_for_project(self.project)
            cc = cc_cls(self.project.arch) if cc_cls is not None else None
        return cc

    def _stack_store_data_before(self, block: Block, idx: int, offset: int) -> ailment.Expr.Expression | None:
        """
        Get the data of the last pointer-sized store to the stack slot at `offset` among the statements of `block`
        before `idx`. Return None if a call is in between.
        """
        mask = (1 << self.project.arch.bits) - 1
        for stmt in reversed(block.statements[:idx]):
            if (
                isinstance(stmt, ailment.Stmt.Store)
                and isinstance(stmt.addr, ailment.Expr.StackBaseOffset)
                and stmt.addr.offset & mask == offset
            ):
                return stmt.data if stmt.size == self.project.arch.bytes else None
            if self._has_real_call(stmt):
                return None
        return None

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
        locator = VVarLocator.from_project(self.project, self._ail_graph, self.func_args)
        self._stackarg_offset_manager.update_stackoff_vvars(locator)

        # Run simplification passes
        self._update_progress(53.0, text="Running simplifications 2.5")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stage=OptimizationPassStage.AFTER_MAKING_CALLSITES,
            arg_vvars=self.arg_vvars,
            simplify_changed_blocks=True,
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

        self._make_late_variadic_callsites()

        # Run simplification passes
        self._update_progress(65.0, text="Running simplifications 3")
        _, self._ail_graph = self._run_simplification_passes(
            self._ail_graph,
            stack_items=self.stack_items,
            stage=OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION,
            arg_vvars=self.arg_vvars,
            simplify_changed_blocks=True,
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
        self._recover_and_link_variables(self._ail_graph, self.arg_vvars, self.vvar_to_vvar, self._type_hints)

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

        entry_node: ailment.Block = self._entry_block(self._ail_graph)

        # Run all semantic naming patterns via the orchestrator
        orchestrator = SemanticNamingOrchestrator(
            self._ail_graph, var_manager, self.kb.functions, entry_node, self.variable_map
        )
        var_name_mapping = orchestrator.analyze()
        l.debug("Semantic naming renamed %d variables", len(var_name_mapping))

    def _stage_vm_deobfuscation_simplifications(self) -> None:
        if not self.vm_deobfuscation:
            return
        self._ail_graph = self._run_vm_deobfuscation_simplifications(self._ail_graph)
        # The transforms move statements between blocks and change edges, which breaks SSA. Phi statements may
        # refer to blocks that are no longer predecessors. We rebuild SSA and then repair what the final
        # simplification round leaves behind.
        assert self.func_args is not None
        # Each round runs the stack variable SSA again on the result of the propagation of the previous round,
        # so one more level of the emulated stack becomes stack slots. We stop when a round finds nothing new.
        previous = None
        promoted = False
        for round_idx in range(self.VM_DEOBF_SSA_ROUNDS):
            self._ail_graph = self._vm_drop_unreachable(self._ail_graph)
            self._ail_graph = self._vm_repair_phis(self._ail_graph)
            self._ail_graph = self._transform_to_ssa_level1(self._ail_graph, self.func_args)
            self._ail_graph = self._vm_sink_equivalent_definitions(self._ail_graph)
            self._forward_vm_context_globals(merge_copies=True)
            self._ail_graph = self._vm_deobf_resimplify(self._ail_graph)
            fingerprint = self._vm_graph_fingerprint(self._ail_graph)
            l.info("VM stack-SSA round %d: %s", round_idx, fingerprint)
            self._dump_vm_transform(90 + round_idx, "stack_ssa", self._ail_graph)
            if fingerprint == previous:
                # at the fixpoint, we promote the VM context slots that forwarding could not resolve to SSA variables
                if promoted or not self._promote_vm_context_slots():
                    break
                promoted = True
                self._ail_graph = self._vm_deobf_resimplify(self._ail_graph)
                fingerprint = None
            previous = fingerprint
        self._ail_graph = self._vm_drop_unreachable(self._ail_graph)
        self._ail_graph = self._vm_repair_phis(self._ail_graph)
        self._ail_graph = self._vm_drop_defs_overwritten_by_calls(self._ail_graph)
        self._ail_graph = self._vm_recognize_variable_rotates(self._ail_graph)
        # the graph has been simplified since we made the dephi mapping, so we collect the dephi mapping again
        self.vvar_to_vvar, self.copied_var_ids = self._collect_dephi_vvar_mapping_and_rewrite_blocks(
            self._ail_graph, self.arg_vvars, final=True
        )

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
            if getattr(node, "irsb", None) is not None:
                # the node is a synthetic block, and there is nothing to lift at its address
                continue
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
            elif isinstance(node, Function) and node.is_simprocedure and node.addr != self.function.addr:
                # VM deobfuscation uses Function objects as the nodes of hooked callees
                target_func = node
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
                            source=cc.prototype_source,
                        )
                        target_func.prototype_libname = cc.prototype_libname
                    continue

            # case 3: the callee is a PLT function or a Go stack-growth stub
            if target_func.is_plt or is_go_stack_growth_function(self.project, target_func):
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
                            source=cc.prototype_source,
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
                    # only callees without a body need this, because a body shows what the callee reads
                    callsite_passthrough_args=target_func.is_simprocedure or target_func.is_plt,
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
                # Clinic still reads the graphs of this function, so we keep them
                clear_func_graphs=False,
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
        if self.vm_deobfuscation:
            # scratch registers are unknown at the start, so we only track the stack addresses copied into them
            for reg in self._vm_deobfuscation_spt_regs() - regs:
                regs.add(reg)
                initial_reg_values[reg] = TOP

        def _run_spt():
            return self.project.analyses[StackPointerTracker].prep(kb=self.kb, fail_fast=self._fail_fast)(
                self.function,
                regs,
                track_memory=self._sp_tracker_track_memory,
                cross_insn_opt_callback=_cross_insn_opt_callback,
                initial_reg_values=initial_reg_values,
                flavor=self.flavor,
                entry_sp_alignment=self._entry_sp_alignment(),
            )

        spt = _run_spt()
        if not self._stack_balanced(spt):
            spt = self._balance_stack_with_callee_cleanup(spt, _run_spt)

        if spt.inconsistent_for(self.project.arch.sp_offset):
            l.warning("Inconsistency found during stack pointer tracking. Decompilation results might be incorrect.")
        return spt

    def _entry_sp_alignment(self) -> tuple[int, int] | None:
        """Get the `(modulus, residue)` of sp on entry for exact stack alignment, or None to keep ignoring masks."""
        if not self.vm_deobfuscation:
            return None
        return vm_entry_sp_alignment(self.project)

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
                isinstance(dst, (FuncNode, Function)) and not self._is_unresolvable_call_target(dst.addr)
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
                if data.get("type") != "call" or self._is_unresolvable_call_target(dst.addr):
                    continue
                if isinstance(dst, Function):
                    # VM deobfuscation uses Function objects as the nodes of callees
                    callee = dst
                elif isinstance(dst, FuncNode) and self.kb.functions.contains_addr(dst.addr):
                    callee = self.kb.functions.get_by_addr(dst.addr)
                else:
                    continue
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

        # The function graph of VM deobfuscation holds CFGENodes at synthetic addresses. Each CFGENode carries the
        # IRSB that the deobfuscator built, and there are no bytes to lift at its address.
        node_irsb = getattr(block_node, "irsb", None)
        if node_irsb is not None:
            return ailment.IRSBConverter.convert(node_irsb, self._ail_manager)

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

            # A real tail jump has no successor inside the function. If the block already has a successor, the jump is
            # a call that an obfuscator created, e.g., `push retaddr; jmp func`, and the successor is the return site
            # of the call. We do not add a Return block in this case.
            block_has_fallthrough = replace_last_stmt and ail_graph.out_degree[block] > 0

            # this is to handle an actual bug in Pushan's generated AIL blocks where a jump target is not properly
            # updated to the next block's address. we update the last block's jump target to the next block's address
            # so that the decompiler can continue to work properly.
            if block_has_fallthrough:
                successor = next(iter(ail_graph.successors(block)))
                block.statements[-1] = ailment.Stmt.Jump(
                    self._ail_manager.next_atom(),
                    ailment.Expr.Const(
                        self._ail_manager.next_atom(), successor.addr, slots[0][1].bits, **slots[0][1].tags
                    ),
                    **last_stmt.tags,
                )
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

                if target_func.returning and not block_has_fallthrough:
                    ret_stmt = ailment.Stmt.Return(self._ail_manager.next_atom(), [], **last_stmt.tags)
                    ret_block = ailment.Block(self.new_block_addr(), 1, statements=[ret_stmt])
                    ail_graph.add_edge(call_block, ret_block, type="fake_return")

        return ail_graph

    def _unresolved_exit_jump_arg_vvar_ids(self, ail_graph: networkx.DiGraph) -> set[int]:
        """
        Find the virtual variables of argument registers that reach the unresolved jumps leaving the function. These
        jumps may become tail calls once their targets are resolved.

        :return: The IDs of the virtual variables.
        """
        blocks = [
            block
            for block in ail_graph
            if ail_graph.out_degree[block] == 0
            and block.statements
            and isinstance(block.statements[-1], ailment.Stmt.Jump)
            and not isinstance(block.statements[-1].target, ailment.Expr.Const)
        ]
        if not blocks:
            return set()

        cc = self.project.factory.cc()
        reg_names = [*cc.ARG_REGS, *(cc.FP_ARG_REGS or [])]
        regs = [self.project.arch.registers[name] for name in reg_names]
        view = SRDAView(self._compute_reaching_definitions(use_callee_saved_regs_at_return=False))
        vvar_ids = set()
        for block in blocks:
            for reg_offset, reg_size in regs:
                vvar = view.get_reg_vvar_by_stmt(
                    reg_offset, reg_size, block.addr, block.idx, len(block.statements) - 1, OP_BEFORE
                )
                if vvar is not None:
                    vvar_ids.add(vvar.varid)
        return vvar_ids

    def _replace_resolved_tail_jumps_with_calls(self, ail_graph: networkx.DiGraph) -> set[tuple[int, int | None]]:
        """
        Rewrite jumps to the start of another function into tail calls on the SSA graph: `ret = callee(); return ret`.
        Call sites must be made for the returned call blocks afterwards, so the callee's prototype supplies the
        arguments.
        """
        call_blocks: set[tuple[int, int | None]] = set()
        node_addrs = {block.addr for block in ail_graph}
        ret_reg_offset = self.project.arch.ret_offset
        returns_value = self._function_returns_value(ail_graph)

        def _tail_call_target(target) -> Function | None:
            if not isinstance(target, ailment.Expr.Const) or not isinstance(target.value, int):
                return None
            addr = target.value
            if addr == self.function.addr or addr in self.function.block_addrs_set or addr in node_addrs:
                return None
            if not self.kb.functions.contains_addr(addr):
                return None
            return self.kb.functions.get_by_addr(addr)

        for block in list(ail_graph.nodes()):
            if not block.statements:
                continue
            last_stmt = block.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.Jump):
                slots = [("target", last_stmt.target)]
            elif isinstance(last_stmt, ailment.Stmt.ConditionalJump):
                slots = [("true_target", last_stmt.true_target), ("false_target", last_stmt.false_target)]
            else:
                continue

            for slot_name, target in slots:
                target_func = _tail_call_target(target)
                if target_func is None:
                    continue
                assert isinstance(target, ailment.Expr.Const)
                if isinstance(last_stmt, ailment.Stmt.Jump):
                    self._set_tail_call_prototype(ail_graph, target_func, block.addr, last_stmt.tags["ins_addr"])
                call_tags = dict(last_stmt.tags)
                if self.project.arch.branch_delay_slot:
                    # the jump's delay slot (e.g., the epilogue's `addiu $sp`) runs before the callee
                    call_tags["sp_after_ins_addr"] = call_tags["ins_addr"] + self.project.arch.instruction_alignment
                call_expr = ailment.Expr.Call(self._ail_manager.next_atom(), target.copy(), **call_tags)
                ret_vvar = None
                if target_func.returning and returns_value and ret_reg_offset is not None:
                    ret_vvar = ailment.Expr.VirtualVariable(
                        self._ail_manager.next_atom(),
                        self.vvar_id_start,
                        self.project.arch.bits,
                        ailment.Expr.VirtualVariableCategory.REGISTER,
                        oident=ret_reg_offset,
                        **last_stmt.tags,
                    )
                    self.vvar_id_start += 1
                    call_stmt = ailment.Stmt.Assignment(
                        self._ail_manager.next_atom(), ret_vvar, call_expr, **last_stmt.tags
                    )
                else:
                    call_stmt = ailment.Stmt.SideEffectStatement(
                        self._ail_manager.next_atom(), call_expr, **last_stmt.tags
                    )

                if isinstance(last_stmt, ailment.Stmt.Jump):
                    call_block = block
                    block.statements[-1] = call_stmt
                else:
                    call_block = ailment.Block(self.new_block_addr(), 1, statements=[call_stmt])
                    ail_graph.add_edge(block, call_block)
                    setattr(
                        last_stmt,
                        slot_name,
                        ailment.Expr.Const(target.idx, call_block.addr, target.bits, **target.tags),
                    )

                call_blocks.add((call_block.addr, call_block.idx))
                if target_func.returning:
                    ret_exprs = [ret_vvar.copy()] if ret_vvar is not None else []
                    ret_stmt = ailment.Stmt.Return(self._ail_manager.next_atom(), ret_exprs, **last_stmt.tags)
                    ret_block = ailment.Block(self.new_block_addr(), 1, statements=[ret_stmt])
                    ail_graph.add_edge(call_block, ret_block, type="fake_return")

        return call_blocks

    def _set_tail_call_prototype(
        self, ail_graph: networkx.DiGraph, target_func: Function, callsite_block_addr: int, callsite_ins_addr: int
    ) -> None:
        """
        A tail jump resolved after calling-convention recovery has no call-site prototype. Recover one the way
        _recover_calling_conventions does for calls to a callee without a prototype: from the callee itself for
        SimProcedures and PLT stubs, else from another call of the callee in this function, else by analyzing the call
        site.
        """
        callsite_protos = self.kb.callsite_prototypes
        if target_func.calling_convention is not None and target_func.get_prototype(self.flavor) is not None:
            return
        if callsite_protos.has_prototype(callsite_block_addr, flavor=self.flavor):
            return

        if target_func.is_simprocedure or target_func.is_plt:
            cc = self.project.analyses.CallingConvention(
                target_func,
                fail_fast=self._fail_fast,  # type: ignore
                flavor=self.flavor,
            )
            if cc.cc is not None and cc.prototype is not None:
                callsite_protos.set_prototype(
                    callsite_block_addr, cc.cc, cc.prototype, manual=False, flavor=self.flavor
                )
            return

        for block in ail_graph:
            if not block.statements or not callsite_protos.has_prototype(block.addr, flavor=self.flavor):
                continue
            last_stmt = block.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.SideEffectStatement):
                call = last_stmt.expr
            elif isinstance(last_stmt, ailment.Stmt.Assignment):
                call = last_stmt.src
            else:
                continue
            if (
                isinstance(call, ailment.Expr.Call)
                and isinstance(call.target, ailment.Expr.Const)
                and call.target.value == target_func.addr
            ):
                callsite_protos.set_prototype(
                    callsite_block_addr,
                    callsite_protos.get_cc(block.addr, flavor=self.flavor),
                    callsite_protos.get_prototype(block.addr, flavor=self.flavor),
                    manual=False,
                    flavor=self.flavor,
                )
                return

        cc = self.project.analyses.CallingConvention(
            None,
            analyze_callsites=True,
            caller_func_addr=self.function.addr,
            callsite_block_addr=callsite_block_addr,
            callsite_insn_addr=callsite_ins_addr,
            fail_fast=self._fail_fast,  # type: ignore
            flavor=self.flavor,
        )
        if cc.cc is not None and cc.prototype is not None:
            callsite_protos.set_prototype(callsite_block_addr, cc.cc, cc.prototype, manual=False, flavor=self.flavor)

    def _function_returns_value(self, ail_graph: networkx.DiGraph) -> bool:
        """
        Whether the returns of this function carry a value: decided by its existing return statements, else by its
        prototype.
        """
        for block in ail_graph:
            for stmt in block.statements:
                if isinstance(stmt, ailment.Stmt.Return):
                    return bool(stmt.ret_exprs)
        proto = self.function.get_prototype(self.flavor)
        return proto is None or not isinstance(proto.returnty, SimTypeBottom)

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
            keep_referenced_arg_copies=self.flavor != Flavors.GO_FLAVOR,
            allow_global_dead_ass_elim=self.allow_global_dead_ass_elim,
            vm_context_layout=self._vm_context_layout or None,
            call_sp_adjustments=self._spt.call_sp_adjustments if self._spt is not None else None,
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
        simplify_changed_blocks: bool = False,
        **kwargs,
    ) -> tuple[bool, networkx.DiGraph]:
        """
        :param simplify_changed_blocks: Simplify the blocks that each pass changed. Only use it once all blocks
                                        have been simplified.
        :return: A tuple of (any simplifications were made and the graph was changed, the resulting AIL graph).
        """

        stmts_before: dict[ailment.Address, list[ailment.Statement]] | None = None
        if simplify_changed_blocks:
            stmts_before = {(block.addr, block.idx): list(block.statements) for block in ail_graph}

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
                max_duplicated_branch_stmts=self._max_duplicated_branch_stmts,
                **kwargs,
            )
            if a.out_graph:
                # use the new graph
                ail_graph = a.out_graph
                self.vvar_id_start = a.vvar_id_start
                simplified = True
                if stmts_before is not None:
                    changed_blocks = self._blocks_with_changed_statements(ail_graph, stmts_before)
                    if changed_blocks:
                        self._simplify_blocks(
                            ail_graph,
                            stack_pointer_tracker=self._spt,
                            preserve_vvar_ids=self._preserve_vvar_ids,
                            type_hints=self._type_hints,
                            only_blocks=changed_blocks,
                        )
                        addr_and_idx_to_blocks.clear()
                        addr_to_blocks.clear()
                        AILGraphWalker(ail_graph, _updatedict_handler).walk()
                    stmts_before = {(block.addr, block.idx): list(block.statements) for block in ail_graph}
            if stack_items is not None and a.stack_items:
                stack_items.update(a.stack_items)

        return simplified, ail_graph

    @staticmethod
    def _blocks_with_changed_statements(
        ail_graph: networkx.DiGraph, stmts_before: dict[ailment.Address, list[ailment.Statement]]
    ) -> set[ailment.Address]:
        """
        Find the blocks that are new or whose statements are no longer the same objects as in `stmts_before`.
        """

        changed: set[ailment.Address] = set()
        for block in ail_graph:
            key = block.addr, block.idx
            before = stmts_before.get(key)
            if (
                before is None
                or len(before) != len(block.statements)
                or any(a is not b for a, b in zip(before, block.statements))
            ):
                changed.add(key)
        return changed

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
            entry=self._entry_block(ail_graph),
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

    def _entry_block(self, ail_graph: networkx.DiGraph):
        """Get the entry block of the graph.

        Passes that rewrite the graph may replace the entry block with a block that has a different `idx`, or
        remove the entry block. In this case we match by address only, and then use the only node without
        predecessors.
        """
        addr, idx = self.entry_node_addr
        for bb in ail_graph:
            if (bb.addr, bb.idx) == (addr, idx):
                return bb
        by_addr = [bb for bb in ail_graph if bb.addr == addr]
        if len(by_addr) == 1:
            return by_addr[0]
        if by_addr:
            best = min(by_addr, key=lambda bb: (bb.idx is None, bb.idx or 0))
            l.warning("Entry block %#x has no idx %s; using idx %s.", addr, idx, best.idx)
            return best
        roots = [bb for bb in ail_graph if ail_graph.in_degree(bb) == 0]
        if len(roots) == 1:
            l.warning("Entry block %#x is gone from the graph; using the unique root %#x.", addr, roots[0].addr)
            return roots[0]
        raise AngrRuntimeError(
            f"cannot find the entry block {addr:#x} (idx {idx}) in a graph of "
            f"{len(ail_graph)} nodes with {len(roots)} roots"
        )

    @timethis
    def _transform_to_ssa_level1(
        self, ail_graph: networkx.DiGraph, func_args: set[ailment.Expr.VirtualVariable]
    ) -> networkx.DiGraph:
        ssailification = self.project.analyses[Ssailification].prep(fail_fast=self._fail_fast)(
            self.function,
            ail_graph,
            entry=self._entry_block(ail_graph),
            ail_manager=self._ail_manager,
            ssa_tmps=True,
            ssa_stackvars=True,
            stack_pointer_tracker=self._spt,
            func_args=func_args,
            vvar_id_start=self.vvar_id_start,
            flavor=self.flavor,
            # devirtualized VM code accesses its frame beyond the bounds of any C object
            frame_store_reach="side" if self.vm_deobfuscation else None,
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

    def _with_class_ids(self, vvar_ids: set[int] | None) -> set[int] | None:
        # return the vvar IDs together with the IDs that out-of-SSA renames them to
        if vvar_ids is None:
            return None
        mapping = self.vvar_to_vvar or {}
        return vvar_ids | {mapping[v] for v in vvar_ids if v in mapping}

    def _slot_bound_versions(self, ail_graph: networkx.DiGraph) -> set[int]:
        """
        Find the vvars of a devirtualized VM body that the decompiled text must keep in their own locations.

        These vvars are the versions of every stack slot that a frame read may read when the frame read is not a
        variable use, e.g., an indexed load or a callee that receives the address.
        These vvars also include every vvar without a definition, which is the value that its stack slot or register
        holds on entry.
        """
        blocks = {(block.addr, block.idx): block for block in ail_graph}
        succs = {(b.addr, b.idx): [(s.addr, s.idx) for s in ail_graph.successors(b)] for b in ail_graph}
        arch = self.project.arch
        bp = None if self.function.info.get("bp_as_gpr", False) else arch.bp_offset
        regs = tuple(off for off in (arch.sp_offset, bp) if off is not None)
        read = frame_read_vvars(blocks, succs, regs=regs)

        slots: dict[int, tuple[int, int]] = {}
        used: set[int] = set()
        defined: set[int] = set()

        taken: set[int] = set()
        taken_offsets: set[int] = set()

        class _VVars(AILBlockViewer):
            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                used.add(expr.varid)
                if expr.was_stack:
                    slots[expr.varid] = (expr.stack_offset, expr.stack_offset + expr.size)

            def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.op == "Reference" and isinstance(expr.operand, ailment.Expr.VirtualVariable):
                    taken.add(expr.operand.varid)
                return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

            def _handle_StackBaseOffset(self, expr_idx, expr, stmt_idx, stmt, block):
                if stmt is None or not stmt.tags.get("store_defined_version"):
                    taken_offsets.add(expr.offset)

        walker = _VVars()
        for block in ail_graph:
            walker.walk(block)
            for stmt in block.statements:
                for dst in (getattr(stmt, "dst", None), getattr(stmt, "ret_expr", None)):
                    if isinstance(dst, ailment.Expr.VirtualVariable):
                        defined.add(dst.varid)
                        if dst.was_stack:
                            slots[dst.varid] = (dst.stack_offset, dst.stack_offset + dst.size)
                defined.update((stmt.tags.get("clobber_stack_defs") or ())[0::3])

        extents = {slots[v] for v in read if v in slots}
        # a stack slot is read as memory when its store-defined version is a load of the stack slot
        extents |= {
            (stmt.dst.stack_offset, stmt.dst.stack_offset + stmt.dst.size)
            for block in ail_graph
            for stmt in block.statements
            if stmt.tags.get("store_defined_version")
        }
        # a stack slot whose address is taken is read and written through the pointer
        taken_extents = {slots[v] for v in taken if v in slots}
        taken_extents |= {(lo, hi) for lo, hi in slots.values() if any(lo <= off < hi for off in taken_offsets)}
        addressed = {v for v, (lo, hi) in slots.items() if any(a < hi and lo < b for a, b in taken_extents)}
        bound = {v for v, (lo, hi) in slots.items() if any(a < hi and lo < b for a, b in extents)}
        bound |= addressed
        bound |= used - defined
        # vvars that are read through their stack slots by a frame read, through their addresses, or on entry, and
        # vvars that a store defines and that are still tags
        self._memory_vvars = (
            set(read)
            | addressed
            | {v for v in slots if v not in defined}
            | {
                v
                for block in ail_graph
                for stmt in block.statements
                for v in (stmt.tags.get("clobber_stack_defs") or ())[0::3]
            }
        )
        return bound

    def _materialize_store_defined_versions(self, ail_graph: networkx.DiGraph) -> None:
        """
        Convert each used stack version that a store or a call defines into a statement right after the store or the
        call. The store or the call defines the version with a `clobber_stack_defs` entry, and the new statement loads
        the version from its stack slot.
        Unused versions stay as tags.
        """
        used: set[int] = set()

        class _Uses(AILBlockViewer):
            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                used.add(expr.varid)

        walker = _Uses()
        for block in ail_graph:
            walker.walk(block)
        bits = self.project.arch.bits
        endness = self.project.arch.memory_endness
        for block in ail_graph:
            new_stmts = []
            for stmt in block.statements:
                new_stmts.append(stmt)
                clobbers = stmt.tags.get("clobber_stack_defs")
                if not clobbers:
                    continue
                kept: list[int] = []
                loads = []
                ins_addr = stmt.tags.get("ins_addr")
                for i in range(0, len(clobbers), 3):
                    varid, offset, vbits = clobbers[i : i + 3]
                    if varid not in used:
                        kept.extend((varid, offset, vbits))
                        continue
                    dst = ailment.Expr.VirtualVariable(
                        self._ail_manager.next_atom(),
                        varid,
                        vbits,
                        ailment.Expr.VirtualVariableCategory.STACK,
                        oident=offset,
                        ins_addr=ins_addr,
                    )
                    src = ailment.Expr.Load(
                        self._ail_manager.next_atom(),
                        ailment.Expr.StackBaseOffset(self._ail_manager.next_atom(), bits, offset, ins_addr=ins_addr),
                        vbits // 8,
                        endness,
                        ins_addr=ins_addr,
                    )
                    loads.append(
                        ailment.Stmt.Assignment(
                            self._ail_manager.next_atom(), dst, src, ins_addr=ins_addr, store_defined_version=True
                        )
                    )
                if loads:
                    # other copies of the graph may share the statement, so we change the tags on a copy
                    retagged = stmt.copy()
                    if kept:
                        retagged.tags["clobber_stack_defs"] = kept
                    else:
                        retagged.tags.pop("clobber_stack_defs", None)
                    if isinstance(stmt, (ailment.Stmt.ConditionalJump, ailment.Stmt.Jump, ailment.Stmt.Return)):
                        # the definer is a call inside the last statement of the block, so we hoist the call
                        calls, retagged = self._hoist_calls(retagged)
                        new_stmts[-1:] = [*calls, *loads, retagged]
                    else:
                        new_stmts[-1] = retagged
                        new_stmts.extend(loads)
            if len(new_stmts) != len(block.statements):
                # copies of the graph share the statement lists, so we update the list in place
                block.statements[:] = new_stmts
        self._reload_unreached_store_defined_versions(ail_graph)

    def _reload_unreached_store_defined_versions(self, ail_graph: networkx.DiGraph) -> None:
        """
        A store-defined version is the value that its stack slot holds.
        When a phi source reads a store-defined version from a predecessor that the store does not dominate, we load
        the value from the stack slot there as a new version.
        """
        defs: dict[int, tuple[ailment.Block, int]] = {}
        for block in ail_graph:
            for idx, stmt in enumerate(block.statements):
                if stmt.tags.get("store_defined_version"):
                    defs[stmt.dst.varid] = block, idx
        if not defs:
            return
        dominates = self._block_dominance(ail_graph)

        def reload(vvar: ailment.Expr.VirtualVariable, ins_addr):
            varid = self.vvar_id_start
            self.vvar_id_start += 1
            bits = self.project.arch.bits
            dst = ailment.Expr.VirtualVariable(
                self._ail_manager.next_atom(), varid, vvar.bits, vvar.category, oident=vvar.oident, ins_addr=ins_addr
            )
            src = ailment.Expr.Load(
                self._ail_manager.next_atom(),
                ailment.Expr.StackBaseOffset(self._ail_manager.next_atom(), bits, vvar.stack_offset, ins_addr=ins_addr),
                vvar.size,
                self.project.arch.memory_endness,
                ins_addr=ins_addr,
            )
            return varid, ailment.Stmt.Assignment(
                self._ail_manager.next_atom(), dst, src, ins_addr=ins_addr, store_defined_version=True
            )

        def renamed(vvar: ailment.Expr.VirtualVariable, varid: int) -> ailment.Expr.VirtualVariable:
            return ailment.Expr.VirtualVariable(
                self._ail_manager.next_atom(), varid, vvar.bits, vvar.category, oident=vvar.oident, **vvar.tags
            )

        class _Uses(AILBlockViewer):
            def __init__(self):
                super().__init__()
                self.found: dict[int, ailment.Expr.VirtualVariable] = {}

            def _handle_Assignment(self, stmt_idx, stmt, block):
                self._handle_expr(1, stmt.src, stmt_idx, stmt, block)

            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.varid in defs:
                    self.found[expr.varid] = expr

        blocks = {(block.addr, block.idx): block for block in ail_graph}
        at_end: dict[ailment.Block, dict[int, tuple[int, ailment.Stmt.Statement]]] = defaultdict(dict)
        for block in list(ail_graph):
            new_stmts = []
            changed = False
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.Phi):
                    sources = []
                    for src, vvar in stmt.src.src_and_vvars:
                        pred = blocks.get(tuple(src)) if src is not None else None
                        if vvar is not None and vvar.varid in defs and pred is not None:
                            if not dominates(defs[vvar.varid][0], pred):
                                if vvar.varid not in at_end[pred]:
                                    at_end[pred][vvar.varid] = reload(vvar, pred.addr)
                                vvar = renamed(vvar, at_end[pred][vvar.varid][0])
                                changed = True
                        sources.append((src, vvar))
                    if changed:
                        stmt = ailment.Stmt.Assignment(
                            stmt.idx,
                            stmt.dst,
                            ailment.Expr.Phi(stmt.src.idx, stmt.src.bits, sources, **stmt.src.tags),
                            **stmt.tags,
                        )
                elif not stmt.tags.get("store_defined_version"):
                    viewer = _Uses()
                    viewer.walk_statement(stmt, block, idx)
                    for varid, vvar in viewer.found.items():
                        def_block, def_idx = defs[varid]
                        if (def_block is block and def_idx < idx) or (
                            def_block is not block and dominates(def_block, block)
                        ):
                            continue
                        new_id, load = reload(vvar, stmt.tags.get("ins_addr"))
                        new_stmts.append(load)

                        def _handle(expr_idx, expr, stmt_idx, stmt_, block_, old=varid, new=new_id):
                            return renamed(expr, new) if expr.varid == old else expr

                        rewriter = ailment.AILBlockRewriter()
                        rewriter.expr_handlers[ailment.Expr.VirtualVariable] = _handle
                        stmt = rewriter.walk_statement(stmt, block, idx) or stmt
                        changed = True
                new_stmts.append(stmt)
            if changed:
                block.statements[:] = new_stmts
        for block, loads in at_end.items():
            stmts = [load for _, load in loads.values()]
            last = block.statements[-1] if block.statements else None
            if isinstance(last, (ailment.Stmt.ConditionalJump, ailment.Stmt.Jump, ailment.Stmt.Return)):
                block.statements[-1:] = [*stmts, last]
            else:
                block.statements.extend(stmts)

    def _split_stale_slot_reads(self, ail_graph: networkx.DiGraph, bound: set[int]) -> None:
        """
        The versions of a stack slot that the decompiled text keeps at the offset of the stack slot are one C variable.
        A by-value read of a version is stale when bytes of the stack slot received the value of another version before
        the read. We give each stale read a temporary that is assigned where the version is defined.
        """
        vvars: dict[int, ailment.Expr.VirtualVariable] = {}

        class _Stack(AILBlockViewer):
            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.was_stack and expr.varid in bound:
                    vvars.setdefault(expr.varid, expr)

        collector = _Stack()
        for block in ail_graph:
            collector.walk(block)
        if not vvars:
            return
        extent = {v: (e.stack_offset, e.stack_offset + e.size) for v, e in vvars.items()}
        by_extent: defaultdict[tuple[int, int], list[int]] = defaultdict(list)
        for v, ext in extent.items():
            by_extent[ext].append(v)
        Ranges = tuple[tuple[int, int], ...]

        def merged(ranges) -> Ranges:
            out: list[tuple[int, int]] = []
            for lo, hi in sorted(r for r in ranges if r[0] < r[1]):
                if out and lo <= out[-1][1]:
                    out[-1] = (out[-1][0], max(out[-1][1], hi))
                else:
                    out.append((lo, hi))
            return tuple(out)

        def clipped(ranges, ext) -> Ranges:
            return merged((max(lo, ext[0]), min(hi, ext[1])) for lo, hi in ranges)

        def covered(ranges, covers) -> bool:
            covers = merged(covers)
            return all(any(a <= lo and hi <= b for a, b in covers) for lo, hi in ranges)

        def is_phi(stmt) -> bool:
            return isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.Phi)

        def insert_chain(expr, ext):
            # get the base and the written frame ranges of an Insert chain, where the ranges are None if one is unknown
            ranges = []
            while isinstance(expr, ailment.Expr.Insert):
                if ranges is not None and isinstance(expr.offset, ailment.Expr.Const) and expr.endness == "Iend_LE":
                    lo = ext[0] + expr.offset.value
                    ranges.append(((lo, lo + expr.value.size), expr.value))
                else:
                    ranges = None
                expr = expr.base
            return expr, ranges

        def transfer(stmt, dirty: dict[int, Ranges]) -> None:
            # `dirty` maps a version to the bytes of its stack slot that no longer hold the value of the version
            changes: list[tuple[Ranges, int | None, set[int]]] = []
            dst = getattr(stmt, "dst", None)
            if isinstance(dst, ailment.Expr.VirtualVariable) and dst.varid in extent and not is_phi(stmt):
                ext = extent[dst.varid]
                changed: Ranges = (ext,)
                same: set[int] = set()
                base, inserts = insert_chain(stmt.src, ext)
                if isinstance(base, ailment.Expr.VirtualVariable) and extent.get(base.varid) == ext:
                    if inserts is not None:
                        # the stack slot keeps the bytes of the base outside the inserted ranges
                        changed = merged([*dirty.get(base.varid, ()), *(r for r, _ in inserts)])
                        for r, value in inserts:
                            if (
                                isinstance(value, ailment.Expr.VirtualVariable)
                                and extent.get(value.varid) == r
                                and not dirty.get(value.varid)
                                and all(o is value or o[0][1] <= r[0] or r[1] <= o[0][0] for o in inserts if o[1] is not value)
                            ):
                                same.add(value.varid)
                changes.append((changed, dst.varid, same))
            elif isinstance(dst, ailment.Expr.VirtualVariable) and dst.varid in extent:
                # a phi names the value that the stack slot holds and writes nothing
                dirty.pop(dst.varid, None)
            ret = getattr(stmt, "ret_expr", None)
            if isinstance(ret, ailment.Expr.VirtualVariable) and ret.varid in extent:
                changes.append(((extent[ret.varid],), ret.varid, set()))
            clobbers = stmt.tags.get("clobber_stack_defs") or ()
            for i in range(0, len(clobbers), 3):
                changes.append((((clobbers[i + 1], clobbers[i + 1] + clobbers[i + 2] // 8),), None, set()))
            for changed, defined, same in changes:
                for ext, versions in by_extent.items():
                    add = clipped(changed, ext)
                    if not add:
                        continue
                    for u in versions:
                        if u != defined and u not in same:
                            dirty[u] = merged([*dirty.get(u, ()), *add])
                if defined is not None:
                    dirty.pop(defined, None)

        class _Uses(AILBlockViewer):
            # By-value reads of tracked versions. Each use has the atom idx, the version, the frame ranges that the
            # statement overwrites anyway, and the frame range that is read if the read is a part of the version.
            def __init__(self):
                super().__init__()
                self.uses: list[tuple[int, int, Ranges, tuple[int, int] | None]] = []

            def _handle_Assignment(self, stmt_idx, stmt, block):
                self._handle_expr(1, stmt.src, stmt_idx, stmt, block)

            def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.op == "Reference" and isinstance(expr.operand, ailment.Expr.VirtualVariable):
                    return None
                return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

            def _handle_Phi(self, expr_idx, expr, stmt_idx, stmt, block):
                return None

            def _handle_Insert(self, expr_idx, expr, stmt_idx, stmt, block):
                node = expr
                while isinstance(node, ailment.Expr.Insert):
                    self._handle_expr(1, node.offset, stmt_idx, stmt, block)
                    self._handle_expr(2, node.value, stmt_idx, stmt, block)
                    node = node.base
                if isinstance(node, ailment.Expr.VirtualVariable) and node.varid in extent:
                    _, inserts = insert_chain(expr, extent[node.varid])
                    self.uses.append((node.idx, node.varid, tuple(r for r, _ in inserts or ()), None))
                else:
                    self._handle_expr(0, node, stmt_idx, stmt, block)

            def _handle_Extract(self, expr_idx, expr, stmt_idx, stmt, block):
                base = expr.base
                if (
                    isinstance(base, ailment.Expr.VirtualVariable)
                    and base.varid in extent
                    and isinstance(expr.offset, ailment.Expr.Const)
                    and expr.endness == "Iend_LE"
                ):
                    lo = extent[base.varid][0] + expr.offset.value
                    self.uses.append((expr.idx, base.varid, (), (lo, lo + expr.size)))
                    return None
                return super()._handle_Extract(expr_idx, expr, stmt_idx, stmt, block)

            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.varid in extent:
                    self.uses.append((expr.idx, expr.varid, (), None))

        # a forward analysis that finds the bytes of the stack slot of each version that may hold another value
        def join(states) -> dict[int, Ranges]:
            out: dict[int, Ranges] = {}
            for state in states:
                for v, ranges in state.items():
                    out[v] = merged([*out.get(v, ()), *ranges])
            return out

        outs: dict[tuple, dict[int, Ranges]] = {}
        work = list(ail_graph)
        queued = set(work)
        while work:
            block = work.pop(0)
            queued.discard(block)
            dirty = join(outs.get((pred.addr, pred.idx), {}) for pred in ail_graph.predecessors(block))
            for stmt in block.statements:
                transfer(stmt, dirty)
            key = (block.addr, block.idx)
            if outs.get(key) != dirty:
                outs[key] = dirty
                for succ in ail_graph.successors(block):
                    if succ not in queued:
                        queued.add(succ)
                        work.append(succ)

        # A version without a definition is never stale because it is the value that the stack slot holds at the read.
        # We also do not treat a version as stale when its definition does not dominate the read.
        defined: dict[int, tuple[ailment.Block, int]] = {}
        for b in ail_graph:
            for i, st in enumerate(b.statements):
                for d in (getattr(st, "dst", None), getattr(st, "ret_expr", None)):
                    if isinstance(d, ailment.Expr.VirtualVariable):
                        defined[d.varid] = b, i
        dominates = self._block_dominance(ail_graph)
        blocks = {(b.addr, b.idx): b for b in ail_graph}

        def reaches(v: int, block, idx: int | None) -> bool:
            # an `idx` of None means the end of the block
            def_block, def_idx = defined[v]
            if def_block is block:
                return idx is None or def_idx < idx
            return dominates(def_block, block)

        # The stale reads. Phi sources are read at the end of the predecessor.
        # (block, statement index) -> (version, the part read or None for all of it)
        Key = tuple[int, tuple[int, int] | None]
        stale: defaultdict[tuple, set[Key]] = defaultdict(set)
        stale_phi: defaultdict[tuple, set[tuple]] = defaultdict(set)
        wanted: set[Key] = set()
        for block in ail_graph:
            dirty = join(outs.get((pred.addr, pred.idx), {}) for pred in ail_graph.predecessors(block))
            for idx, stmt in enumerate(block.statements):
                key = (block.addr, block.idx, idx)
                if is_phi(stmt):
                    for src, vvar in stmt.src.src_and_vvars:
                        if (
                            vvar is not None
                            and src is not None
                            and vvar.varid in defined
                            and outs.get(tuple(src), {}).get(vvar.varid)
                            and tuple(src) in blocks
                            and reaches(vvar.varid, blocks[tuple(src)], None)
                        ):
                            stale_phi[key].add((tuple(src), vvar.varid))
                            wanted.add((vvar.varid, None))
                else:
                    viewer = _Uses()
                    viewer.walk_statement(stmt, block, idx)
                    for atom, v, covers, part in viewer.uses:
                        gone = dirty.get(v, ())
                        if part is not None:
                            gone = clipped(gone, part)
                        if v in defined and gone and not covered(gone, covers) and reaches(v, block, idx):
                            stale[key].add((v, part))
                            wanted.add((v, part))
                transfer(stmt, dirty)
        if not wanted:
            return

        # we create one temporary per version, or per part of a version that is read
        temps: dict[Key, ailment.Expr.VirtualVariable] = {}
        for v, part in sorted(wanted, key=lambda k: (k[0], k[1] or (0, 0), k[1] is not None)):
            varid = self.vvar_id_start
            self.vvar_id_start += 1
            temps[(v, part)] = ailment.Expr.VirtualVariable(
                self._ail_manager.next_atom(),
                varid,
                vvars[v].bits if part is None else (part[1] - part[0]) * self.project.arch.byte_width,
                ailment.Expr.VirtualVariableCategory.TMP,
                oident=varid,
                ins_addr=vvars[v].tags.get("ins_addr"),
            )
        parts_of: defaultdict[int, list[Key]] = defaultdict(list)
        for k in temps:
            parts_of[k[0]].append(k)

        def temp_of(k: Key) -> ailment.Expr.VirtualVariable:
            t = temps[k]
            return ailment.Expr.VirtualVariable(
                self._ail_manager.next_atom(), t.varid, t.bits, t.category, oident=t.oident, **t.tags
            )

        def copies_of(v: int, ins_addr) -> list[ailment.Stmt.Assignment]:
            out = []
            e = vvars[v]
            for k in parts_of[v]:
                src = ailment.Expr.VirtualVariable(
                    self._ail_manager.next_atom(), e.varid, e.bits, e.category, oident=e.oident, ins_addr=ins_addr
                )
                if k[1] is not None:
                    offset = ailment.Expr.Const(self._ail_manager.next_atom(), k[1][0] - extent[v][0], self.project.arch.bits)
                    src = ailment.Expr.Extract(
                        self._ail_manager.next_atom(), temps[k].bits, src, offset, "Iend_LE", ins_addr=ins_addr
                    )
                out.append(ailment.Stmt.Assignment(self._ail_manager.next_atom(), temp_of(k), src, ins_addr=ins_addr))
            return out

        class _Rewriter(ailment.AILBlockRewriter):
            # we use versions and parts as targets because expressions of different widths can share an idx
            targets: set[Key] = set()

            def _handle_Assignment(self, stmt_idx, stmt, block):
                src = self._handle_expr(1, stmt.src, stmt_idx, stmt, block)
                if src is not stmt.src and src != stmt.src:
                    return ailment.Stmt.Assignment(stmt.idx, stmt.dst, src, **stmt.tags)
                return stmt

            def _handle_SideEffectStatement(self, stmt_idx, stmt, block):
                expr = self._handle_expr(0, stmt.expr, stmt_idx, stmt, block)
                if expr is not stmt.expr and expr != stmt.expr:
                    return ailment.Stmt.SideEffectStatement(
                        stmt.idx, expr, ret_expr=stmt.ret_expr, fp_ret_expr=stmt.fp_ret_expr, **stmt.tags
                    )
                return stmt

            def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.op == "Reference" and isinstance(expr.operand, ailment.Expr.VirtualVariable):
                    return expr
                return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

            def _handle_Extract(self, expr_idx, expr, stmt_idx, stmt, block):
                base = expr.base
                if (
                    isinstance(base, ailment.Expr.VirtualVariable)
                    and base.varid in extent
                    and isinstance(expr.offset, ailment.Expr.Const)
                    and expr.endness == "Iend_LE"
                ):
                    lo = extent[base.varid][0] + expr.offset.value
                    k = (base.varid, (lo, lo + expr.size))
                    if k in self.targets:
                        return temp_of(k)
                    # this is another part of the version, which the temporary of the whole version does not represent
                    return expr
                return super()._handle_Extract(expr_idx, expr, stmt_idx, stmt, block)

            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                k = (expr.varid, None)
                return temp_of(k) if k in self.targets else expr

        for block in ail_graph:
            new_stmts = []
            changed = False
            pending: list[int] = []
            phis_done = False
            for idx, stmt in enumerate(block.statements):
                if not phis_done and not is_phi(stmt) and not isinstance(stmt, ailment.Stmt.Label):
                    phis_done = True
                    for v in pending:
                        new_stmts.extend(copies_of(v, stmt.tags.get("ins_addr")))
                        changed = True
                    pending = []
                key = (block.addr, block.idx, idx)
                if key in stale:
                    rewriter = _Rewriter()
                    rewriter.targets = stale[key]
                    new_stmt = rewriter.walk_statement(stmt, block, idx)
                    if new_stmt is not None and new_stmt is not stmt:
                        stmt = new_stmt
                        changed = True
                elif key in stale_phi:
                    hits = stale_phi[key]
                    stmt = ailment.Stmt.Assignment(
                        stmt.idx,
                        stmt.dst,
                        ailment.Expr.Phi(
                            stmt.src.idx,
                            stmt.src.bits,
                            [
                                (src, temp_of((vv.varid, None)) if vv is not None and (tuple(src), vv.varid) in hits else vv)
                                for src, vv in stmt.src.src_and_vvars
                            ],
                            **stmt.src.tags,
                        ),
                        **stmt.tags,
                    )
                    changed = True
                new_stmts.append(stmt)
                for dst in (getattr(stmt, "dst", None), getattr(stmt, "ret_expr", None)):
                    if isinstance(dst, ailment.Expr.VirtualVariable) and dst.varid in parts_of:
                        if is_phi(stmt):
                            pending.append(dst.varid)
                        else:
                            new_stmts.extend(copies_of(dst.varid, stmt.tags.get("ins_addr")))
                        changed = True
            for v in pending:
                new_stmts.extend(copies_of(v, block.addr))
                changed = True
            if changed:
                block.statements[:] = new_stmts

    def _block_dominance(self, ail_graph: networkx.DiGraph):
        idom = networkx.immediate_dominators(ail_graph, self._entry_block(ail_graph))

        def dominates(a, b) -> bool:
            while b is not a:
                parent = idom.get(b)
                if parent is None or parent is b:
                    return False
                b = parent
            return True

        return dominates

    def _hoist_calls(self, stmt: ailment.Stmt.Statement) -> tuple[list[ailment.Stmt.Statement], ailment.Stmt.Statement]:
        """
        Move the calls inside a statement into assignments to new temporaries in evaluation order.
        """
        calls: list = []

        class _Calls(AILBlockViewer):
            def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
                calls.append(expr)

        _Calls().walk_statement(stmt, None, 0)
        hoisted = []
        for call in calls:
            varid = self.vvar_id_start
            self.vvar_id_start += 1
            tmp = ailment.Expr.VirtualVariable(
                self._ail_manager.next_atom(),
                varid,
                call.bits,
                ailment.Expr.VirtualVariableCategory.TMP,
                oident=varid,
                ins_addr=stmt.tags.get("ins_addr"),
            )
            replaced, new_stmt = stmt.replace(call, tmp)
            if not replaced:
                continue
            stmt = new_stmt
            hoisted.append(ailment.Stmt.Assignment(self._ail_manager.next_atom(), tmp, call, **call.tags))
        return hoisted, stmt

    @timethis
    def _collect_dephi_vvar_mapping_and_rewrite_blocks(
        self,
        ail_graph: networkx.DiGraph,
        arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]],
        final: bool = False,
    ) -> tuple[dict[int, int], set[int]]:
        # for VM code, we only do this on the graph that out-of-SSA sees, or the VM stage simplifies the copies away
        slot_bound = None
        if final and self.vm_deobfuscation:
            self._materialize_store_defined_versions(ail_graph)
            slot_bound = self._slot_bound_versions(ail_graph)
            self._split_stale_slot_reads(ail_graph, slot_bound)
        else:
            self._memory_vvars = None
        self._slot_bound_vvars = slot_bound
        dephication = self.project.analyses.GraphDephicationVVarMapping(
            self.function,
            ail_graph,
            self._ail_manager,
            fail_fast=self._fail_fast,
            entry=self._entry_block(ail_graph),
            vvar_id_start=self.vvar_id_start,
            arg_vvars=[arg_vvar for arg_vvar, _ in arg_vvars.values()],
            slot_bound_vvars=slot_bound,
            sized_copies=self.vm_deobfuscation,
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
        only_blocks: set[tuple[int, int | None]] | None = None,
    ):
        """
        Simplify all function call statements, or only those ending the blocks in only_blocks.
        """

        rd = (
            self._compute_reaching_definitions(func_args=func_args, use_callee_saved_regs_at_return=False)
            if func_args is not None
            else None
        )

        stackarg_offset_manager = StackArgOffsetManager(self.project.arch.bits)
        removed_vvar_ids = set()

        def _handler(block):
            nonlocal stackarg_offset_manager, removed_vvar_ids
            if only_blocks is not None and (block.addr, block.idx) not in only_blocks:
                return None
            csm = CallSiteMaker(
                self.project,
                block,
                reaching_definitions=rd,
                stack_pointer_tracker=stack_pointer_tracker,
                ail_manager=self._ail_manager,
                x87_call_ftop=self._x87_call_ftop,
                flavor=self.flavor,
                calls_as_rets=self.calls_as_rets,
            )
            stackarg_offset_manager.merge(csm.stackarg_offset_manager)
            if csm.removed_vvar_ids:
                removed_vvar_ids |= csm.removed_vvar_ids
            if csm.result_block and csm.result_block == block and block_variadic_tags(csm.result_block) != (
                block_variadic_tags(block)
            ):
                # block equality ignores tags, e.g., a variadic call that is now resolved to no variadic argument
                return csm.result_block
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

    def _make_late_variadic_callsites(self) -> None:
        """
        Determine the variadic arguments of calls whose format strings only become constants after stack variables
        are converted to SSA and simplified.
        We only rewrite a call if every variadic argument resolves to a variable or a stack slot.
        """
        from .variadic_call_reads import is_unresolved_variadic_call  # pylint:disable=import-outside-toplevel

        def _call_of(block):
            stmt = block.statements[-1] if block.statements else None
            expr = stmt.expr if isinstance(stmt, ailment.Stmt.SideEffectStatement) else getattr(stmt, "src", None)
            return expr if isinstance(expr, ailment.Expr.Call) else None

        candidates = {
            block for block in self._ail_graph if (call := _call_of(block)) is not None and is_unresolved_variadic_call(call)
        }
        if not candidates:
            return
        rd = self._compute_reaching_definitions(func_args=self.func_args)
        changed = False

        def _handler(block):
            nonlocal changed
            if block not in candidates:
                return None
            old_call = _call_of(block)
            csm = CallSiteMaker(
                self.project,
                block,
                reaching_definitions=rd,
                stack_pointer_tracker=self._spt,
                ail_manager=self._ail_manager,
                x87_call_ftop=self._x87_call_ftop,
                flavor=self.flavor,
                calls_as_rets=self.calls_as_rets,
            )
            new_block = csm.result_block
            new_call = _call_of(new_block) if new_block is not None else None
            if new_call is None or is_unresolved_variadic_call(new_call):
                return None
            added = (new_call.args or [])[len(old_call.args or []) :]
            # the call is also resolved when the format string takes no argument and nothing is added
            if any(isinstance(arg, ailment.Expr.Register) for arg in added):
                return None
            self._stackarg_offset_manager.merge(csm.stackarg_offset_manager)
            changed = True
            return new_block

        AILGraphWalker(self._ail_graph, _handler, replace_nodes=True).walk()
        if changed:
            self._stackarg_offset_manager.update_stackoff_vvars(self._compute_reaching_definitions(func_args=self.func_args))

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

    def _mixed_vvar_sizes(self, ail_graph: networkx.DiGraph, vvar2vvar: dict[int, int]) -> dict[int, int] | None:
        """
        For VM code, out-of-SSA may give one variable to register vvars and temporary vvars of different sizes, e.g.,
        a phi over a narrower version of a stack slot.
        Return the widest size of each of these variables, keyed by the mapped vvar ID.
        """
        if not (self.vm_deobfuscation and self._slot_bound_vvars is not None):
            return None
        sizes: defaultdict[int, set[int]] = defaultdict(set)

        class _Sizes(AILBlockViewer):
            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.was_reg or expr.was_tmp:
                    sizes[vvar2vvar.get(expr.varid, expr.varid)].add(expr.size)

        viewer = _Sizes()
        for block in ail_graph:
            viewer.walk(block)
            for stmt in block.statements:
                for dst in (getattr(stmt, "dst", None), getattr(stmt, "ret_expr", None)):
                    if isinstance(dst, ailment.Expr.VirtualVariable):
                        viewer._handle_VirtualVariable(0, dst, 0, stmt, block)
        return {varid: max(s) for varid, s in sizes.items() if len(s) > 1}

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
        # the arguments may be declared while the return type is a guess
        args_declared = existing_proto is not None and self.function.is_prototype_args_groundtruth_for(self.flavor)

        variables = self.kb.dec_variables[self.function.addr]
        func_args: list[SimType] = []
        for idx, arg in enumerate(arg_list):
            if args_declared and existing_proto is not None and idx < len(existing_proto.args):
                func_args.append(existing_proto.args[idx])
                continue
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
        if self.project.arch.name == "X86" and not args_declared:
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
        tmp_kb.register_plugin("labels", self.kb.labels)
        stack_region_vars = self._seed_stack_regions(vvar2vvar, ail_graph, arg_vvars)
        cfti = CrossFunctionTypeInference(self.project, self.kb, self.function, self.flavor)
        cfti.populate_global_variables(tmp_kb.variables.get_global_manager(self.flavor))
        vr = self.project.analyses.VariableRecoverySSA(
            self.function,  # pylint:disable=unused-variable
            fail_fast=self._fail_fast,  # type: ignore
            func_graph=ail_graph,
            entry_node_addr=self.entry_node_addr,
            kb=tmp_kb,  # type: ignore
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
            vvar_sizes=self._mixed_vvar_sizes(ail_graph, vvar2vvar),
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
                    if self.function.is_prototype_args_groundtruth_for(self.flavor) or (
                        isinstance(arg_type, (SimTypeFloat, SimTypeDouble)) and not is_fp_reg_arg
                    ):
                        for tv in vr.var_to_typevars[variable]:
                            groundtruth[tv] = arg_type

        # we use the union struct that callers pushed into an argument as the type of the argument, unless the prototype
        # already provides the type
        for arg_i, (_, variable) in arg_vvars.items():
            if any(tv in groundtruth for tv in vr.var_to_typevars[variable]):
                continue
            pushed = cfti.pushed_union_for_argument(arg_i)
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
                tp.update_generated_structs(self.function.addr)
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
                # we must record the own layouts of arguments before we merge layouts across functions
                cfti.record_own_argument_layouts(arg_vvars, var_manager, vr)
                cfti.unify_callee_argument_structs(vr, var_manager, arg_vvars, cfti.value_sources(ail_graph))
                cfti.register_referenced_union_structs(
                    var_manager, vr, tp.simtypes_solution.values() if tp.simtypes_solution else ()
                )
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
            entry=self._entry_block(ail_graph),
            arg_vvars=[vvar for vvar, _ in arg_vvars.values()],
            # all versions of an address-taken stack slot are one C variable, so only reads of their values conflict
            references_are_uses=False,
        )
        if arg_vvars is not None:
            for vvar, var in arg_vvars.values():
                var_manager.record_variable(ExternalCodeLocation(), var, 0, atom=vvar)
        var_manager.unify_variables(
            interference=liveness.interference_graph(vvar_ids=var_manager.same_offset_stack_vvarids()),
            vvar_classes=self.vvar_to_vvar,
            slot_vvars=self._with_class_ids(self._slot_bound_vvars),
            memory_vvars=self._with_class_ids(self._memory_vvars),
        )
        var_manager.assign_unified_variable_names(
            labels=self.kb.labels,
            arg_names=list(func_proto.arg_names) if (func_proto := self.function.get_prototype(self.flavor)) else None,
            reset=self._reset_variable_names,
            func_blocks=list(ail_graph),
        )
        if self.vm_deobfuscation and self._slot_bound_vvars is not None:
            self._widen_narrow_stack_types(var_manager)
            self._one_array_type_per_variable(var_manager)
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
        self._stack_vvar_struct_cover = {}
        self._stack_vvars_outside_struct = {}
        self._pending_stack_memory_members = []
        for block in ail_graph.nodes():
            self._link_variables_on_block(block, tmp_kb)
        self._map_stack_vvars_to_struct_members(ail_graph, liveness)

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

    def _widen_narrow_stack_types(self, variable_manager: VariableManagerInternal) -> None:
        """
        For VM code, a stack variable or a temporary is printed by name for every access of its full size.
        A scalar type that is narrower than the variable would declare fewer bytes than these accesses use, so we
        change the type to an unsigned integer of the size of the variable.
        """
        arch = self.project.arch
        by_size = {
            1: SimTypeChar,
            2: SimTypeShort,
            4: SimTypeInt,
            8: SimTypeLong if arch.sizeof["long"] == 64 else SimTypeLongLong,
        }
        # temporaries are register variables whose offsets are above the registers of the architecture
        temporaries = [
            var
            for var in variable_manager.get_variables(sort="reg")
            if isinstance(var, SimRegisterVariable) and var.reg >= 4096
        ]
        for var in [*variable_manager.get_variables(sort="stack"), *temporaries]:
            ty = variable_manager.get_variable_type(var)
            if ty is None or not var.size or isinstance(ty, (SimStruct, SimTypeArray, SimCppClass, SimTypeBottom)):
                continue
            if ty.size is None or ty.size >= var.size * arch.byte_width:
                continue
            if var.size in by_size:
                wide = by_size[var.size](signed=False).with_arch(arch)
            else:
                wide = SimTypeNum(var.size * arch.byte_width, signed=False).with_arch(arch)
            variable_manager.variable_to_types[var] = wide

    @staticmethod
    def _one_array_type_per_variable(variable_manager: VariableManagerInternal) -> None:
        """
        For VM code, the SSA variables of one stack variable are typed one by one, while the declaration shows only one
        of the types.
        When some of the SSA variables are arrays, the arrays and the SSA variables that are read as one wide integer
        all take the array type with the smallest element.
        """
        groups: defaultdict[SimVariable, list[SimVariable]] = defaultdict(list)
        for var in variable_manager.get_variables(sort="stack"):
            unified = variable_manager.unified_variable(var)
            if unified is not None:
                groups[unified].append(var)
        for unified, members in groups.items():
            types = {var: variable_manager.get_variable_type(var) for var in {unified, *members}}
            arrays = [ty for ty in types.values() if isinstance(ty, SimTypeArray) and ty.elem_type.size and ty.size]
            if not arrays:
                continue
            chosen = min(arrays, key=lambda ty: (ty.elem_type.size, -(ty.length or 0), repr(ty)))
            for var, ty in types.items():
                # an integer that is wider than any register is the whole array read at once
                wide = not isinstance(ty, (SimStruct, SimTypeArray)) and var.size > 16
                if ty is not chosen and (isinstance(ty, SimTypeArray) or wide):
                    variable_manager.variable_to_types[var] = chosen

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

    def _stack_complex_type_covering(self, stack_offset: int, size: int) -> tuple[int, SimStackVariable] | None:
        idx = bisect.bisect_right(self._stack_complex_type_offsets, stack_offset)
        if idx == 0:
            return None
        base_offset = self._stack_complex_type_offsets[idx - 1]
        the_var, the_size = self._stack_complex_types[base_offset]
        if stack_offset + size > base_offset + the_size:
            return None
        return base_offset, the_var

    def _map_stackvar_to_struct_member(
        self,
        variable_manager: VariableManagerInternal,
        expr_or_stmt: ailment.Expr.Expression | ailment.Stmt.Statement,
        variable: SimVariable,
        stack_offset: int,
        size: int,
    ) -> bool:
        """
        Map a stack memory access that falls inside a struct- or array-typed stack variable to a member access of that
        variable.
        """
        cover = self._stack_complex_type_covering(stack_offset, size)
        if cover is None:
            return False
        base_offset, the_var = cover
        unified = variable_manager.unified_variable(variable)
        if unified is not None and unified is variable_manager.unified_variable(the_var):
            # an access to the variable itself
            return False
        self.variable_map.set_struct_member(expr_or_stmt, the_var, stack_offset - base_offset)
        return True

    def _note_stack_memory_access(
        self,
        variable_manager: VariableManagerInternal,
        atom: ailment.Expr.Expression | ailment.Stmt.Statement,
        addr: ailment.Expr.Expression,
        variable: SimStackVariable,
        stack_offset: int,
        size: int,
    ) -> None:
        """
        Record a stack memory access.
        We map the access to a struct member in `_map_pending_stack_memory_members()`, after we know how the vvars of
        its variable and the vvars whose addresses it uses are rendered.
        """
        finder = _StackReferenceCollector()
        finder.walk_expression(addr)
        self._pending_stack_memory_members.append(
            (variable_manager, atom, variable, stack_offset, size, frozenset(finder.varids))
        )

    def _note_stack_vvar_in_struct(
        self,
        variable_manager: VariableManagerInternal,
        vvar: ailment.Expr.VirtualVariable,
        variable: SimStackVariable,
        offset: int | None,
    ) -> None:
        """
        Record an occurrence of a stack vvar that is inside a struct- or array-typed stack variable.
        We decide the mapping of each vvar in `_map_stack_vvars_to_struct_members()` after all occurrences are known.
        """
        stack_offset = variable.offset + (offset or 0)
        if (
            stack_offset != vvar.stack_offset
            and variable.size
            and variable.offset <= vvar.stack_offset
            and vvar.stack_offset + vvar.size <= variable.offset + variable.size
        ):
            # the variable covers the whole region that the vvar is in, so we use the stack offset of the vvar
            stack_offset = vvar.stack_offset
        cover = self._stack_complex_type_covering(stack_offset, vvar.size)
        info = self._stack_vvar_struct_cover.get(vvar.varid)
        unified = variable_manager.unified_variable(variable)
        if cover is None:
            self._stack_vvars_outside_struct.setdefault(vvar.varid, set()).add(
                unified if unified is not None else variable
            )
            return
        base_offset, the_var = cover
        # only an occurrence at the base offset is the variable itself, and any other access is a member access
        is_self = (
            stack_offset == base_offset
            and unified is not None
            and unified is variable_manager.unified_variable(the_var)
        )
        # the occurrence must be at the stack offset of its variable
        consistent = vvar.stack_offset == stack_offset
        if info is None:
            info = self._stack_vvar_struct_cover[vvar.varid] = [
                base_offset,
                stack_offset,
                vvar.size,
                set(),
                consistent,
                [],
                set(),
            ]
        elif info[:3] != [base_offset, stack_offset, vvar.size] or not consistent:
            info[4] = False
        info[3].add(is_self)
        info[5].append(vvar)
        if not is_self:
            info[6].add(unified if unified is not None else variable)

    def _map_stack_vvars_to_struct_members(self, ail_graph: networkx.DiGraph, liveness) -> None:
        """
        Map stack vvars inside struct- or array-typed stack variables to member accesses.

        We decide for a whole group of vvars at once. A group contains the vvars of a phi congruence class, which get
        one ID from dephication, and the vvars that share a variable.
        We only map a group when none of its vvars overlaps an older vvar that is rendered as the same struct and whose
        bytes are still read after the newer vvar writes them.
        Taking the address of the older vvar is not a read.
        """
        infos = self._stack_vvar_struct_cover
        mapped: set[int] = set()
        if not infos:
            self._map_pending_stack_memory_members(infos, mapped)
            return

        parent: dict[int, int] = {}

        def find(v: int) -> int:
            parent.setdefault(v, v)
            while parent[v] != v:
                parent[v] = parent[parent[v]]
                v = parent[v]
            return v

        for block in ail_graph:
            for stmt in block.statements:
                if is_phi_assignment(stmt):
                    for _, src in stmt.src.src_and_vvars:
                        if src is not None:
                            parent[find(src.varid)] = find(stmt.dst.varid)
        classes: defaultdict[int, list[int]] = defaultdict(list)
        for varid in infos:
            classes[find(varid)].append(varid)

        blocks = {(b.addr, b.idx): b for b in ail_graph}
        deflocs = get_vvar_deflocs(ail_graph.nodes)
        entry = blocks.get(self.entry_node_addr)
        idoms = networkx.immediate_dominators(ail_graph, entry) if entry is not None else {}

        # a vvar that is only defined by taking its address is defined at its first reference
        ref_deflocs: dict[int, tuple[tuple[int, int], int]] = {}
        # vvars that are read without any definition, which is broken SSA, represent the value that the slot holds
        undefined_values: set[int] = set()
        undefined = {v for v in infos if v not in deflocs}
        # The statements that read each vvar as a value. A phi reads its sources at the end of the source blocks.
        # varid -> block -> statement indices
        value_uses: defaultdict[int, defaultdict[tuple[int, int], list[int]]] = defaultdict(lambda: defaultdict(list))
        finder = _StackReferenceCollector()
        for block in GraphUtils.quasi_topological_sort_nodes(ail_graph):
            block_key = block.addr, block.idx
            for stmt_idx, stmt in enumerate(block.statements):
                if is_phi_assignment(stmt):
                    for src, vvar in stmt.src.src_and_vvars:
                        if vvar is not None and vvar.varid in infos:
                            src_key = (src[0], src[1]) if src is not None else block_key
                            value_uses[vvar.varid][src_key].append(len(blocks[src_key].statements))
                    continue
                finder.varids.clear()
                finder.values.clear()
                finder.walk_statement(stmt)
                for v in finder.varids & undefined:
                    ref_deflocs.setdefault(v, (block_key, stmt_idx))
                undefined_values |= finder.values & undefined
                for v in finder.values & infos.keys():
                    value_uses[v][block_key].append(stmt_idx)

        def defloc(v: int) -> tuple[tuple[int, int], int] | None:
            # None means that the vvar is an argument, which is defined before the function body
            loc = deflocs.get(v)
            if loc is None:
                return ref_deflocs.get(v)
            if loc[1].block_addr is None or loc[1].is_extern:
                return None
            return (loc[1].block_addr, loc[1].block_idx), loc[1].stmt_idx

        def dominates(d0, d1) -> bool:
            if d0 is None:
                return True
            if d1 is None:
                return False
            if d0[0] == d1[0]:
                return d0[1] < d1[1]
            node, target = blocks.get(d1[0]), blocks.get(d0[0])
            while node is not None and node is not target:
                up = idoms.get(node)
                node = None if up is node else up
            return node is not None

        live_after_cache: dict[int, VVarSet | None] = {}

        def live_after_def(v: int):
            if v not in live_after_cache:
                d = defloc(v)
                live = None
                if d is not None and d[0] in liveness.model.live_outs:
                    live = liveness.model.live_outs[d[0]].copy()
                    collector = VVarUsesCollector()
                    for stmt in reversed(blocks[d[0]].statements[d[1] + 1 :]):
                        defs = list(stmt.tags.get("extra_defs", [])) + clobber_def_ids(stmt)
                        if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(
                            stmt.dst, ailment.Expr.VirtualVariable
                        ):
                            defs.append(stmt.dst.varid)
                        elif isinstance(stmt, ailment.Stmt.SideEffectStatement) and isinstance(
                            stmt.ret_expr, ailment.Expr.VirtualVariable
                        ):
                            defs.append(stmt.ret_expr.varid)
                        for def_varid in defs:
                            live.discard(def_varid)
                        if is_phi_assignment(stmt):
                            continue
                        collector.reset()
                        collector.walk_statement(stmt)
                        live |= collector.vvars
                live_after_cache[v] = live
            return live_after_cache[v]

        def holds_older_live_value(older: int, newer: int) -> bool:
            if older in undefined_values or newer in undefined_values:
                return False
            d_newer, d_older = defloc(newer), defloc(older)
            if d_newer is None:
                # `newer` is an argument, and nothing is older than an argument
                return False
            # liveness treats a vvar that is defined by a reference as live from the function entry
            if older in ref_deflocs and not dominates(d_older, d_newer):
                return False
            if d_older is not None and dominates(d_newer, d_older):
                return False
            live = live_after_def(newer)
            if live is not None and older not in live:
                return False
            return any(read_after_def(older, d_newer, d_older, lo, hi) for lo, hi in written_ranges(newer, older))

        def written_ranges(newer: int, older: int) -> list[tuple[int, int]]:
            """
            Get the stack bytes in which `newer` may differ from `older`.
            When `newer` is defined by inserting values into `older`, only the inserted bytes may differ.
            """
            n_lo, n_size = infos[newer][1], infos[newer][2]
            loc = deflocs.get(newer)
            if loc is not None and loc[1].block_addr is not None and loc[1].stmt_idx is not None:
                stmt = blocks[(loc[1].block_addr, loc[1].block_idx)].statements[loc[1].stmt_idx]
                if isinstance(stmt, ailment.Stmt.Assignment):
                    src = stmt.src
                    ranges = []
                    while isinstance(src, ailment.Expr.Insert) and isinstance(src.offset, ailment.Expr.Const):
                        ranges.append((n_lo + src.offset.value, n_lo + src.offset.value + src.value.bits // 8))
                        src = src.base
                    if (
                        ranges
                        and isinstance(src, ailment.Expr.VirtualVariable)
                        and src.varid == older
                        and infos[older][1] == n_lo
                        and infos[older][2] == n_size
                    ):
                        return ranges
            return [(n_lo, n_lo + n_size)]

        read_cache: dict[tuple, bool] = {}
        overlap_cache: dict[tuple, dict[tuple[int, int], list[int]]] = {}

        def overlapping_value_uses(older: int, lo: int, hi: int) -> dict[tuple[int, int], list[int]]:
            """
            Get the value reads of `older` that touch the stack bytes `[lo, hi)`.
            """
            key = older, lo, hi
            if key not in overlap_cache:
                o_lo, o_size = infos[older][1], infos[older][2]
                result: dict[tuple[int, int], list[int]] = {}
                for block_key, stmt_idxs in value_uses.get(older, {}).items():
                    stmts = blocks[block_key].statements
                    kept = []
                    for i in stmt_idxs:
                        ranges: list[tuple[int, int]] = []
                        if i >= len(stmts):
                            # the read is a phi in a successor
                            ranges.append((0, o_size))
                        else:
                            _stack_vvar_read_ranges(stmts[i], older, o_size, ranges)
                        if any(o_lo + a < hi and lo < o_lo + b for a, b in ranges):
                            kept.append(i)
                    if kept:
                        result[block_key] = kept
                overlap_cache[key] = result
            return overlap_cache[key]

        def read_after_def(older: int, d_newer, d_older, lo: int, hi: int) -> bool:
            """
            Check whether the bytes `[lo, hi)` of the value of `older` are read on some path from `d_newer` before
            `older` is defined again.
            """
            key = older, d_newer, lo, hi
            if key in read_cache:
                return read_cache[key]
            uses = overlapping_value_uses(older, lo, hi)
            result = False
            if uses:
                start, start_idx = d_newer
                seen = set()
                queue = [(start, start_idx + 1, None)]
                while queue and not result:
                    block_key, lo_idx, hi_idx = queue.pop()
                    if d_older is not None and d_older[0] == block_key and d_older[1] >= lo_idx:
                        hi_idx = d_older[1] if hi_idx is None else min(hi_idx, d_older[1])
                    if any(lo_idx <= i and (hi_idx is None or i <= hi_idx) for i in uses.get(block_key, ())):
                        result = True
                        break
                    if hi_idx is not None or block_key not in blocks:
                        continue
                    for succ in ail_graph.successors(blocks[block_key]):
                        succ_key = succ.addr, succ.idx
                        if succ_key in seen:
                            continue
                        seen.add(succ_key)
                        # we are back at the definition of `newer`, so we only check the statements before it
                        queue.append((succ_key, 0, start_idx if succ_key == start else None))
            read_cache[key] = result
            return result

        # a class is rendered as the variable when all of its occurrences are the variable itself
        all_self = {v for m in classes.values() if all(infos[v][3] == {True} for v in m) for v in m}
        # base offset -> byte ranges rendered as that variable, with their vvar IDs
        taken: defaultdict[int, list[tuple[int, int, int]]] = defaultdict(list)
        for varid in all_self:
            base, lo, size = infos[varid][:3]
            taken[base].append((lo, lo + size, varid))

        # group the other classes by the variables that their occurrences are linked to
        group_parent: dict = {}

        def group_find(k):
            group_parent.setdefault(k, k)
            while group_parent[k] != k:
                group_parent[k] = group_parent[group_parent[k]]
                k = group_parent[k]
            return k

        for varid, info in infos.items():
            if varid in all_self:
                continue
            for variable in info[6]:
                group_parent[group_find(("var", id(variable)))] = group_find(("class", find(varid)))
        groups: defaultdict = defaultdict(list)
        for varid in infos:
            if varid not in all_self:
                groups[group_find(("class", find(varid)))].append(varid)

        def conflicts(v: int, w: int, lo2: int, hi2: int) -> bool:
            lo = infos[v][1]
            return (
                lo2 < lo + infos[v][2]
                and lo < hi2
                and (holds_older_live_value(w, v) or holds_older_live_value(v, w))
            )

        for members in sorted((sorted(m) for m in groups.values()), key=lambda m: m[0]):
            if not all(infos[v][4] and v not in self._stack_vvars_outside_struct for v in members):
                continue
            by_class: defaultdict[int, list[int]] = defaultdict(list)
            for v in members:
                by_class[find(v)].append(v)
            if any(len({(infos[v][0], infos[v][1]) for v in cls}) != 1 for cls in by_class.values()):
                continue
            if any(conflicts(v, w, lo2, hi2) for v in members for lo2, hi2, w in taken[infos[v][0]]):
                continue
            if any(
                find(v) != find(w)
                and infos[v][0] == infos[w][0]
                and conflicts(v, w, infos[w][1], infos[w][1] + infos[w][2])
                for i, v in enumerate(members)
                for w in members[i + 1 :]
            ):
                continue
            for v in members:
                base, lo, size = infos[v][:3]
                the_var = self._stack_complex_types[base][0]
                taken[base].append((lo, lo + size, v))
                mapped.add(v)
                for vvar in infos[v][5]:
                    self.variable_map.set_struct_member(vvar, the_var, lo - base)
        self._map_pending_stack_memory_members(infos, mapped | all_self)
        self._stack_vvar_struct_cover = {}
        self._stack_vvars_outside_struct = {}

    def _map_pending_stack_memory_members(self, infos: dict[int, list], rendered_in_struct: set[int]) -> None:
        """
        Map the deferred Load and Store accesses.
        An access through the address of a stack vvar that stays its own variable is not a member access.
        An access to a variable that some stack vvar is rendered as is not a member access either.
        """
        own_variables = {id(var) for variables in self._stack_vvars_outside_struct.values() for var in variables}
        for v, info in infos.items():
            if v not in rendered_in_struct:
                own_variables.update(id(var) for var in info[6])
        for variable_manager, atom, variable, stack_offset, size, ref_varids in self._pending_stack_memory_members:
            if any(v in infos and v not in rendered_in_struct for v in ref_varids):
                continue
            unified = variable_manager.unified_variable(variable)
            if id(unified if unified is not None else variable) in own_variables:
                continue
            self._map_stackvar_to_struct_member(variable_manager, atom, variable, stack_offset, size)
        self._pending_stack_memory_members = []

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
                        self._note_stack_memory_access(
                            variable_manager, stmt, stmt.addr, var, var.offset + (offset or 0), stmt.size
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
                if expr.was_stack and isinstance(var, SimStackVariable) and isinstance(var.offset, int):
                    self._note_stack_vvar_in_struct(variable_manager, expr, var, offset)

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
                    self._note_stack_memory_access(
                        variable_manager, expr, expr.addr, var, var.offset + (offset or 0), expr.size
                    )

        elif isinstance(expr, ailment.Expr.BinaryOp):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = _pick_var_and_offset(variables)
                self._set_expr_variable(expr, var, offset)
            else:
                for operand in expr.operands:
                    if expr.op in ailment.Expr.FLOAT_OPS and isinstance(operand, ailment.Expr.Const):
                        # floating point constants aren't addresses
                        continue
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, operand)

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

    def _split_branch_likely_delay_slots(
        self, ail_graph: networkx.DiGraph[ailment.Block]
    ) -> networkx.DiGraph[ailment.Block]:
        """
        Split MIPS blocks that end in a branch-likely instruction (beql, bnel, etc.) into a head that ends with the
        branch and a tail that holds its delay slot.

        A branch-likely instruction only executes its delay slot when the branch is taken. libVEX lifts it as an exit to
        the instruction after the delay slot, followed by the delay slot, so the AIL block has a conditional jump in the
        middle and the statements after it only run on its false branch. The tail is placed at the address of the delay
        slot and jumps to the branch target.

        This pass runs before any SSA transformations.
        """

        if not self.project.arch.name.startswith("MIPS"):
            return ail_graph

        block_addrs = {block.addr for block in ail_graph}
        for block in list(ail_graph):
            cond_stmt_idx = next(
                (i for i, stmt in enumerate(block.statements[:-1]) if isinstance(stmt, ailment.Stmt.ConditionalJump)),
                None,
            )
            if cond_stmt_idx is None:
                continue
            cond_stmt = block.statements[cond_stmt_idx]
            assert isinstance(cond_stmt, ailment.Stmt.ConditionalJump)
            assert block.original_size is not None
            ins_addr = cond_stmt.tags["ins_addr"]
            tail_addr = ins_addr + 4
            # The branch and its delay slot must end the block, and only the delay slot may follow the jump. We do not
            # split a delay slot that transfers control or makes a call
            if block.addr + block.original_size != tail_addr + 4 or not all(
                stmt.tags["ins_addr"] == tail_addr
                and not isinstance(
                    stmt,
                    (
                        ailment.Stmt.Jump,
                        ailment.Stmt.ConditionalJump,
                        ailment.Stmt.Return,
                        ailment.Stmt.SideEffectStatement,
                    ),
                )
                and not (isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, Call))
                for stmt in block.statements[cond_stmt_idx + 1 :]
            ):
                continue
            if not isinstance(cond_stmt.true_target, ailment.Expr.Const) or not isinstance(
                cond_stmt.false_target, ailment.Expr.Const
            ):
                continue
            if ail_graph.has_edge(block, block):
                # a branch-likely to the start of its own block makes a single-block loop that leaves at the conditional
                # jump and runs the delay slot as the rest of its body. this is the shape of a lifted rep stosX, which
                # SSA and structuring already handle as a head-controlled loop
                continue
            branch_target = cond_stmt.false_target.value_int, cond_stmt.false_target_idx
            if not any((succ.addr, succ.idx) == branch_target for succ in ail_graph.succ[block]):
                # the branch leaves the function
                continue
            if tail_addr in block_addrs:
                l.warning("Cannot split the branch-likely block at %#x: %#x is taken.", block.addr, tail_addr)
                continue

            # tmps are block-local, so the tail recomputes the ones that the delay slot reads. this is only sound when
            # nothing but tmp assignments sits between their definitions and the conditional jump
            tmp_uses = TmpUsesCollector()
            tmp_uses.walk(block)
            tmps_read_at: defaultdict[int, set[int]] = defaultdict(set)
            for (tmp_idx, _), uselocs in tmp_uses.tmp_and_uselocs.items():
                for _, stmt_idx in uselocs:
                    tmps_read_at[stmt_idx].add(tmp_idx)
            tmp_def_at = {
                stmt.dst.tmp_idx: i
                for i, stmt in enumerate(block.statements[:cond_stmt_idx])
                if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.dst, ailment.Expr.Tmp)
            }
            copied_stmt_idxs: set[int] = set()
            worklist = [tmp for i in range(cond_stmt_idx + 1, len(block.statements)) for tmp in tmps_read_at[i]]
            while worklist:
                def_idx = tmp_def_at.get(worklist.pop())
                if def_idx is not None and def_idx not in copied_stmt_idxs:
                    copied_stmt_idxs.add(def_idx)
                    worklist.extend(tmps_read_at[def_idx])
            if copied_stmt_idxs and not all(
                isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.dst, ailment.Expr.Tmp)
                for stmt in block.statements[min(copied_stmt_idxs) : cond_stmt_idx]
            ):
                l.warning(
                    "Cannot split the branch-likely block at %#x: its delay slot reads tmps that cannot be recomputed.",
                    block.addr,
                )
                continue
            block_addrs.add(tail_addr)

            block_copy = block.deep_copy(self._ail_manager)
            tail = ailment.Block(
                tail_addr,
                4,
                statements=[
                    *(block_copy.statements[i] for i in sorted(copied_stmt_idxs)),
                    *block_copy.statements[cond_stmt_idx + 1 :],
                    ailment.Stmt.Jump(
                        self._ail_manager.next_atom(),
                        cond_stmt.false_target,
                        target_idx=cond_stmt.false_target_idx,
                        **cond_stmt.tags,
                    ),
                ],
            )
            if self._insert_labels:
                self._insert_block_label(tail)

            tail_target = ailment.Expr.Const(
                self._ail_manager.next_atom(), tail_addr, cond_stmt.false_target.bits, **cond_stmt.false_target.tags
            )
            head = block.copy(
                statements=[
                    *block.statements[:cond_stmt_idx],
                    ailment.Stmt.ConditionalJump(
                        cond_stmt.idx,
                        cond_stmt.condition,
                        cond_stmt.true_target,
                        tail_target,
                        true_target_idx=cond_stmt.true_target_idx,
                        **cond_stmt.tags,
                    ),
                ]
            )
            head.original_size = tail_addr - block.addr

            in_edges = list(ail_graph.in_edges(block, data=True))
            out_edges = list(ail_graph.out_edges(block, data=True))
            ail_graph.remove_node(block)
            for pred, _, data in in_edges:
                ail_graph.add_edge(pred, head, **data)
            for _, succ, data in out_edges:
                if (succ.addr, succ.idx) == branch_target:
                    ail_graph.add_edge(head, tail, **data)
                    ail_graph.add_edge(tail, succ, **data)
                    if (cond_stmt.true_target.value_int, cond_stmt.true_target_idx) != branch_target:
                        continue
                ail_graph.add_edge(head, succ, **data)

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
        if isinstance(expr, ailment.Expr.BinaryOp) and expr.op == BinaryOpKind.CmpF:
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
        bit extractions from CmpF results as the condition.  X87StatusWordSimplifier
        can simplify these ITE expressions into CmpEQ, but only if they remain as
        ITE expressions (not converted to diamond control flow).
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
        if isinstance(e, ailment.Expr.BinaryOp) and e.op in ailment.Expr.COMPARISON_OPS:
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
                    cond = ailment.Expr.UnaryOp(cond.idx, ailment.Expr.UnaryOpKind.Not, cond, bits=1, **cond.tags)
                conv = ailment.Expr.Convert(ite.idx, 1, ite.bits, False, cond, **ite.tags)
                stmts[i] = ailment.Stmt.Assignment(stmt.idx, stmt.dst, conv, **stmt.tags)
                changed = True
            if changed:
                block.statements = stmts

    def _lower_guarded_memory_accesses(self, block: ailment.Block) -> None:
        """
        Rewrite guarded loads and guarded stores into ITE expressions. VEX lifts conditional load and store
        instructions of ARM into guarded loads and stores, and the rest of the decompiler does not read the guards.
        """
        for idx, stmt in enumerate(block.statements):
            if isinstance(stmt, ailment.Stmt.Store) and stmt.guard is not None:
                old_value = ailment.Expr.Load(
                    self._ail_manager.next_atom(), stmt.addr, stmt.size, stmt.endness, **stmt.tags
                )
                data = ailment.Expr.ITE(self._ail_manager.next_atom(), stmt.guard, stmt.data, old_value, **stmt.tags)
                block.statements[idx] = ailment.Stmt.Store(
                    stmt.idx, stmt.addr, data, stmt.size, stmt.endness, **stmt.tags
                )
            elif isinstance(stmt, Assignment):
                src = stmt.src
                load = src.operand if isinstance(src, ailment.Expr.Convert) else src
                if not (isinstance(load, ailment.Expr.Load) and load.guard is not None and load.alt is not None):
                    continue
                value: Expression = ailment.Expr.Load(load.idx, load.addr, load.size, load.endness, **stmt.tags)
                if isinstance(src, ailment.Expr.Convert):
                    value = ailment.Expr.Convert(src.idx, src.from_bits, src.to_bits, src.is_signed, value, **stmt.tags)
                ite = ailment.Expr.ITE(self._ail_manager.next_atom(), load.guard, value, load.alt, **stmt.tags)
                block.statements[idx] = Assignment(stmt.idx, stmt.dst, ite, **stmt.tags)

    def _rewrite_thumb_skip_exits(self, ail_graph) -> None:
        """
        VEX lifts a conditional THUMB instruction that it cannot express with ITE expressions, such as `vldrgt`,
        into a conditional exit to the next instruction. The next instruction is in the same block when the CFG does
        not split the block there, and then the exit has no target block. We rewrite the register writes that the exit
        skips into ITE expressions and remove the exit.
        """
        for block in ail_graph:
            block_end = block.addr + block.original_size
            idx = 0
            while idx < len(block.statements) - 1:
                stmt = block.statements[idx]
                idx += 1
                if not (
                    isinstance(stmt, ailment.Stmt.ConditionalJump)
                    and isinstance(stmt.true_target, ailment.Expr.Const)
                    and block.addr & 1
                ):
                    continue
                ins_addr = stmt.tags["ins_addr"]
                target = stmt.true_target.value
                if not ins_addr < target < block_end:
                    continue
                # the skipped statements are the remaining statements of this instruction
                end = idx
                while end < len(block.statements) and block.statements[end].tags["ins_addr"] == ins_addr:
                    end += 1
                if end == len(block.statements) or block.statements[end].tags["ins_addr"] != target:
                    continue
                skipped = block.statements[idx:end]
                if not all(
                    isinstance(s, Assignment) and isinstance(s.dst, (Tmp, ailment.Expr.Register)) for s in skipped
                ):
                    continue
                new_stmts = []
                for s in skipped:
                    assert isinstance(s, Assignment)
                    if isinstance(s.dst, ailment.Expr.Register):
                        old_value = ailment.Expr.Register(
                            self._ail_manager.next_atom(), s.dst.reg_offset, s.dst.bits, **s.dst.tags
                        )
                        ite = ailment.Expr.ITE(
                            self._ail_manager.next_atom(), stmt.condition, old_value, s.src, **s.tags
                        )
                        s = Assignment(s.idx, s.dst, ite, **s.tags)
                    new_stmts.append(s)
                block.statements = block.statements[: idx - 1] + new_stmts + block.statements[end:]
                idx -= 1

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
                    if ite_ins_addr < block_addr:
                        # already part of the arms of the previous triangle
                        continue
                    block_addr = self._create_triangle_for_ite_expression(
                        ail_graph, block_addr, ite_ins_addr, block.addr
                    )
                    if block_addr is None or block_addr >= block.addr + block.original_size:
                        break
        # a triangle relifts its head from the binary, which brings a folded ITE back
        self._fold_bool_ites(ail_graph)

    def _is_it_predicated(self, ctx_addr: int, ins_addr: int) -> bool:
        """
        Whether the THUMB instruction at ins_addr is predicated by an IT instruction. Capstone tracks the IT state
        only within one disassembly run, so we disassemble from ctx_addr, the start of the enclosing block.
        """
        if not (is_arm_arch(self.project.arch) and ins_addr & 1) or ins_addr < ctx_addr:
            return False
        block = self.project.factory.block(ctx_addr, size=ins_addr - ctx_addr + 2)
        for insn in block.capstone.insns:
            if insn.address == ins_addr:
                return insn.insn.cc not in (capstone.arm.ARM_CC_AL, capstone.arm.ARM_CC_INVALID)
        return False

    def _lift_with_context(self, ctx_addr: int, end: int) -> ailment.Block | None:
        vex_block = self.project.factory.block(ctx_addr, size=end - ctx_addr, cross_insn_opt=False)
        if vex_block.size != end - ctx_addr:
            return None
        full = ailment.IRSBConverter.convert(vex_block.vex, self._ail_manager)
        self._lower_guarded_memory_accesses(full)
        return full

    def _relift_range(
        self, ctx_addr: int, start: int, end: int, take_true: bool | None = None, all_related: bool = False
    ) -> ailment.Block | None:
        """
        Lift [start, end) into an AIL block. A THUMB instruction that is lifted without its IT instruction loses its
        condition, so we lift THUMB code from `ctx_addr`, which is the start of the enclosing block, and drop the
        statements before `start`. With take_true, select the arm of the ITEs (see _select_ite_arms).
        """
        if not (is_arm_arch(self.project.arch) and start & 1):
            vex_block = self.project.factory.block(start, size=end - start, cross_insn_opt=False)
            block = ailment.IRSBConverter.convert(vex_block.vex, self._ail_manager)
            self._lower_guarded_memory_accesses(block)
            if take_true is not None and not self._select_ite_arms(block, take_true, all_related):
                return None
            return block

        full = self._lift_with_context(ctx_addr, end)
        if full is None:
            return None
        first = next((i for i, stmt in enumerate(full.statements) if stmt.tags["ins_addr"] >= start), None)
        if first is None:
            return None
        if take_true is not None:
            # select before inlining: the conditions of later IT instructions read registers that the earlier ones
            # overwrite, so they cannot be moved into a block of their own
            if not self._select_ite_arms(full, take_true, all_related, start_idx=first):
                return None
            self._remove_unused_tmp_defs(full, first)
        inliner = OuterTmpInliner(full.statements, first)
        stmts = [
            inliner.walk_statement(stmt, None, first + i)
            for i, stmt in enumerate(full.statements[first:])
            if not self._is_repeated_register_write(full.statements, first + i)
        ]
        if inliner.failed:
            return None
        return ailment.Block(start, end - start, statements=stmts)

    @staticmethod
    def _remove_unused_tmp_defs(block: ailment.Block, first: int) -> None:
        """
        Remove the tmp definitions from index `first` on that no statement uses, such as the conditions of the ITEs
        that _select_ite_arms resolved.
        """
        used: set[int] = set()

        class _TmpUses(AILBlockViewer):
            def _handle_Tmp(self, expr_idx, expr, stmt_idx, stmt, block):  # pylint:disable=unused-argument
                used.add(expr.tmp_idx)

        viewer = _TmpUses()
        stmts = list(block.statements)
        while True:
            used.clear()
            for idx, stmt in enumerate(stmts):
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, Tmp):
                    viewer._handle_expr(0, stmt.src, idx, stmt, None)
                else:
                    viewer.walk_statement(stmt, None, idx)
            kept = [
                stmt
                for idx, stmt in enumerate(stmts)
                if idx < first
                or not (isinstance(stmt, Assignment) and isinstance(stmt.dst, Tmp) and stmt.dst.tmp_idx not in used)
            ]
            if len(kept) == len(stmts):
                break
            stmts = kept
        block.statements = stmts

    @staticmethod
    def _is_repeated_register_write(statements: list[Statement], idx: int) -> bool:
        """
        Whether statements[idx] writes a register with the tmp that the previous write to the register used. VEX
        repeats the flag thunk of the last flag-setting instruction in every IT-predicated instruction.
        """
        stmt = statements[idx]
        if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, AILRegister) and isinstance(stmt.src, Tmp)):
            return False
        for prev in reversed(statements[:idx]):
            if isinstance(prev, Assignment) and isinstance(prev.dst, AILRegister):
                dst = prev.dst
                if dst.reg_offset == stmt.dst.reg_offset and dst.size == stmt.dst.size:
                    return isinstance(prev.src, Tmp) and prev.src.tmp_idx == stmt.src.tmp_idx
                if (
                    dst.reg_offset < stmt.dst.reg_offset + stmt.dst.size
                    and stmt.dst.reg_offset < dst.reg_offset + dst.size
                ):
                    return False
        return False

    @staticmethod
    def _same_condition(ref: Expression, cond: Expression) -> bool | None:
        """
        True if cond is the comparison ref, False if it is the negation of ref, None if the two are unrelated.
        """
        if not (isinstance(ref, ailment.Expr.BinaryOp) and isinstance(cond, ailment.Expr.BinaryOp)):
            return None
        negated_op = ailment.Expr.BinaryOp.COMPARISON_NEGATION.get(ref.op)
        if negated_op is None or not all(a.likes(b) for a, b in zip(ref.operands, cond.operands)):
            return None
        if cond.op == ref.op:
            return True
        return False if cond.op == negated_op else None

    @staticmethod
    def _ite_condition(ite: ailment.Expr.ITE, tmp_defs: dict[int, Expression]) -> Expression:
        return Clinic._resolve_tmp(ite.cond, tmp_defs)

    def _it_arms_end(self, ctx_addr: int, ite_ins_addr: int, first_insn_end: int, block_end: int) -> int:
        """
        Find the end of the run of THUMB instructions after ite_ins_addr that are predicated on the condition of the
        ITE at ite_ins_addr or on its negation.
        """
        block = self._lift_with_context(ctx_addr, block_end)
        if block is None:
            return first_insn_end
        tmp_defs = BlockDefs(block.statements).tmps
        conds_by_insn: dict[int, list[Expression]] = {}
        for stmt in block.statements:
            if stmt.tags["ins_addr"] < ite_ins_addr:
                continue
            conds = conds_by_insn.setdefault(stmt.tags["ins_addr"], [])
            if isinstance(stmt, Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                conds.append(self._ite_condition(stmt.src, tmp_defs))
            elif isinstance(stmt, ailment.Stmt.Store) and isinstance(stmt.data, ailment.Expr.ITE):
                conds.append(self._ite_condition(stmt.data, tmp_defs))
        ref = None
        for ins_addr, conds in conds_by_insn.items():
            if ins_addr == ite_ins_addr:
                if not conds:
                    return first_insn_end
                ref = conds[0]
            elif ref is None or len(conds) != 1 or self._same_condition(ref, conds[0]) is None:
                return ins_addr
        return block_end

    def _select_ite_arms(self, block: ailment.Block, take_true: bool, all_related: bool, start_idx: int = 0) -> bool:
        """
        Replace the first ITE of the block with its true or false value. With all_related, do the same for the later
        ITEs on the same or the negated condition.
        """
        tmp_defs = BlockDefs(block.statements).tmps
        ref = None
        dropped: set[int] = set()
        for idx, stmt in enumerate(block.statements):
            if idx < start_idx:
                continue
            if isinstance(stmt, Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                ite = stmt.src
            elif isinstance(stmt, ailment.Stmt.Store) and isinstance(stmt.data, ailment.Expr.ITE) and ref is not None:
                # a conditional store, see _lower_guarded_memory_accesses
                ite = stmt.data
            else:
                continue
            cond = self._ite_condition(ite, tmp_defs)
            if ref is None:
                ref = cond
                same = True
            elif not all_related:
                break
            else:
                same = self._same_condition(ref, cond)
                if same is None:
                    continue
            value = ite.iftrue if same == take_true else ite.iffalse
            if isinstance(stmt, Assignment):
                block.statements[idx] = Assignment(stmt.idx, stmt.dst, value, **stmt.tags)
            elif isinstance(value, ailment.Expr.Load) and value.addr.likes(stmt.addr):
                # the store writes the old value back in this arm
                dropped.add(idx)
            else:
                block.statements[idx] = ailment.Stmt.Store(
                    stmt.idx, stmt.addr, value, stmt.size, stmt.endness, **stmt.tags
                )
        if dropped:
            block.statements = [stmt for idx, stmt in enumerate(block.statements) if idx not in dropped]
        return ref is not None

    def _create_triangle_for_ite_expression(self, ail_graph, block_addr: int, ite_ins_addr: int, ctx_addr: int):
        # This rewrite lifts the instruction from the binary again, so the address must have real bytes. The blocks
        # that the VM deobfuscator creates are at addresses that no object covers.
        if self.project.loader.find_object_containing(ite_ins_addr) is None:
            return None
        ite_insn_only_block = self.project.factory.block(ite_ins_addr, num_inst=1)
        ite_insn_size = ite_insn_only_block.size
        assert ite_insn_size is not None
        if ite_insn_size < 2:  # the arms take their addresses from inside the instruction
            return None
        if ite_insn_size == 2 and not self._is_it_predicated(ctx_addr, ite_ins_addr):
            # other 2-byte THUMB instructions with ITEs (shifts by a register) are better left as expressions
            return None
        if ite_insn_only_block.vex.exit_statements:
            return None

        # relift the head and the ITE instruction
        new_head_ail = self._relift_range(ctx_addr, block_addr, ite_ins_addr + ite_insn_size)
        if new_head_ail is None:
            return None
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
        false_target_kwargs = {}
        if ite_insn_size == 2:
            # ite_ins_addr + 2 is the next instruction, so both arms use the address inside this instruction
            false_block_addr = true_block_addr
            false_target_kwargs["false_target_idx"] = 1
        cond_jump_stmt = ailment.Stmt.ConditionalJump(
            ite_expr_stmt.idx,
            ite_expr.cond,
            ailment.Expr.Const(
                self._ail_manager.next_atom(), true_block_addr, self.project.arch.bits, **ite_expr_stmt.tags
            ),
            ailment.Expr.Const(
                self._ail_manager.next_atom(), false_block_addr, self.project.arch.bits, **ite_expr_stmt.tags
            ),
            **false_target_kwargs,
            **ite_expr_stmt.tags,
        )
        new_head_ail.statements.append(cond_jump_stmt)

        original_block = next(iter(b for b in ail_graph if b.addr == block_addr))
        original_block_end = block_addr + original_block.original_size
        arms_end = ite_ins_addr + ite_insn_size
        in_thumb = is_arm_arch(self.project.arch) and bool(ite_ins_addr & 1)
        if in_thumb:
            # the following instructions of the same IT block belong to the two arms as well
            arms_end = self._it_arms_end(ctx_addr, ite_ins_addr, arms_end, original_block_end)

        if (
            self.project.arch.branch_delay_slot
            and arms_end == original_block_end
            and block_ends_with_branch(self.project.factory.block(block_addr, size=original_block.original_size).vex)
        ):
            # The instruction is in the delay slot of a branch, and the arms would continue at the next instruction
            # instead of the target of the branch. For example, 0x454178 in mipsel/busybox is a `movt` in the delay slot
            # of the `b` at 0x454174.
            return None

        # build the true block and the false block
        true_block_ail = self._relift_range(ctx_addr, ite_ins_addr, arms_end, take_true=True, all_related=in_thumb)
        false_block_ail = self._relift_range(ctx_addr, ite_ins_addr, arms_end, take_true=False, all_related=in_thumb)
        if true_block_ail is None or false_block_ail is None:
            return None
        if ite_insn_size == 2 and not any(
            isinstance(stmt, ailment.Stmt.Store) for stmt in true_block_ail.statements + false_block_ail.statements
        ):
            # register writes alone are better left as ITEs, which later become ternary or boolean expressions
            return None
        true_block_ail.addr = true_block_addr
        false_block_ail.addr = false_block_addr
        if false_target_kwargs:
            false_block_ail.idx = false_target_kwargs["false_target_idx"]

        original_block_in_edges = list(ail_graph.in_edges(original_block, data=True))
        original_block_out_edges = list(ail_graph.out_edges(original_block, data=True))

        # build the target block if the target block does not exist in the current function
        end_block_addr = arms_end
        if block_addr < end_block_addr < original_block_end:
            end_block_ail = self._relift_range(ctx_addr, end_block_addr, original_block_end)
            if end_block_ail is None:
                return None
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
                and stmt.src.op == BinaryOpKind.Sar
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
                    cmp_rpos = min(
                        len(intended_head_block.instruction_addrs), 3 if self.project.arch.branch_delay_slot else 2
                    )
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
            and last_cmp_stmt_0.src.signed == last_cmp_stmt_1.src.signed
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
        global_manager = kb.dec_variables.get_global_manager(flavor)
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
                if v and global_manager.has_variable(v):
                    variables.add(v)
            return ailment.AILBlockRewriter._handle_expr(walker, expr_idx, expr, stmt_idx, stmt, block)

        def handle_Store(stmt_idx: int, stmt: ailment.statement.Store, block: ailment.Block | None):
            store_var = variable_map.variable(stmt)
            if store_var and global_manager.has_variable(store_var):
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
        if isinstance(addr, ailment.Expr.BinaryOp) and addr.op == BinaryOpKind.Add:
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

    VM_DEOBFUSCATION_SPT_REGS = {
        "AMD64": ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
        "X86": ("eax", "ebx", "ecx", "edx", "esi", "edi"),
    }

    def _vm_deobfuscation_spt_regs(self) -> set[int]:
        # VM handlers copy the stack pointer into scratch registers and compute the stack pointer from them again
        names = self.VM_DEOBFUSCATION_SPT_REGS.get(self.project.arch.name, ())
        return {self.project.arch.registers[name][0] for name in names}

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
                            and last_stmt.condition.op == BinaryOpKind.CmpEQ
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
                            ailment.Expr.BinaryOpKind.Sub,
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
            and expr.op == UnaryOpKind.Reference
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
                    and stmt.src.op == BinaryOpKind.Sub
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
                        and src.op in (BinaryOpKind.Add, BinaryOpKind.Sub)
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
                    elif isinstance(arg_expr, ailment.Expr.UnaryOp) and arg_expr.op == UnaryOpKind.Reference:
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
            if func.is_prototype_args_groundtruth_for(self.flavor):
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

    def _compute_reaching_definitions(
        self, func_args=None, use_callee_saved_regs_at_return: bool | None = None
    ) -> SRDAModel:
        # Computing reaching definitions
        # TODO: Refactor this into a method of the upcoming AILFunctionGraph class.
        if use_callee_saved_regs_at_return is None:
            use_callee_saved_regs_at_return = not self._register_save_areas_removed
        return SReachingDefinitions(
            self.project,
            subject=self.function,
            func_graph=self._ail_graph,
            func_args=func_args if func_args is not None else self.func_args,
            use_callee_saved_regs_at_return=use_callee_saved_regs_at_return,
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
