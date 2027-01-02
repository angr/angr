# pylint:disable=unused-import,protected-access
from __future__ import annotations

import enum
import logging
import warnings
from collections import defaultdict
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

import networkx

from angr import ailment
from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.cfg import CFGBase
from angr.analyses.typehoon.typehoon import Typehoon
from angr.analyses.typehoon.typevars import TypeVariableManager
from angr.enums import Flavors
from angr.errors import AngrAIError, AngrDecompilationComplexityError
from angr.go.optimization_passes import get_go_optimization_passes
from angr.go.typehoon.typehoon import GoTypehoon
from angr.knowledge_plugins.cfg.memory_data import MemoryDataSort
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.variables.data_symbols import data_symbol_table
from angr.rust.optimization_passes import get_rust_optimization_passes
from angr.rust.typehoon.typehoon import RustTypehoon
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from angr.utils import timethis
from angr.utils.garbage_collection import large_young_generation
from angr.utils.loader import is_in_readonly_section, is_in_readonly_segment

from .ailgraph_walker import AILGraphWalker
from .clinic import Clinic, ClinicStage
from .condition_processor import ConditionProcessor
from .decompilation_cache import DecompilationCache
from .decompilation_options import (
    DEFAULT_MAX_AIL_STATEMENTS,
    DEFAULT_MAX_FUNCTION_BLOCKS,
    PARAM_TO_OPTION,
    DecompilationOption,
)
from .edits import (
    DecompilationEditError,
    list_variable_names,
    reflow_types,
    rename_function,
    rename_variable,
    resolve_variable,
    set_variable_type,
)
from .known_patterns import resolve_pattern_selection
from .notes import DecompilationNote
from .optimization_passes.optimization_pass import OptimizationPassStage
from .presets import DECOMPILATION_PRESETS, DecompilationPreset
from .region_identifier import RegionIdentifier
from .region_simplifiers.conditional_update import ConditionalUpdateUnfolder
from .sequence_walker import SequenceWalker
from .structured_codegen import DummyStructuredCodeGenerator
from .structured_codegen.c import CStructuredCodeGenerator
from .structured_codegen.go import GoStructuredCodeGenerator
from .structured_codegen.rust import RustStructuredCodeGenerator
from .structurer_nodes import SequenceNode
from .structuring import DEFAULT_STRUCTURER, PhoenixStructurer, RecursiveStructurer
from .structuring.phoenix import MultiStmtExprMode
from .utils import remove_edges_in_ailgraph, type_fits_variable
from .variable_map import VariableMap

if TYPE_CHECKING:
    from angr.analyses.typehoon.typevars import TypeConstraint, TypeVariable
    from angr.knowledge_plugins.cfg.cfg_model import CFGModel

    from .optimization_passes.expr_op_swapper import OpDescriptor
    from .peephole_optimizations import PeepholeOptimizationExprBase, PeepholeOptimizationStmtBase
    from .structured_codegen.base import BaseStructuredCodeGenerator

l = logging.getLogger(name=__name__)

_PEEPHOLE_OPTIMIZATIONS_TYPE = (
    Iterable[type["PeepholeOptimizationStmtBase"] | type["PeepholeOptimizationExprBase"]] | None
)


class DataConstantViewer(ailment.AILBlockViewer):
    """
    An AIL block viewer that does not visit direct targets of calls and jumps.
    """

    def _handle_Jump(self, stmt_idx, stmt, block):
        if not isinstance(stmt.target, ailment.Expr.Const):
            self._handle_expr(0, stmt.target, stmt_idx, stmt, block)

    def _handle_ConditionalJump(self, stmt_idx, stmt, block):
        self._handle_expr(0, stmt.condition, stmt_idx, stmt, block)
        for i, target in enumerate((stmt.true_target, stmt.false_target), start=1):
            if target is not None and not isinstance(target, ailment.Expr.Const):
                self._handle_expr(i, target, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if not isinstance(expr.target, (ailment.Expr.Symbol, ailment.Expr.Const)):
            self._handle_expr(-1, expr.target, stmt_idx, stmt, block)
        for i, arg in enumerate(expr.args or ()):
            self._handle_expr(i, arg, stmt_idx, stmt, block)


class ConstantCollector(SequenceWalker):
    """
    Collect the values of integer constants in a structured sequence, including the constants inside expressions and
    statements that structuring lifts out of blocks and onto the nodes themselves. We do not collect direct targets of
    calls and jumps because these targets are code.
    """

    # pylint:disable=unused-argument

    def __init__(self):
        self.const_values: set[int] = set()
        self._block_viewer = DataConstantViewer()
        # updating the default handler table keeps the handlers that descend into subexpressions; passing
        # expr_handlers to the constructor would replace them, and no constant below the top level would be reached
        self._block_viewer.expr_handlers[ailment.Expr.Const] = self._handle_Const
        super().__init__(handlers={ailment.Block: self._handle_Block}, update_seqnode_in_place=False)

    def _handle(self, node, **kwargs):
        # a node's condition, switch expression, loop initializer and loop iterator are AIL expressions and
        # statements rather than nodes, and the base walker has no handler for them
        if isinstance(node, ailment.Expr.Expression):
            self._block_viewer.walk_expression(node)
            return None
        if isinstance(node, ailment.Stmt.Statement):
            self._block_viewer.walk_statement(node)
            return None
        return super()._handle(node, **kwargs)

    #
    # Handlers
    #

    def _handle_Const(self, expr_idx: int, expr: ailment.Expr.Const, *args, **kwargs):
        if isinstance(expr.value, int):
            self.const_values.add(expr.value)

    def _handle_Block(self, block: ailment.Block, **kwargs):
        self._block_viewer.walk(block)

    def _handle_CascadingCondition(self, node, **kwargs):
        for condition, _ in node.condition_and_nodes:
            self._block_viewer.walk_expression(condition)
        return super()._handle_CascadingCondition(node, **kwargs)

    def _handle_ConditionalBreak(self, node, **kwargs):
        self._block_viewer.walk_expression(node.condition)
        return super()._handle_ConditionalBreak(node, **kwargs)


class DecompilationStage(enum.IntEnum):
    """
    The stages of Decompiler.
    """

    CLINIC = 0
    REGION_SIMPLIFICATION = 1
    STRUCTURING = 2
    CODEGEN = 3


class Decompiler(Analysis):
    """
    The decompiler analysis.

    Run this on a Function object for which a normalized CFG has been constructed.
    The fully processed output can be found in result.codegen.text

    AIL graphs exposed on the result (both on a fresh run and on a cache hit, including caches reloaded from
    angrdb or the runtime-db spill):

    - ``ail_graph`` (= ``clinic.cc_graph``): the simplified graph before region identification.
    - ``clinic.graph``: the final graph after region identification and region simplification.
    - ``unoptimized_ail_graph`` (= ``clinic.unoptimized_graph``): a snapshot before the first structure-altering
      optimization pass; use it for an exact instruction-to-AIL mapping. Only built when
      ``save_unoptimized_graph=True`` is passed; otherwise this attribute is None on both fresh runs and cache hits.

    Complexity guard: pathologically large functions (e.g. packer filler that linear disassembly turns into thousands
    of blocks) can keep the pipeline busy indefinitely, so two size limits are checked before the expensive work
    starts. ``max_function_blocks`` (default 50000, ``DEFAULT_MAX_FUNCTION_BLOCKS``) bounds the number of CFG basic
    blocks and is checked before any AIL is built; ``max_ail_statements`` (default 1000000,
    ``DEFAULT_MAX_AIL_STATEMENTS``) bounds the number of AIL statements and is checked right after the AIL graph is
    built. Both are ~10x the largest function in angr's test binary corpus. Either limit can be changed through the
    decompilation option of the same name, and setting one to 0 disables it. When a limit is exceeded, decompilation
    stops with an :class:`AngrDecompilationComplexityError` naming the limit and the actual size: with
    ``fail_fast=True`` it is raised, otherwise it is recorded in ``self.errors`` (and in
    ``kb.decompilations[...].errors``) and exposed as :attr:`complexity_error`, and ``codegen`` stays None.

    The optimization passes come from ``preset`` (a name or a DecompilationPreset), or from an explicit
    ``optimization_passes`` list when no preset is given. ``disable_opts`` drops individual passes from the
    preset's list, which is how a caller asks for "this preset, minus that one pass" without restating it.

    `end_stage` is the last stage that the decompiler runs. `region_identifier` is None when the decompiler stops
    after `CLINIC`. `seq_node` is None when the decompiler stops before `STRUCTURING`, and `codegen` is None when the
    decompiler stops before `CODEGEN`.

    `generate_code` is deprecated. `generate_code=False` is the same as
    `end_stage=DecompilationStage.REGION_SIMPLIFICATION`.
    """

    def __init__(
        self,
        func: Function | str | int,
        cfg: CFGBase | CFGModel | None = None,
        options=None,
        preset: str | DecompilationPreset | None = None,
        optimization_passes=None,
        disable_opts=None,
        sp_tracker_track_memory=True,
        peephole_optimizations: _PEEPHOLE_OPTIMIZATIONS_TYPE = None,
        vars_must_struct: set[str] | None = None,
        flavor: str = Flavors.DEFAULT_FLAVOR,
        expr_comments=None,
        stmt_comments=None,
        ite_exprs=None,
        binop_operators: dict[OpDescriptor, ailment.BinaryOpKind] | None = None,
        decompile=True,
        regen_clinic=False,
        inline_functions=None,
        desired_variables=None,
        update_memory_data: bool = True,
        want_full_graph: bool = False,
        generate_code: bool | None = None,
        use_cache: bool = True,
        update_cache: bool = True,
        expr_collapse_depth: int = 16,
        clinic_graph=None,
        clinic_arg_vvars=None,
        clinic_start_stage=None,
        clinic_end_stage=None,
        clinic_skip_stages=(),
        static_vvars: dict | None = None,
        static_buffers: dict | None = None,
        codegen_cls=CStructuredCodeGenerator,
        save_unoptimized_graph: bool = False,
        go_sigs_rerun: bool = True,
        end_stage: DecompilationStage = DecompilationStage.CODEGEN,
    ):
        if not isinstance(func, Function):
            func = self.kb.functions[func]
        self.func: Function = func

        self._flavor = flavor

        if cfg is None:
            cfg = self.func._function_manager.kb.cfgs.get_most_accurate()
        self._cfg = cfg.model if isinstance(cfg, CFGBase) else cfg
        self._options = self._parse_options(options) if options else []
        self.options_by_class: defaultdict[str, list[tuple[DecompilationOption, Any]]] = defaultdict(list)
        for o, v in self._options:
            self.options_by_class[o.cls].append((o, v))
        self._validate_options()

        if preset is None and optimization_passes:
            self._optimization_passes = optimization_passes
        else:
            # we use the preset
            if isinstance(preset, str):
                if preset not in DECOMPILATION_PRESETS:
                    raise KeyError(f"Decompilation preset {preset} is not found")
                preset = DECOMPILATION_PRESETS[preset]
            elif preset is None:
                preset = DECOMPILATION_PRESETS["default"]
            if not isinstance(preset, DecompilationPreset):
                raise TypeError('"preset" must be a DecompilationPreset instance')
            self._optimization_passes = preset.get_optimization_passes(
                self.project.arch, self.project.simos.name, disable_opts=disable_opts
            )

        if self._flavor == Flavors.RUST_FLAVOR:
            self._optimization_passes.extend(get_rust_optimization_passes())
        elif self._flavor == Flavors.GO_FLAVOR:
            self._optimization_passes.extend(get_go_optimization_passes())

        l.debug("Get %d optimization passes for the current binary.", len(self._optimization_passes))
        self._sp_tracker_track_memory = sp_tracker_track_memory
        self._peephole_optimizations = peephole_optimizations
        self._vars_must_struct = vars_must_struct
        self._expr_comments = expr_comments
        self._stmt_comments = stmt_comments
        self._ite_exprs = ite_exprs
        self._binop_operators = binop_operators
        self._regen_clinic = regen_clinic
        self._update_memory_data = update_memory_data
        self._want_full_graph = want_full_graph
        if generate_code is not None:
            warnings.warn("Use end_stage instead of generate_code", DeprecationWarning, stacklevel=3)
            if not generate_code:
                end_stage = min(end_stage, DecompilationStage.REGION_SIMPLIFICATION)
        self._end_stage = DecompilationStage(end_stage)
        self._inline_functions = frozenset(inline_functions) if inline_functions else set()
        self._desired_variables = frozenset(desired_variables) if desired_variables else set()
        self._static_vvars = static_vvars if static_vvars is not None else {}
        self._static_buffers = static_buffers if static_buffers is not None else {}
        self._save_unoptimized_graph = save_unoptimized_graph
        # Go flavor: run the Clinic again when it learned a signature it had already built on (see _decompile)
        self._go_sigs_rerun = go_sigs_rerun
        # whether a Clinic run changed kb.go_signatures, whether the Clinic ran twice for it, and the version the
        # last run started from
        self.go_sigs_updated: bool = False
        self.go_sigs_reran: bool = False
        self.go_sigs_version: int | None = None
        # ``cfg`` is not in this dict: it is an input, not part of the decompilation result. Its identity is
        # checked separately in :meth:`_can_use_decompilation_cache`.
        # Collection-typed values are normalized to empty collections (never None) so the serialized cache does not
        # need to distinguish None from empty. The exception is peephole_optimizations, where None means "use the
        # default peephole set" and is distinct from an explicitly empty list.
        self._cache_parameters = (
            {
                "options": {(o, v) for o, v in self._options if o.category != "Display" and v != o.default_value},
                "optimization_passes": self._optimization_passes,
                "sp_tracker_track_memory": self._sp_tracker_track_memory,
                "peephole_optimizations": self._peephole_optimizations,
                "vars_must_struct": self._vars_must_struct or set(),
                "flavor": self._flavor,
                "expr_comments": self._expr_comments or {},
                "stmt_comments": self._stmt_comments or {},
                "ite_exprs": self._ite_exprs or set(),
                "binop_operators": self._binop_operators or {},
                "inline_functions": self._inline_functions,
                "desired_variables": self._desired_variables,
                "static_vvars": self._static_vvars,
                "static_buffers": self._static_buffers,
                "save_unoptimized_graph": self._save_unoptimized_graph,
            }
            if use_cache
            else None
        )

        self.clinic = None  # mostly for debugging purposes
        self._clinic_graph = clinic_graph
        self._clinic_arg_vvars = clinic_arg_vvars
        self._clinic_start_stage = clinic_start_stage
        self._clinic_end_stage = clinic_end_stage
        self._clinic_skip_stages = clinic_skip_stages
        self.codegen: BaseStructuredCodeGenerator | None = None
        self.codegen_cls = codegen_cls
        self.cache: DecompilationCache | None = None
        self.seq_node: SequenceNode | None = None
        # addresses of the regions whose final structuring failed (see RecursiveStructurer.structuring_failures)
        self.structuring_failures: list[int] = []
        # The performance counters of the last decompilation
        self.perf_counters: defaultdict[str, int] = defaultdict(int)
        self.unoptimized_ail_graph: networkx.DiGraph | None = None
        self.ail_graph: networkx.DiGraph | None = None
        self.vvar_id_start = None
        self._copied_var_ids: set[int] = set()
        self._optimization_scratch: dict[str, Any] = {}
        self.expr_collapse_depth = expr_collapse_depth
        self.notes: dict[str, DecompilationNote] = {}
        self.region_identifier = None
        self.use_cache = use_cache
        self.update_cache = update_cache

        self._variable_map = None
        # structuring-specific parameters - will be reset in _decompile()
        self._force_loop_single_exit = True
        self._refine_loops_with_single_successor = False
        self._expose_loop_head_backedges = False
        self._force_single_loop_entry = False
        self._recursive_structurer_params = {}

        self._codegen_cls = CStructuredCodeGenerator
        self._typehoon_cls = Typehoon
        if self._flavor == Flavors.RUST_FLAVOR:
            self._codegen_cls = RustStructuredCodeGenerator
            self._typehoon_cls = RustTypehoon
        elif self._flavor == Flavors.GO_FLAVOR:
            self._codegen_cls = GoStructuredCodeGenerator
            self._typehoon_cls = GoTypehoon

        if decompile:
            with self._resilience():
                self._decompile_with_cache()
            if self.errors:
                if self.update_cache:
                    if (self.func.addr, self._flavor) not in self.kb.decompilations:
                        self.kb.decompilations[(self.func.addr, self._flavor)] = DecompilationCache(self.func.addr)
                    for error in self.errors:
                        self.kb.decompilations[(self.func.addr, self._flavor)].errors.append(error.format())
                # a complexity limit is a property of the function, not of the preset: retrying would only pay for the
                # same oversized graph a second time
                if self.complexity_error is None:
                    with self._resilience():
                        l.info("Decompilation failed for %s. Switching to basic preset and trying again.", self.func)
                        if preset != DECOMPILATION_PRESETS["basic"]:
                            self._optimization_passes = DECOMPILATION_PRESETS["basic"].get_optimization_passes(
                                self.project.arch, self.project.simos.name
                            )
                            self._decompile_with_cache()
                            if self.update_cache:
                                for error in self.errors:
                                    self.kb.decompilations[(self.func.addr, self._flavor)].errors.append(error.format())

    @property
    def complexity_error(self) -> AngrDecompilationComplexityError | None:
        """
        The complexity-limit violation that aborted this decompilation, or None if no limit was exceeded. Inspect
        ``limit_name``, ``limit``, and ``actual`` on it to decide whether to raise the limit or skip the function.
        """
        for error in self.errors:
            if isinstance(error.exc_value, AngrDecompilationComplexityError):
                return error.exc_value
        return None

    def _check_block_limit(self) -> None:
        """
        Abort before any AIL is built if the function has too many basic blocks.
        """
        limit = self.options_to_params(self.options_by_class["decompiler"]).get(
            "max_function_blocks", DEFAULT_MAX_FUNCTION_BLOCKS
        )
        if not limit:
            return
        block_count = len(self.func.block_addrs_set)
        if block_count > limit:
            raise AngrDecompilationComplexityError(
                "max_function_blocks", limit, block_count, self.func.addr, unit="basic blocks"
            )

    def _can_use_decompilation_cache(self, cache: DecompilationCache) -> bool:
        if self._cache_parameters is None or cache.parameters is None:
            return False
        # deserialized caches come back with cfg unset until the caller re-attaches it; unset is not a mismatch
        if cache.cfg is not None and cache.cfg is not self._cfg:
            return False
        a, b = self._cache_parameters, cache.parameters
        if not b:
            # AngrDB-loaded caches carry no recorded parameters; there is nothing to validate against
            return True
        return all(k in b and a[k] == b[k] for k in a)

    @staticmethod
    def _parse_options(options: list[tuple[DecompilationOption | str, Any]]) -> list[tuple[DecompilationOption, Any]]:
        """
        Parse the options and return a list of option tuples.
        """

        converted_options = []
        for o, v in options:
            if isinstance(o, str):
                # convert to DecompilationOption
                o = PARAM_TO_OPTION[o]
            if isinstance(v, list):
                # option values end up in the hashable _cache_parameters set; normalize sequences to tuples
                v = tuple(v)
            converted_options.append((o, v))
        return converted_options

    def _validate_options(self) -> None:
        """Reject bad option values up front.

        The decompilation itself runs under ``_resilience()`` and falls back to the basic preset on any error, so a
        mistyped pattern name would otherwise be swallowed and silently produce output with no patterns applied at
        all. Validating here means ``proj.analyses.Decompiler(...)`` raises for the caller instead."""
        for o, v in self._options:
            if o.param == "known_patterns":
                resolve_pattern_selection(o.convert(v) if o.convert is not None else v)

    def _decompile_with_cache(self):
        with large_young_generation():
            self._decompile()

    def _reuse_cached_decompilation(self, cache, clinic, codegen) -> None:
        """Full-reuse fast path: expose the cached clinic and codegen as this run's results without re-running the
        pipeline. A live codegen's text is re-rendered to pick up in-place display edits; a freshly-deserialized
        codegen (``_handlers is None``) keeps its stored text. The codegen inherits the cache's version and
        timestamp."""
        codegen.version = cache.version
        codegen.timestamp = cache.timestamp
        if codegen._handlers is not None:
            codegen.regenerate_text()

        self.cache = cache
        self.clinic = clinic
        self.codegen = codegen
        self.seq_node = None
        self.ail_graph = clinic.cc_graph
        self.unoptimized_ail_graph = clinic.unoptimized_graph
        self._variable_map = clinic.variable_map
        self.vvar_id_start = clinic.vvar_id_start
        self._copied_var_ids = clinic.copied_var_ids

        if self.update_cache:
            self.kb.decompilations[(self.func.addr, self._flavor)] = cache
        self._finish_progress()

    def _recover_movfuscator_entry(self) -> bool:
        """Try the entry interpreter before Clinic splits the MOV stream into native functions."""
        options = self.options_to_params(self.options_by_class["codegen"])
        options.update(
            expr_comments=self._expr_comments,
            stmt_comments=self._stmt_comments,
            binop_depth_cutoff=self.expr_collapse_depth,
        )
        recovered = self.project.analyses.MovfuscatorDecompiler(codegen_options=options)
        if recovered.codegen is None or recovered.ail_graph is None:
            return False
        limit = self.options_to_params(self.options_by_class["clinic"]).get(
            "max_ail_statements", DEFAULT_MAX_AIL_STATEMENTS
        )
        if limit and (total := sum(len(block.statements) for block in recovered.ail_graph)) > limit:
            raise AngrDecompilationComplexityError(
                "max_ail_statements", limit, total, self.func.addr, unit="AIL statements"
            )
        self.ail_graph = recovered.ail_graph
        self.seq_node = recovered.seq_node
        self.codegen = recovered.codegen
        self._variable_map = recovered.variable_map
        self.notes = self.codegen.notes
        self.cache = DecompilationCache(self.func.addr)
        self.cache.cfg = self._cfg
        if self._cache_parameters is not None:
            self.cache.parameters = self._cache_parameters
        self.cache.variable_map = self._variable_map
        self.cache.notes = self.notes
        self._finish_codegen()
        return True

    @timethis
    def _decompile(self):
        if self.func.is_simprocedure:
            return

        self._check_block_limit()

        if (
            self._flavor == Flavors.DEFAULT_FLAVOR
            and self.project.arch.name == "X86"
            and self.func.addr == self.project.entry
            and self._end_stage >= DecompilationStage.CODEGEN
            and self._clinic_graph is None
            and self._clinic_start_stage is None
            and self._clinic_end_stage is None
            and not self._clinic_skip_stages
            and not self._save_unoptimized_graph
            and self.options_to_params(self.options_by_class["decompiler"]).get("demovfuscate", True)
            and self._recover_movfuscator_entry()
        ):
            return

        cache = None

        if self._cache_parameters is not None:
            try:
                cache = self.kb.decompilations[(self.func.addr, self._flavor)]
                if not self._can_use_decompilation_cache(cache):
                    cache = None
            except KeyError:
                pass

        if cache:
            old_codegen = cache.codegen
            old_clinic = cache.clinic
            ite_exprs = cache.ite_exprs if self._ite_exprs is None else self._ite_exprs
            binop_operators = cache.binop_operators if self._binop_operators is None else self._binop_operators
            l.debug("Decompilation cache hit")
        else:
            old_codegen = None
            old_clinic = None
            # normalize to empty collections so the cache never stores None (passes treat None and empty the same)
            ite_exprs = self._ite_exprs or set()
            binop_operators = self._binop_operators or {}
            l.debug("Decompilation cache miss")

        # Full-reuse fast path: with use_cache and without regen_clinic (the default), a valid cache short-circuits
        # the entire pipeline and hands back the cached clinic and codegen. Requires an AST-carrying codegen (not
        # DummyStructuredCodeGenerator) and this function's variables of the same flavor in kb.dec_variables; anything
        # else falls through to a fresh decompilation.
        if (
            self.use_cache
            and not self._regen_clinic
            and cache is not None
            and old_clinic is not None
            and old_codegen is not None
            and not isinstance(old_codegen, DummyStructuredCodeGenerator)
            and self.kb.dec_variables.has_function_manager_for_flavor(self.func.addr, self._flavor)
            and self.func.get_prototype(self._flavor) is not None
        ):
            self._reuse_cached_decompilation(cache, old_clinic, old_codegen)
            return

        # set global variables
        self._set_global_variables()
        self._update_progress(5.0, text="Converting to AIL")

        reset_variable_names = not self.kb.dec_variables.has_function_manager_for_flavor(self.func.addr, self._flavor)

        # determine a few arguments according to the structuring algorithm
        fold_callexprs_into_conditions = False
        self._force_loop_single_exit = True
        self._refine_loops_with_single_successor = False
        self._expose_loop_head_backedges = False
        self._force_single_loop_entry = False
        self._recursive_structurer_params = self.options_to_params(self.options_by_class["recursive_structurer"])
        if "structurer_cls" not in self._recursive_structurer_params:
            self._recursive_structurer_params["structurer_cls"] = DEFAULT_STRUCTURER
        # The Rust and Go flavors disable multi-statement-expression generation regardless of user options.
        if self._flavor in (Flavors.RUST_FLAVOR, Flavors.GO_FLAVOR):
            self._recursive_structurer_params["use_multistmtexprs"] = MultiStmtExprMode.NEVER
        # is the algorithm based on Phoenix (a schema-based algorithm)?
        if issubclass(self._recursive_structurer_params["structurer_cls"], PhoenixStructurer):
            self._force_loop_single_exit = False
            # self._refine_loops_with_single_successor = True
            self._expose_loop_head_backedges = True
            self._force_single_loop_entry = True
            fold_callexprs_into_conditions = True

        def new_cache() -> DecompilationCache:
            cache = DecompilationCache(self.func.addr)
            cache.cfg = self._cfg
            if self._cache_parameters is not None:
                cache.parameters = self._cache_parameters
            cache.ite_exprs = ite_exprs
            cache.binop_operators = binop_operators
            return cache

        cache = new_cache()

        # The Decompiler owns the VariableMap. A fresh map is created before launching a new Clinic (re-linking
        # populates it from scratch over freshly-allocated atom idx values). When a cached Clinic is reused without
        # re-linking, its existing map is carried over below.
        variable_map = VariableMap()

        # convert function blocks to AIL blocks
        def progress_callback(p, **kwargs):
            return self._update_progress(p * (70 - 5) / 100.0 + 5, **kwargs)

        def run_clinic(cache: DecompilationCache, variable_map: VariableMap) -> Clinic:
            return self.project.analyses.Clinic(
                self.func,
                kb=self.kb,
                fail_fast=self._fail_fast,
                reset_variable_names=reset_variable_names,
                optimization_passes=self._optimization_passes,
                sp_tracker_track_memory=self._sp_tracker_track_memory,
                fold_callexprs_into_conditions=fold_callexprs_into_conditions,
                cfg=self._cfg,
                peephole_optimizations=self._peephole_optimizations,
                must_struct=self._vars_must_struct,
                cache=cache,
                progress_callback=progress_callback,
                inline_functions=self._inline_functions,
                desired_variables=self._desired_variables,
                optimization_scratch=self._optimization_scratch,
                force_loop_single_exit=self._force_loop_single_exit,
                refine_loops_with_single_successor=self._refine_loops_with_single_successor,
                expose_loop_head_backedges=self._expose_loop_head_backedges,
                force_single_loop_entry=self._force_single_loop_entry,
                typehoon_cls=self._typehoon_cls,
                ail_graph=self._clinic_graph,
                arg_vvars=self._clinic_arg_vvars,
                start_stage=self._clinic_start_stage,
                end_stage=self._clinic_end_stage,
                skip_stages=self._clinic_skip_stages,
                notes=self.notes,
                static_vvars=self._static_vvars,
                static_buffers=self._static_buffers,
                save_unoptimized_graph=self._save_unoptimized_graph,
                flavor=self._flavor,
                variable_map=variable_map,
                **self.options_to_params(self.options_by_class["clinic"]),
            )

        # a deserialized clinic whose function has no dec_variables cannot drive codegen; re-run Clinic instead
        if (
            self._regen_clinic
            or old_clinic is None
            or self.func.get_prototype(self._flavor) is None
            or not self.kb.dec_variables.has_function_manager_for_flavor(self.func.addr, self._flavor)
        ):
            clinic = run_clinic(cache, variable_map)
            if self._flavor == Flavors.GO_FLAVOR and self._go_sigs_rerun and clinic.go_sigs_stale:
                # the Go passes inferred a signature this run had already built its arguments, returns or call sites
                # on; run again from scratch so the output reflects it (once: the second run may learn more about
                # callees, which is their callers' business)
                self.go_sigs_updated = True
                self.go_sigs_reran = True
                l.debug("Go signatures changed during the Clinic run of %s; running it again.", self.func.name)
                self._optimization_scratch = {}
                self.notes.clear()
                if reset_variable_names and self.func.addr in self.kb.dec_variables:
                    # the first run created this function's variable manager; its variables would take the names
                    # (a0 ...) the second run's ones need. A manager from an earlier decompilation is kept: it may
                    # carry user names, and the first run already built on it
                    del self.kb.dec_variables[self.func.addr]
                cache = new_cache()
                variable_map = VariableMap()
                clinic = run_clinic(cache, variable_map)
        else:
            clinic = old_clinic
            # the deserialized clinic may carry peephole-optimization names that were unresolvable at parse time
            # (their defining module was not imported then); retry resolving before its passes run again
            clinic.resolve_peephole_optimizations()
            # reuse the old, unaltered graph
            clinic.graph = clinic.cc_graph
            clinic.cc_graph = clinic.copy_graph()
            # the SRDA model is tied to the previous run's graph; drop it so the simplification passes below
            # regenerate it fresh for the reused graph
            clinic.reaching_definitions = None

        self.clinic = clinic
        self.cache = cache
        self.go_sigs_updated |= clinic.go_sigs_updated
        self.go_sigs_version = clinic.go_sigs_version
        if self._flavor == Flavors.GO_FLAVOR:
            cache.go_sigs_version = clinic.go_sigs_version
            cache.go_sigs_deps = clinic.go_sigs_deps
        # Make the VariableMap available on the cache regardless of whether Clinic re-linked variables (a partial
        # Clinic run, or the reuse-cached-Clinic path, may not repopulate cache.variable_map during linking).
        cache.variable_map = clinic.variable_map
        self._variable_map = clinic.variable_map
        self._update_progress(70.0, text="Identifying regions")
        self.vvar_id_start = clinic.vvar_id_start
        self._copied_var_ids = clinic.copied_var_ids

        if clinic.graph is None:
            # the function is empty
            return

        # expose a copy of the graph before any optimizations that may change the graph occur; use this graph if you
        # need an exact instruction-to-AIL mapping. Only built when save_unoptimized_graph is set. clinic captured
        # the snapshot iff a structure-altering pass ran; if none did, the current graph is itself unoptimized.
        if self._save_unoptimized_graph:
            self.unoptimized_ail_graph = (
                clinic.unoptimized_graph if clinic.unoptimized_graph is not None else clinic.copy_graph()
            )
        cond_proc = None
        if self._end_stage >= DecompilationStage.REGION_SIMPLIFICATION:
            cond_proc = ConditionProcessor(self.project.arch, clinic.ail_manager)

            clinic.graph = self._run_graph_simplification_passes(
                clinic.graph,
                clinic.reaching_definitions,
                ite_exprs=ite_exprs,
            )

            # recover regions, delay updating when we have optimizations that may update regions themselves
            delay_graph_updates = any(
                pass_.STAGE == OptimizationPassStage.DURING_REGION_IDENTIFICATION for pass_ in self._optimization_passes
            )
            self.region_identifier = self._recover_regions(
                clinic.graph, cond_proc, update_graph=not delay_graph_updates
            )

            self._update_progress(73.0, text="Running region-simplification passes")

            # run optimizations that may require re-RegionIdentification
            clinic.graph, self.region_identifier = self._run_region_simplification_passes(
                clinic.graph,
                self.region_identifier,
                clinic.reaching_definitions,
                ite_exprs=ite_exprs,
                arg_vvars=set(clinic.arg_vvars) if clinic.arg_vvars is not None else set(),
                edges_to_remove=clinic.edges_to_remove,
            )

            if not self._want_full_graph:
                # finally (no more graph-based simplifications will run in the future),
                # we can remove the edges that should be removed!
                remove_edges_in_ailgraph(clinic.graph, clinic.edges_to_remove)

            # save the graph before structuring happens (for AIL view)
            clinic.cc_graph = clinic.copy_graph()

        codegen = None
        seq_node = None
        # in the event that the decompiler is used without code generation as the target, we should avoid all
        # heavy analysis that is used only for the purpose of code generation
        # we also do not want to run structurer if clinic stopped before variable recovery
        if (
            cond_proc is not None
            and self._end_stage >= DecompilationStage.STRUCTURING
            and (self._clinic_end_stage is None or self._clinic_end_stage >= ClinicStage.RECOVER_VARIABLES)
        ):
            self._update_progress(75.0, text="Structuring code")

            # structure it
            rs = self.project.analyses[RecursiveStructurer].prep(kb=self.kb, fail_fast=self._fail_fast)(
                self.region_identifier.region,
                cond_proc=cond_proc,
                func=self.func,
                ail_manager=clinic.ail_manager,
                **self._recursive_structurer_params,
            )
            self.structuring_failures = rs.structuring_failures
            self.perf_counters.update(rs.perf_counters)
            self._update_progress(80.0, text="Simplifying regions")

            if rs.result is None:
                l.warning("Structuring failed for function %s. No output is available.", self.func)
                seq_node = SequenceNode(self.func.addr)
            else:
                # simplify it
                # Get variable manager for loop counter naming in RegionSimplifier
                variable_manager = None
                if self.func.addr in self.kb.dec_variables:
                    variable_manager = self.kb.dec_variables[self.func.addr]
                region_simplifier_params = self.options_to_params(self.options_by_class["region_simplifier"])
                # The Rust flavor forces if-else simplification off regardless of user options.
                region_simplifier_params.pop("simplify_ifelse", None)
                s = self.project.analyses.RegionSimplifier(
                    self.func,
                    rs.result,
                    self.clinic.ail_manager,
                    arg_vvars=set(self.clinic.arg_vvars)
                    if self.clinic is not None and self.clinic.arg_vvars is not None
                    else set(),
                    kb=self.kb,
                    fail_fast=self._fail_fast,
                    variable_manager=variable_manager,
                    simplify_ifelse=self._flavor != Flavors.RUST_FLAVOR,
                    **region_simplifier_params,
                )
                seq_node = s.result
                seq_node = self._run_post_structuring_simplification_passes(
                    seq_node,
                    binop_operators=cache.binop_operators,
                    goto_manager=s.goto_manager,
                    graph=clinic.graph,
                    kb=self.kb,
                )

            # rewrite the sequence node to remove phi expressions
            seq_node = self.transform_seqnode_from_ssa(seq_node)
            ConditionalUpdateUnfolder(seq_node, clinic._ail_manager)

            # update memory data
            if self._cfg is not None and self._update_memory_data:
                self.find_data_references_and_update_memory_data(seq_node)

            if self._end_stage >= DecompilationStage.CODEGEN:
                self._update_progress(85.0, text="Generating code")
                codegen = self.project.analyses[self._codegen_cls].prep(kb=self.kb, fail_fast=self._fail_fast)(
                    self.func,
                    seq_node,
                    cfg=self._cfg,
                    ail_graph=clinic.graph,
                    flavor=self._flavor,
                    func_args=clinic.arg_list,
                    variable_map=clinic.variable_map,
                    expr_comments=old_codegen.expr_comments if old_codegen is not None else None,
                    stmt_comments=old_codegen.stmt_comments if old_codegen is not None else None,
                    const_formats=old_codegen.const_formats if old_codegen is not None else None,
                    externs=clinic.externs,
                    binop_depth_cutoff=self.expr_collapse_depth,
                    notes=self.notes,
                    **self.options_to_params(self.options_by_class["codegen"]),
                    **(
                        {"func_prototype": clinic.decompiled_prototype}
                        if clinic.hidden_result_pointer_upgraded
                        and issubclass(self._codegen_cls, CStructuredCodeGenerator)
                        else {}
                    ),
                )

        self.seq_node = seq_node
        self.codegen = codegen
        # save a copy of the AIL graph that is optimized but not modified by region identification
        self.ail_graph = clinic.cc_graph
        self._finish_codegen()

    def _finish_codegen(self):
        assert self.cache is not None
        codegen = self.codegen
        self.cache.codegen = codegen
        if codegen is not None:
            # copy the cache's version and timestamp onto the codegen
            codegen.version = self.cache.version
            codegen.timestamp = self.cache.timestamp
        self.cache.clinic = self.clinic

        # LLM refinement pass
        if self.codegen is not None:
            llm_opts = self.options_to_params(self.options_by_class["decompiler"])
            if llm_opts.get("llm_refine", False):
                self._update_progress(90.0, text="LLM refinement")
                try:
                    self.llm_refine()
                except Exception:  # pylint:disable=broad-exception-caught
                    l.error("LLM refinement failed", exc_info=True)

        self._update_progress(95.0, text="Finishing up")
        # We do not cache the progress callback, which references this Decompiler, or the per-run optimization scratch
        if self.clinic is not None:
            self.clinic._progress_callback = None
            self.clinic.optimization_scratch = {}
        if self.update_cache:
            self.kb.decompilations[(self.func.addr, self._flavor)] = self.cache
        self._finish_progress()

    def _recover_regions(self, graph: networkx.DiGraph, condition_processor, update_graph: bool = True):
        assert self.clinic is not None

        self.perf_counters["decompiler_recover_regions_runs"] += 1
        return self.project.analyses[RegionIdentifier].prep(kb=self.kb, fail_fast=self._fail_fast)(
            self.func,
            graph=graph,
            cond_proc=condition_processor,
            ail_manager=self.clinic.ail_manager,
            update_graph=update_graph,
            force_loop_single_exit=self._force_loop_single_exit,
            refine_loops_with_single_successor=self._refine_loops_with_single_successor,
            expose_loop_head_backedges=self._expose_loop_head_backedges,
            force_single_loop_entry=self._force_single_loop_entry,
            entry_node_addr=self.clinic.entry_node_addr,
            **self.options_to_params(self.options_by_class["region_identifier"]),
        )

    @timethis
    def _run_graph_simplification_passes(self, ail_graph, reaching_definitions, **kwargs):
        """
        Runs optimizations that should be executed before region identification.

        :param ail_graph:   DiGraph with AIL Statements
        :param reaching_definitions: ReachingDefinitionAnalysis
        :return:            The possibly new AIL DiGraph and RegionIdentifier
        """
        addr_and_idx_to_blocks: dict[tuple[int, int], ailment.Block] = {}
        addr_to_blocks: dict[int, set[ailment.Block]] = defaultdict(set)

        # update blocks_map to allow node_addr to node lookup
        def _updatedict_handler(node):
            addr_and_idx_to_blocks[(node.addr, node.idx)] = node
            addr_to_blocks[node.addr].add(node)

        AILGraphWalker(ail_graph, _updatedict_handler).walk()

        # run each pass
        for pass_ in self._optimization_passes:
            # only for post region id opts
            if pass_.STAGE != OptimizationPassStage.BEFORE_REGION_IDENTIFICATION:
                continue
            if pass_.STRUCTURING and self._recursive_structurer_params["structurer_cls"].NAME not in pass_.STRUCTURING:
                l.warning(
                    "Skipping %s because it does not support structuring algorithm: %s",
                    pass_,
                    self._recursive_structurer_params["structurer_cls"].NAME,
                )
                continue

            pass_ = timethis(pass_)
            assert self.clinic is not None
            a = pass_(
                self.func,
                self.clinic.ail_manager,
                blocks_by_addr=addr_to_blocks,
                blocks_by_addr_and_idx=addr_and_idx_to_blocks,
                graph=ail_graph,
                kb=self.kb,
                reaching_definitions=reaching_definitions,
                entry_node_addr=self.clinic.entry_node_addr,
                scratch=self._optimization_scratch,
                force_loop_single_exit=self._force_loop_single_exit,
                refine_loops_with_single_successor=self._refine_loops_with_single_successor,
                expose_loop_head_backedges=self._expose_loop_head_backedges,
                force_single_loop_entry=self._force_single_loop_entry,
                **kwargs,
            )

            # should be None if no changes
            if a.out_graph:
                # use the new graph
                ail_graph = a.out_graph

        return ail_graph

    @timethis
    def _run_region_simplification_passes(
        self, ail_graph, ri: RegionIdentifier, reaching_definitions, arg_vvars: set[int], **kwargs
    ):
        """
        Runs optimizations that should be executed after a single region identification. This function will return
        two items: the new RegionIdentifier object and the new AIL Graph, which should probably be written
        back to the clinic object that the graph is from.

        Note: After each optimization run, if the optimization modifies the graph in any way then RegionIdentification
        will be run again.

        :param ail_graph:   DiGraph with AIL Statements
        :param ri:          RegionIdentifier
        :param reaching_definitions: ReachingDefinitionAnalysis
        :return:            The possibly new AIL DiGraph and RegionIdentifier
        """
        assert self.clinic is not None

        addr_and_idx_to_blocks: dict[tuple[int, int], ailment.Block] = {}
        addr_to_blocks: dict[int, set[ailment.Block]] = defaultdict(set)

        # update blocks_map to allow node_addr to node lookup
        def _updatedict_handler(node):
            addr_and_idx_to_blocks[(node.addr, node.idx)] = node
            addr_to_blocks[node.addr].add(node)

        AILGraphWalker(ail_graph, _updatedict_handler).walk()

        # run each pass
        for pass_ in self._optimization_passes:
            # only for post region id opts
            if pass_.STAGE != OptimizationPassStage.DURING_REGION_IDENTIFICATION:
                continue
            if pass_.STRUCTURING and self._recursive_structurer_params["structurer_cls"].NAME not in pass_.STRUCTURING:
                l.warning(
                    "Skipping %s because it does not support structuring algorithm: %s",
                    pass_,
                    self._recursive_structurer_params["structurer_cls"].NAME,
                )
                continue

            pass_ = timethis(pass_)
            assert self.clinic is not None
            a = pass_(
                self.func,
                self.clinic.ail_manager,
                blocks_by_addr=addr_to_blocks,
                blocks_by_addr_and_idx=addr_and_idx_to_blocks,
                graph=ail_graph,
                kb=self.kb,
                arg_vvars=arg_vvars,
                region_identifier=ri,
                reaching_definitions=reaching_definitions,
                vvar_id_start=self.vvar_id_start,
                entry_node_addr=self.clinic.entry_node_addr,
                scratch=self._optimization_scratch,
                force_loop_single_exit=self._force_loop_single_exit,
                refine_loops_with_single_successor=self._refine_loops_with_single_successor,
                expose_loop_head_backedges=self._expose_loop_head_backedges,
                force_single_loop_entry=self._force_single_loop_entry,
                peephole_optimizations=self._peephole_optimizations,
                avoid_vvar_ids=self._copied_var_ids,
                **kwargs,
            )

            # should be None if no changes
            if a.out_graph:
                # use the new graph
                ail_graph = a.out_graph

                # the graph might change! update them.
                addr_and_idx_to_blocks = {}
                addr_to_blocks = defaultdict(set)
                AILGraphWalker(ail_graph, _updatedict_handler).walk()

                cond_proc = ConditionProcessor(self.project.arch, self.clinic.ail_manager)
                # always update RI on graph change
                ri = self._recover_regions(ail_graph, cond_proc, update_graph=False)

                self.vvar_id_start = a.vvar_id_start

        if ri.graph_copy is not None:
            # RegionIdentifier updated a copy of ail_graph, so we continue with the copy
            ail_graph = ri.graph_copy
        return ail_graph, ri

    @timethis
    def _run_post_structuring_simplification_passes(self, seq_node, **kwargs):
        for pass_ in self._optimization_passes:
            if pass_.STAGE != OptimizationPassStage.AFTER_STRUCTURING:
                continue

            pass_ = timethis(pass_)
            assert self.clinic is not None
            a = pass_(
                self.func,
                self.clinic.ail_manager,
                seq=seq_node,
                scratch=self._optimization_scratch,
                peephole_optimizations=self._peephole_optimizations,
                **kwargs,
            )
            if a.out_seq:
                seq_node = a.out_seq

        return seq_node

    def _set_global_variables(self):
        table = data_symbol_table(self.project.loader.main_object)
        self.kb.variables["global"].add_data_symbol_variables(table)

    def reflow_variable_types(self, cache: DecompilationCache):
        """
        Re-run type inference on an existing variable recovery result, then rerun codegen to generate new results.

        :return:
        """

        # extract everything from the cache
        type_constraints: dict[TypeVariable, set[TypeConstraint]] = cache.type_constraints or {}
        func_typevar = cache.func_typevar
        var_to_typevar = cache.var_to_typevar
        arg_vvars = cache.arg_vvars
        stack_offset_typevars = cache.stack_offset_typevars
        stackvar_max_sizes = cache.stackvar_max_sizes
        codegen = cache.codegen
        max_tv_id = cache.max_tv_id
        tv_manager = TypeVariableManager(self.func.addr, idx=max_tv_id + 1)

        if codegen is None:
            # nothing to reflow; but this should not happen
            return None

        var_kb = self.kb

        if self.func.addr not in var_kb.dec_variables:
            # for some reason variables for the current function don't really exist...
            groundtruth = {}
        else:
            var_manager = var_kb.dec_variables[self.func.addr]
            # ground-truth types
            groundtruth = {}
            for variable in var_manager.variables_with_manual_types:
                vartype = var_manager.variable_to_types.get(variable, None)
                if vartype is not None:
                    for typevar in var_to_typevar[variable]:
                        groundtruth[typevar] = vartype

        if self.func.is_prototype_args_groundtruth_for(self._flavor):
            func_proto = self.func.get_prototype(self._flavor)
            assert func_proto is not None
            for arg_i, (_, variable) in arg_vvars.items():
                if arg_i < len(func_proto.args):
                    for tv in var_to_typevar[variable]:
                        groundtruth[tv] = func_proto.args[arg_i]

        # variables that must be interpreted as structs
        if self._vars_must_struct:
            must_struct = set()
            for var, typevars in var_to_typevar.items():
                for typevar in typevars:
                    if var.ident in self._vars_must_struct:
                        must_struct.add(typevar)
        else:
            must_struct = None

        tv_max_sizes = {}
        for v, s in stackvar_max_sizes.items():
            assert isinstance(v, SimStackVariable)
            if v in var_to_typevar:
                for tv in var_to_typevar[v]:
                    tv_max_sizes[tv] = s
            if v.offset in stack_offset_typevars:
                tv = stack_offset_typevars[v.offset]
                tv_max_sizes[tv] = s

        # Type inference
        try:
            tp = self.project.analyses[self._typehoon_cls].prep(kb=var_kb, fail_fast=self._fail_fast)(
                type_constraints,
                func_typevar,
                var_mapping=var_to_typevar,
                must_struct=must_struct,
                ground_truth=groundtruth,
                stack_offset_tvs=stack_offset_typevars,
                stackvar_max_sizes=tv_max_sizes,
                tv_manager=tv_manager,
            )
            tp.update_generated_structs(self.func.addr)
            tp.update_variable_types(
                self.func.addr,
                {v: t for v, t in var_to_typevar.items() if isinstance(v, (SimRegisterVariable, SimStackVariable))},
            )
            tp.update_variable_types(
                "global",
                {v: t for v, t in var_to_typevar.items() if isinstance(v, (SimRegisterVariable, SimStackVariable))},
                flavor=self._flavor,
            )
            # update the function prototype if needed
            func_proto = self.func.get_prototype(self._flavor)
            if (
                not self.func.is_prototype_args_groundtruth_for(self._flavor)
                # an upgraded prototype may no longer match the decompiled arguments
                and not (self.clinic is not None and self.clinic.hidden_result_pointer_upgraded)
                and func_proto is not None
                and func_proto.args
                and isinstance(codegen, CStructuredCodeGenerator)
                and codegen.cfunc is not None
            ):
                var_manager = var_kb.dec_variables[self.func.addr]
                # func_proto may be the C prototype a flavor falls back to, so never mutate it in place
                new_args = list(func_proto.args)
                for i, arg in enumerate(codegen.cfunc.arg_list):
                    if i >= len(new_args):
                        break
                    var = arg.variable
                    new_type = var_manager.get_variable_type(var)
                    if new_type is not None and type_fits_variable(new_type, var, self.project.arch):
                        # resilience: reject types that are wider than the variable itself
                        new_args[i] = new_type
                if new_args != list(func_proto.args):
                    func_proto = func_proto.copy()
                    func_proto.args = tuple(new_args)
                    self.func.set_prototype(self._flavor, func_proto)
        except Exception:  # pylint:disable=broad-except
            if self._fail_fast:
                raise
            l.warning(
                "Typehoon analysis failed. Variables will not have types. Please report to GitHub.", exc_info=True
            )

        codegen.reload_variable_types()

        return codegen

    def find_data_references_and_update_memory_data(self, seq_node: SequenceNode):
        assert self._cfg is not None

        collector = ConstantCollector()
        collector.walk(seq_node)

        added_memory_data_addrs = []
        for data_addr in collector.const_values:
            if data_addr in self._cfg.memory_data:
                continue
            if not self.project.loader.find_loadable_containing(data_addr):
                continue
            if not is_in_readonly_section(self.project, data_addr) and not is_in_readonly_segment(
                self.project, data_addr
            ):
                continue
            if self._cfg.add_memory_data(data_addr, None):
                added_memory_data_addrs.append(data_addr)

        self._cfg.tidy_data_references(
            memory_data_addrs=added_memory_data_addrs,
        )

        # New memory data entries of unknown types in executable memory may be code, so we remove these entries
        loader = self.project.loader
        for data_addr in added_memory_data_addrs:
            if self._cfg.memory_data[data_addr].sort != MemoryDataSort.Unknown:
                continue
            region = loader.find_section_containing(data_addr)
            if region is None:
                region = loader.find_segment_containing(data_addr)
            if region is not None and region.is_executable:
                del self._cfg.memory_data[data_addr]

    def transform_graph_from_ssa(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Translate an SSA AIL graph out of SSA form. This is useful for producing a non-SSA AIL graph for displaying in
        angr management.

        :param ail_graph:   The AIL graph to transform out of SSA form.
        :return:            The translated AIL graph.
        """
        dephication = self.project.analyses.GraphDephication(
            self.func,
            ail_graph,
            rewrite=True,
            variable_map=self._variable_map,
            kb=self.kb,
            fail_fast=self._fail_fast,
        )
        return dephication.output

    def transform_seqnode_from_ssa(self, seq_node: SequenceNode) -> SequenceNode:
        dephication = self.project.analyses.SeqNodeDephication(
            self.func,
            seq_node,
            rewrite=True,
            variable_map=self._variable_map,
            kb=self.kb,
            fail_fast=self._fail_fast,
        )
        return dephication.output

    def llm_refine(self) -> bool:
        """
        Use the configured LLM to suggest improved variable names, function names, and variable types.
        Returns True if any changes were made.
        """
        if self.codegen is None:
            l.warning("llm_refine: no codegen available")
            return False

        llm_client = self.project.llm_client
        if llm_client is None:
            l.error("llm_refine: no LLM client configured. Set ANGR_LLM_MODEL env var or assign project.llm_client.")
            return False

        code_text = self.codegen.text
        if not code_text:
            l.warning("llm_refine: no decompiled text available")
            return False

        changed = False
        changed |= self.llm_suggest_variable_names(llm_client=llm_client, code_text=code_text)
        changed |= self.llm_suggest_function_name(llm_client=llm_client, code_text=code_text)
        changed |= self.llm_suggest_variable_types(llm_client=llm_client, code_text=code_text)

        if changed:
            self.codegen.regenerate_text()

        self.llm_summarize_function(llm_client=llm_client, code_text=self.codegen.text)

        return changed

    def llm_suggest_variable_names(
        self, llm_client=None, code_text: str | None = None, raise_exc: bool = False
    ) -> bool:
        """
        Ask the LLM to suggest better variable names for the decompiled code.
        Returns True if any variables were renamed.

        :param raise_exc:   If True, exceptions from the LLM call are propagated to the caller.
                            If False (default), exceptions are caught and the method returns False.
        """

        from angr.llm_models import VariableNameSuggestions  # pylint:disable=import-outside-toplevel

        if llm_client is None:
            llm_client = self.project.llm_client
        if llm_client is None:
            return False
        if code_text is None:
            code_text = self.codegen.text if self.codegen else None
        if not code_text:
            return False

        var_names = list_variable_names(self.codegen, self.kb, self.func.addr)
        if not var_names:
            return False

        prompt = (
            "You are a reverse engineering assistant. Given the following decompiled C code, suggest better, "
            "more descriptive variable names. Only include variables that you want to rename. "
            "Use snake_case naming convention.\n\n"
            f"Current variable names: {var_names}\n\n"
            f"Decompiled code:\n```c\n{code_text}\n```"
        )

        result = llm_client.completion_structured(
            [{"role": "user", "content": prompt}], output_type=VariableNameSuggestions, raise_exc=raise_exc
        )
        if not result:
            return False

        changed = False
        for rename in result.renames:
            old_name, new_name = rename.old_name, rename.new_name
            if not new_name or old_name == new_name:
                continue
            try:
                edit = rename_variable(
                    self.project,
                    self.func,
                    old_name,
                    new_name,
                    kb=self.kb,
                    flavor=self._flavor,
                    rerender=False,
                )
            except DecompilationEditError as ex:
                l.debug("LLM rename %s -> %s rejected: %s", old_name, new_name, ex)
                continue
            if edit.changed:
                changed = True
                l.info("LLM renamed variable %s -> %s", old_name, new_name)

        return changed

    def llm_suggest_function_name(self, llm_client=None, code_text: str | None = None, raise_exc: bool = False) -> bool:
        """
        Ask the LLM to suggest a better function name.
        Only suggests rename for auto-generated names (starting with ``sub_`` or ``fcn.``).
        Returns True if the function was renamed.

        :param raise_exc:   If True, exceptions from the LLM call are propagated to the caller.
        """

        from angr.llm_models import FunctionNameSuggestion  # pylint:disable=import-outside-toplevel

        if llm_client is None:
            llm_client = self.project.llm_client
        if llm_client is None:
            return False
        if code_text is None:
            code_text = self.codegen.text if self.codegen else None
        if not code_text:
            return False

        if not self.func.is_default_name:
            return False
        current_name = self.func.name

        prompt = (
            "You are a reverse engineering assistant. Given the following decompiled C code, suggest a descriptive "
            "function name that reflects what the function does. Use snake_case naming convention.\n\n"
            f"Decompiled code:\n```c\n{code_text}\n```"
        )

        result = llm_client.completion_structured(
            [{"role": "user", "content": prompt}], output_type=FunctionNameSuggestion, raise_exc=raise_exc
        )
        if not result:
            return False

        new_name = result.function_name
        if not new_name or new_name == current_name:
            return False

        try:
            edit = rename_function(self.project, self.func, new_name, kb=self.kb, flavor=self._flavor, rerender=False)
        except DecompilationEditError as ex:
            l.debug("LLM function rename %s -> %s rejected: %s", current_name, new_name, ex)
            return False

        if edit.changed:
            l.info("LLM renamed function %s -> %s", current_name, new_name)
        return edit.changed

    def llm_suggest_variable_types(
        self, llm_client=None, code_text: str | None = None, raise_exc: bool = False
    ) -> bool:
        """
        Ask the LLM to suggest better C types for variables.
        Returns True if any variable types were changed.

        :param raise_exc:   If True, exceptions from the LLM call are propagated to the caller.
        """

        from angr.llm_models import VariableTypeSuggestions  # pylint:disable=import-outside-toplevel

        if llm_client is None:
            llm_client = self.project.llm_client
        if llm_client is None:
            return False
        if code_text is None:
            code_text = self.codegen.text if self.codegen else None
        if not code_text:
            return False

        varman = self.kb.dec_variables[self.func.addr]

        var_type_info = {}
        for name in list_variable_names(self.codegen, self.kb, self.func.addr):
            try:
                rv = resolve_variable(self.kb, self.func.addr, name, codegen=self.codegen, flavor=self._flavor)
            except DecompilationEditError:
                continue
            current_type = varman.get_variable_type(rv.variable)
            var_type_info[name] = str(current_type) if current_type else "unknown"

        if not var_type_info:
            return False

        prompt = (
            "You are a reverse engineering assistant. Given the following decompiled C code and the current "
            "variable types, suggest better C types for the variables. Only include variables whose types "
            "you want to change.\n\n"
            f"Current variable types: {var_type_info}\n\n"
            f"Decompiled code:\n```c\n{code_text}\n```"
        )

        result = llm_client.completion_structured(
            [{"role": "user", "content": prompt}], output_type=VariableTypeSuggestions, raise_exc=raise_exc
        )
        if not result:
            return False

        changed = False
        for type_change in result.type_changes:
            var_name, type_str = type_change.variable_name, type_change.new_type
            if not type_str:
                continue
            try:
                # reflow once at the end rather than per variable: Typehoon is expensive
                edit = set_variable_type(
                    self.project,
                    self.func,
                    var_name,
                    type_str,
                    kb=self.kb,
                    flavor=self._flavor,
                    reflow=False,
                )
            except DecompilationEditError as ex:
                l.debug("LLM retype of %s to '%s' rejected: %s", var_name, type_str, ex)
                continue
            if edit.changed:
                changed = True
                l.info("LLM changed type of %s to %s", var_name, type_str)

        if changed:
            new_codegen = reflow_types(self.project, self.func, kb=self.kb, flavor=self._flavor, rerender=False)
            if new_codegen is not None:
                self.codegen = new_codegen

        return changed

    def llm_summarize_function(
        self, llm_client=None, code_text: str | None = None, raise_exc: bool = False
    ) -> str | None:
        """
        Ask the LLM to produce a natural-language summary of what the decompiled function does.
        The summary is stored in the DecompilationCache and returned.

        Returns the summary string, or None if summarization failed.

        :param raise_exc:   If True, exceptions from the LLM call are propagated to the caller.
        """
        if llm_client is None:
            llm_client = self.project.llm_client
        if llm_client is None:
            l.warning("llm_summarize_function: no LLM client configured.")
            return None
        if code_text is None:
            code_text = self.codegen.text if self.codegen else None
        if not code_text:
            l.warning("llm_summarize_function: no decompiled text available.")
            return None

        prompt = (
            "You are a reverse engineering assistant. Given the following decompiled C code, write a concise "
            "natural-language summary of what the function does. Focus on the function's purpose, its inputs "
            "and outputs, and any important side effects. Keep the summary to a short paragraph.\n\n"
            f"Decompiled code:\n```c\n{code_text}\n```\n\n"
            "Respond with ONLY the summary text, no extra formatting."
        )

        try:
            summary = llm_client.completion([{"role": "user", "content": prompt}])
        except Exception as ex:  # pylint:disable=broad-exception-caught
            if raise_exc:
                raise AngrAIError("LLM call failed") from ex
            l.warning("llm_summarize_function: LLM call failed", exc_info=True)
            return None

        if not summary or not isinstance(summary, str):
            return None

        summary = summary.strip()
        if not summary:
            return None

        l.info("LLM generated function summary for %s", self.func.name)

        if self.cache is not None:
            self.cache.function_summary = summary

        return summary

    @staticmethod
    def options_to_params(options: list[tuple[DecompilationOption, Any]]) -> dict[str, Any]:
        """
        Convert decompilation options to a dict of params.

        :param options:   The decompilation options.
        :return:          A dict of keyword arguments.
        """

        d = {}
        for option, value in options:
            if option.convert is not None:
                d[option.param] = option.convert(value)
            else:
                d[option.param] = value
        return d


AnalysesHub.register_default("Decompiler", Decompiler)
