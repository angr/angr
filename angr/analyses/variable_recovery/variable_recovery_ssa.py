from __future__ import annotations

import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from typing import TYPE_CHECKING, NamedTuple

import networkx

from angr import ailment, claripy
from angr.ailment.expression import VirtualVariable
from angr.analyses.analysis import AnalysesHub
from angr.analyses.forward_analysis.visitors import FunctionGraphVisitor
from angr.analyses.typehoon import typevars
from angr.analyses.typehoon.translator import TypeTranslator
from angr.analyses.typehoon.typeconsts import TypeConstant
from angr.analyses.typehoon.typevars import DerivedTypeVariable, TypeVariable, TypeVariableManager, TypeVariables
from angr.enums import Flavors
from angr.errors import AngrVariableRecoveryError
from angr.knowledge_plugins import Function
from angr.knowledge_plugins.key_definitions import atoms
from angr.rust.typehoon.translator import RustTypeTranslator
from angr.rustylib.variable_recovery import run as run_native_engine
from angr.sim_variable import SimComboRegisterVariable, SimRegisterVariable, SimStackVariable, SimVariable
from angr.storage.memory_mixins.paged_memory.pages.multi_values import MultiValues

from .engine_ail import _QUAD_FP_ARCHES, SimEngineVRAIL
from .engine_base import RichR
from .native_support import NativeEngineSupport
from .variable_recovery_base import VariableRecoveryBase, VariableRecoveryStateCore

if TYPE_CHECKING:
    from angr.analyses.typehoon.typevars import TypeConstraint

l = logging.getLogger(name=__name__)

VariableAnnotations = tuple[tuple[int, SimVariable], ...]


class VariableIntervals:
    """
    A store of non-overlapping byte intervals. Each interval holds the variable annotations of the last value that
    was stored to the interval.
    """

    __slots__ = ("_annotations", "_ends", "_starts")

    def __init__(self):
        self._starts: list[int] = []
        self._ends: list[int] = []
        self._annotations: list[VariableAnnotations] = []

    def store(self, start: int, size: int, annotations: VariableAnnotations) -> None:
        if size <= 0:
            return
        end = start + size
        lo = bisect_right(self._ends, start)
        hi = bisect_left(self._starts, end)
        starts = [start]
        ends = [end]
        annos = [annotations]
        if lo < hi:
            if self._starts[lo] < start:
                starts.insert(0, self._starts[lo])
                ends.insert(0, start)
                annos.insert(0, self._annotations[lo])
            if self._ends[hi - 1] > end:
                starts.append(end)
                ends.append(self._ends[hi - 1])
                annos.append(self._annotations[hi - 1])
        self._starts[lo:hi] = starts
        self._ends[lo:hi] = ends
        self._annotations[lo:hi] = annos

    def load(self, start: int, size: int) -> list[tuple[int, SimVariable]] | None:
        """
        :return:    The variable annotations of the intervals in a byte range, or None if the intervals do not cover
                    the whole byte range.
        """
        end = start + size
        lo = bisect_right(self._ends, start)
        hi = bisect_left(self._starts, end)
        if lo >= hi or self._starts[lo] > start or self._ends[hi - 1] < end:
            return None
        if hi - lo == 1:
            return list(self._annotations[lo])
        found: dict[tuple[int, SimVariable], None] = {}
        for i in range(lo, hi):
            if i > lo and self._starts[i] != self._ends[i - 1]:
                return None
            for annotation in self._annotations[i]:
                found[annotation] = None
        return list(found)


class VariableRecoverySSAState(VariableRecoveryStateCore):
    """
    The state of VariableRecoverySSA. We use one state for the whole function. Each store keeps the last value that
    was stored to each location.
    """

    def __init__(
        self,
        analysis: VariableRecoverySSA,
        func: Function,
        *,
        tv_manager: TypeVariableManager,
        typevars: TypeVariables,  # pylint:disable=redefined-outer-name
        type_constraints: dict[TypeVariable, set[TypeConstraint]],
        func_typevar: TypeVariable,
        stack_offset_typevars: dict[int, TypeVariable],
        func_graph: networkx.DiGraph[ailment.Block],
    ):
        super().__init__(
            func.addr,
            analysis,
            analysis.project.arch,
            func,
            analysis.project,
            tv_manager=tv_manager,
            typevars=typevars,
            type_constraints=type_constraints,
            func_typevar=func_typevar,
            stack_offset_typevars=stack_offset_typevars,
        )
        self.block_idx: int | None = None
        self._stack = VariableIntervals()
        self._globals = VariableIntervals()
        # dict of register offset -> the stored values and the blocks that stored them
        self._registers: defaultdict[int, list[tuple[ailment.Block | None, claripy.ast.BV]]] = defaultdict(list)
        # The block that is reading an undefined register. None to make every stored value visible.
        self.block: ailment.Block | None = None
        self._func_graph = func_graph
        self._descendants: dict[ailment.Block, set[ailment.Block]] = {}

    def _is_visible(self, src: ailment.Block | None) -> bool:
        """
        :return: True if a register value that `src` stored is visible in the current block. False otherwise.
        """
        if src is None or self.block is None or src is self.block:
            return True
        descendants = self._descendants.get(src)
        if descendants is None:
            descendants = networkx.descendants(self._func_graph, src) if src in self._func_graph else set()
            self._descendants[src] = descendants
        return self.block in descendants

    def _byte_size(self, data: claripy.ast.BV | claripy.ast.FP) -> int:
        return (data.size() + self.arch.byte_width - 1) // self.arch.byte_width

    def stack_variables_at(
        self, stack_offset: int, size: int, endness: str | None = None
    ) -> list[tuple[int, SimVariable]] | None:
        return self._stack.load(stack_offset, size)

    def stack_store(self, stack_offset: int, data: claripy.ast.BV | claripy.ast.FP, endness: str | None = None) -> None:
        self._stack.store(stack_offset, self._byte_size(data), tuple(self.extract_variables(data)))

    def stack_pin(self, stack_offset: int, variable: SimVariable, keep_existing: bool) -> None:
        if keep_existing and self._stack.load(stack_offset, 1) is not None:
            return
        self._stack.store(stack_offset, 1, ((0, variable),))

    def register_load(self, offset: int, size: int, endness: str | None = None) -> MultiValues | None:
        value = next((v for src, v in self._registers.get(offset, ()) if self._is_visible(src)), None)
        if value is None:
            return None
        bits = size * self.arch.byte_width
        if value.size() == bits:
            return MultiValues(value)
        if value.size() < bits:
            return None
        return MultiValues(self.annotate_with_variables(self.top(bits), self.extract_variables(value)))

    def register_store(self, offset: int, data: claripy.ast.BV | MultiValues) -> None:
        if isinstance(data, MultiValues):
            value = data.one_value()
            if value is None:
                raise AngrVariableRecoveryError("Cannot store multiple values to a register.")
            data = value
        self._registers[offset].append((self.block, data))

    def global_variables_at(
        self, addr: int, size: int, endness: str | None = None
    ) -> list[tuple[int, SimVariable]] | None:
        return self._globals.load(addr, size)

    def global_store(self, addr: int, data: claripy.ast.BV | claripy.ast.FP, endness: str | None = None) -> None:
        self._globals.store(addr, self._byte_size(data), tuple(self.extract_variables(data)))


class PendingPhiSources(NamedTuple):
    """
    The sources of a phi node whose definitions were not visited when the phi node was visited.
    """

    block: ailment.Block
    stmt_idx: int
    ins_addr: int
    phi: ailment.Expr.Phi
    typevar: TypeVariable
    vvars: list[VirtualVariable]


class SimEngineVRSSA(SimEngineVRAIL):
    """
    The engine of VariableRecoverySSA. It only accepts AIL statements in SSA form.
    """

    state: VariableRecoverySSAState

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pending_phi_sources: list[PendingPhiSources] = []
        # dict of the locations of phi nodes with pending sources -> the variables that the phi nodes define
        self._pending_phi_variables: dict[tuple[ailment.Block, int], SimVariable] = {}
        # dict of blocks -> statement indices -> the register virtual variables that the statements read before the
        # definitions of the virtual variables were visited
        self._early_reads: defaultdict[ailment.Block, defaultdict[int, set[int]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self._defer_early_reads = True
        # Clinic does not transform the blocks that the function entry cannot reach into SSA form, so we only require
        # SSA form in reachable blocks
        self.require_ssa = True
        # The blocks that VariableRecoveryFast visited twice
        self.revisited_blocks: set[ailment.Block] = set()
        # The derived type variables that variables use as their type variables, and the bases of these derived type
        # variables
        self._variable_typevars: dict[int, TypeVariable] = {}
        self._carried_bases: set[TypeVariable | TypeConstant] = set()

    def _is_pending_source(self, vvar: VirtualVariable) -> bool:
        if not vvar.was_reg:
            return False
        vvar_id = self._mapped_vvarid(vvar.varid)
        return (vvar.varid if vvar_id is None else vvar_id) not in self.vvar_region

    def _handle_stmt_Assignment(self, stmt):
        if self.require_ssa and isinstance(stmt.dst, ailment.Expr.Register):
            raise AngrVariableRecoveryError(
                f"VariableRecoverySSA only works on SSA AIL, but {stmt} assigns to a register."
            )
        super()._handle_stmt_Assignment(stmt)

    def _handle_expr_Register(self, expr):
        if self.require_ssa:
            raise AngrVariableRecoveryError(
                f"VariableRecoverySSA only works on SSA AIL, but found the register {expr}."
            )
        return super()._handle_expr_Register(expr)

    def _read_from_vvar(self, vvar, expr=None, create_variable: bool = True, vvar_id: int | None = None):
        mapped_id = vvar.varid if vvar_id is None else vvar_id
        if not vvar.was_reg or mapped_id in self.vvar_region:
            return super()._read_from_vvar(vvar, expr=expr, create_variable=create_variable, vvar_id=vvar_id)

        if self._defer_early_reads:
            self._early_reads[self.block][self.stmt_idx].add(mapped_id)
        # An undefined register shares its variable with the earlier reads of the register that reach this block
        self.state.block = self.block
        try:
            return super()._read_from_vvar(vvar, expr=expr, create_variable=create_variable, vvar_id=vvar_id)
        finally:
            self.state.block = None

    def _is_persistent_base(self, base: TypeVariable | TypeConstant) -> bool:
        """
        :return:    True if an expression that derives a type variable from `base` builds an equal derived type variable
                    every time the expression is evaluated. False otherwise.
        """
        if base in self._carried_bases:
            return True
        return isinstance(base, TypeVariable) and self.state.typevars.typevar_to_variable(base) is not None

    def _assign_to_vvar(self, vvar, richr, src=None, dst=None, create_variable: bool = True, vvar_id=None):
        typevar = richr.typevar
        # VariableRecoveryFast visited each block in or after a loop twice. When an expression built the same derived
        # type variable on both visits, the second visit related the derived type variable to itself, which makes
        # `_finalize_type_constraints` drop the default integer bounds of the derived type variable. We add the same
        # constraint to recover the same types.
        rebuilt = (
            isinstance(typevar, DerivedTypeVariable)
            and id(typevar) not in self._variable_typevars
            and self.block in self.revisited_blocks
            and not richr.data.concrete
            and self._is_persistent_base(typevar.type_var)
        )
        variable = super()._assign_to_vvar(
            vvar, richr, src=src, dst=dst, create_variable=create_variable, vvar_id=vvar_id
        )
        if (
            variable is not None
            and isinstance(typevar, DerivedTypeVariable)
            and self.state.typevars.has_type_variable_for(variable)
            and self.state.typevars.get_type_variable(variable) is typevar
        ):
            self._variable_typevars[id(typevar)] = typevar
            self._carried_bases.add(typevar.type_var)
            if rebuilt:
                self.state.add_type_constraint(typevars.Subtype(typevar, typevar))
        return variable

    def _handle_expr_Phi(self, expr: ailment.Expr.Phi):
        tvs = set()
        pending = []
        for _, vvar in expr.src_and_vvars:
            if vvar is None:
                continue
            if self._is_pending_source(vvar):
                pending.append(vvar)
                continue
            r = self._read_from_vvar(vvar, expr=vvar, vvar_id=self._mapped_vvarid(vvar.varid))
            if r.typevar is not None:
                tvs.add(r.typevar)

        tv = self.tv_manager.new_tv()
        for tv_ in tvs:
            self.state.add_type_constraint(typevars.Subtype(tv, tv_))
        if pending:
            self._pending_phi_sources.append(
                PendingPhiSources(self.block, self.stmt_idx, self.ins_addr, expr, tv, pending)
            )
        return RichR(self.state.top(expr.bits), typevar=tv)

    def _link_phi_sources(self, variable: SimVariable, phi: ailment.Expr.Phi) -> None:
        for _, vvar in phi.src_and_vvars:
            if vvar is None:
                continue
            if self._is_pending_source(vvar):
                self._pending_phi_variables[self.block, self.stmt_idx] = variable
            else:
                self._link_phi_source(variable, phi, vvar)

    def resolve_pending_phi_sources(self, state: VariableRecoverySSAState) -> None:
        """
        Process the phi sources that were skipped because their definitions were not visited yet.
        """
        self.state = state
        for pending in self._pending_phi_sources:
            self.block = pending.block
            self.stmt_idx = pending.stmt_idx
            self.ins_addr = pending.ins_addr
            variable = self._pending_phi_variables.get((pending.block, pending.stmt_idx))
            for vvar in pending.vvars:
                r = self._read_from_vvar(vvar, expr=vvar, vvar_id=self._mapped_vvarid(vvar.varid))
                if r.typevar is not None:
                    self.state.add_type_constraint(typevars.Subtype(pending.typevar, r.typevar))
                if variable is not None:
                    self._link_phi_source(variable, pending.phi, vvar)
        self._pending_phi_sources = []
        self._pending_phi_variables = {}

    def replay_early_reads(self, state: VariableRecoverySSAState) -> None:
        """
        Process again the statements that read register virtual variables before the definitions of the virtual
        variables were visited.
        """
        self._defer_early_reads = False
        self.require_ssa = False
        for block, stmts in self._early_reads.items():
            whitelist = {
                stmt_idx for stmt_idx, vvar_ids in stmts.items() if any(v in self.vvar_region for v in vvar_ids)
            }
            if whitelist:
                state.block_addr = block.addr
                state.block_idx = block.idx
                self.process(state, block=block, whitelist=whitelist)
        self._early_reads.clear()


class VariableRecoverySSA(VariableRecoveryBase):
    """
    Recover variables from the SSA AIL graph of a function.

    Each virtual variable has one definition, so this analysis uses one state for the whole function and processes
    each block once. This analysis does not merge states.

    :param func:            The function to recover variables for.
    :param func_graph:      The AIL graph of the function. The graph must be in SSA form.
    :param flavor:          The decompilation flavor. Only `"rust"` lifts types through the Rust type translator.
    :param native:          Use the native engine. The Python engine is used when this parameter is False, or when the
                            variable manager of the function already has records of variables at statements.
    """

    def __init__(
        self,
        func: Function | str | int,
        func_graph: networkx.DiGraph[ailment.Block],
        entry_node_addr: int | ailment.Address | None = None,
        func_ret_var: SimVariable | None = None,
        unify_variables: bool = True,
        func_arg_vvars: dict[int, tuple[VirtualVariable, SimVariable]] | None = None,
        vvar_to_vvar: dict[int, int] | None = None,
        type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]] | None = None,
        stack_region_vars: dict[int, tuple[SimStackVariable, int]] | None = None,
        type_translator: TypeTranslator | None = None,
        variable_map=None,
        flavor: str | None = None,
        multi_value_returns: bool = False,
        native: bool = True,
    ):
        self._variable_map = variable_map
        if not isinstance(func, Function):
            func = self.kb.functions[func]
        if len(func_graph) == 0:
            raise AngrVariableRecoveryError(f"The AIL graph of function {func!r} is empty.")

        VariableRecoveryBase.__init__(
            self,
            func,
            1,
            False,
            vvar_to_vvar=vvar_to_vvar,
            func_graph=func_graph,
            entry_node_addr=entry_node_addr,
            flavor=flavor,
        )

        self._func_arg_vvars = func_arg_vvars
        self._func_ret_var = func_ret_var
        self._unify_variables = unify_variables
        self.tv_manager = TypeVariableManager(self.function.addr)

        rust_types = flavor == Flavors.RUST_FLAVOR
        if type_translator is not None:
            self.type_lifter = type_translator
        elif rust_types:
            self.type_lifter = RustTypeTranslator(self.project.arch, func_addr=self.function.addr)
        else:
            self.type_lifter = TypeTranslator(self.project.arch, func_addr=self.function.addr)
        self.vvar_type_hints = {}
        if type_hints:
            self._parse_type_hints(type_hints)
        if rust_types:
            self._collect_rust_type_hints(func_graph)
        elif self.project.is_go_binary:
            self._collect_go_type_hints(func_graph)

        self.var_to_typevars: defaultdict[SimVariable, set[TypeVariable]] = defaultdict(set)
        self.typevars = TypeVariables()
        self.type_constraints: dict[TypeVariable, set[TypeConstraint]] = defaultdict(set)
        self.func_typevar = self.tv_manager.new_tv(name=func.name)
        self.ret_val_size = None
        self.stack_offset_typevars: dict[int, TypeVariable] = {}

        manager = self.variable_manager[self.function.addr]
        self.native = native and not manager._stmt_to_variable and not manager._atom_to_variable
        if self.native:
            self._analyze_native(func_graph, stack_region_vars, multi_value_returns)
            return

        engine = SimEngineVRSSA(
            self.project,
            self.kb,
            vvar_to_vvar=self.vvar_to_vvar,
            vvar_type_hints=self.vvar_type_hints,
            stack_region_vars=stack_region_vars,
            type_lifter=self.type_lifter,
            func_ret_var=self._func_ret_var,
            tv_manager=self.tv_manager,
            variable_map=self._variable_map,
            flavor=flavor,
            multi_value_returns=multi_value_returns,
        )
        self._analyze(engine, func_graph)

    def _analyze_native(
        self,
        func_graph: networkx.DiGraph[ailment.Block],
        stack_region_vars: dict[int, tuple[SimStackVariable, int]] | None,
        multi_value_returns: bool,
    ) -> None:
        arch = self.project.arch
        blocks, revisited = self._traversal_order(func_graph)
        reachable = self._reachable_blocks(func_graph)
        for block in blocks:
            if not isinstance(block, ailment.Block):
                raise AngrVariableRecoveryError(f"VariableRecoverySSA only works on AIL blocks, but got {block!r}.")
        visited = set(blocks)
        nodes = blocks + [node for node in func_graph if node not in visited]
        indices = {node: i for i, node in enumerate(nodes)}
        successors = [[indices[succ] for succ in func_graph.successors(node)] for node in nodes]
        flags = [(block in revisited, block in reachable) for block in blocks]

        initial_sp = arch.bytes if arch.call_pushes_ret else 0
        initial_registers = []
        if arch.sp_offset is not None:
            initial_registers.append((arch.sp_offset, 0, initial_sp, 0))
        # We do not store a stack address to bp when the function uses bp as a general-purpose register
        if arch.bp_offset is not None and not self.function.info.get("bp_as_gpr", False):
            initial_registers.append((arch.bp_offset, 0, initial_sp + 0x100000, 0))
        if arch.name.startswith("MIPS"):
            t9_offset, t9_size = arch.registers["t9"]
            initial_registers.append((t9_offset, 1, self.function.addr, t9_size * arch.byte_width))

        return_address = None
        if arch.call_pushes_ret:
            ret_addr_var = self._return_address_variable()
            return_address = ret_addr_var, ret_addr_var.offset

        arguments = []
        for arg_vvar, arg in (self._func_arg_vvars or {}).values():
            arg_vvar_id = arg_vvar.varid
            if self.vvar_to_vvar:
                arg_vvar_id = self.vvar_to_vvar.get(arg_vvar_id, arg_vvar_id)
            if isinstance(arg, SimRegisterVariable):
                arguments.append((arg_vvar_id, arg, arg.bits, 1, arg.reg))
            elif isinstance(arg, SimStackVariable):
                arguments.append((arg_vvar_id, arg, arg.bits, 0, arg.offset))
            elif isinstance(arg, SimComboRegisterVariable):
                arguments.append((arg_vvar_id, arg, arg.bits, 1, arg.reg_offsets[0]))
            else:
                raise TypeError(f"Unsupported function argument type {type(arg)}")

        manager = self.variable_manager[self.function.addr]
        counters = manager._variable_counters
        loader = self.project.loader
        support = NativeEngineSupport(self, self._variable_map)
        results = run_native_engine(
            support,
            blocks,
            successors,
            flags,
            (
                self.function.addr,
                arch.bits,
                arch.bytes,
                arch.byte_width,
                arch.sp_offset,
                arch.ip_offset,
                arch.lr_offset,
                arch.name in _QUAD_FP_ARCHES,
                multi_value_returns,
                loader.min_addr,
                loader.max_addr,
            ),
            initial_registers,
            return_address,
            arguments,
            self._func_ret_var,
            self.vvar_to_vvar or {},
            list(self.vvar_type_hints.items()),
            [(varid, var, offset) for varid, (var, offset) in (stack_region_vars or {}).items()],
            (counters["register"], counters["stack"], counters["constant"]),
            self.tv_manager._counter,
        )
        support.apply_results(results)
        self._post_analysis()

    def _analyze(self, engine: SimEngineVRSSA, func_graph: networkx.DiGraph[ailment.Block]) -> None:
        if self._func_ret_var is not None:
            self.typevars.add_type_variable(self._func_ret_var, self.tv_manager.new_tv())

        state = self._initial_state(engine, func_graph)
        blocks, engine.revisited_blocks = self._traversal_order(func_graph)
        reachable = self._reachable_blocks(func_graph)
        for block in blocks:
            if not isinstance(block, ailment.Block):
                raise AngrVariableRecoveryError(f"VariableRecoverySSA only works on AIL blocks, but got {block!r}.")
            engine.require_ssa = block in reachable
            state.block_addr = block.addr
            state.block_idx = block.idx
            engine.process(state, block=block, fail_fast=self._fail_fast)
        engine.resolve_pending_phi_sources(state)
        engine.replay_early_reads(state)

        self._post_analysis()

    def _reachable_blocks(self, func_graph: networkx.DiGraph[ailment.Block]) -> set[ailment.Block]:
        """
        :return:    The blocks that the function entry can reach.
        """
        entry_addr = self.function.addr if self.entry_node_addr is None else self.entry_node_addr
        if isinstance(entry_addr, int):
            entry = next((block for block in func_graph if block.addr == entry_addr), None)
        else:
            entry = next(
                (block for block in func_graph if block.addr == entry_addr[0] and block.idx == entry_addr[1]), None
            )
        if entry is None:
            return set(func_graph)
        reachable = networkx.descendants(func_graph, entry)
        reachable.add(entry)
        return reachable

    def _traversal_order(
        self, func_graph: networkx.DiGraph[ailment.Block]
    ) -> tuple[list[ailment.Block], set[ailment.Block]]:
        """
        Replay the worklist of VariableRecoveryFast on the graph without processing any block.

        :return:    The blocks in the order of their first visits, and the blocks that VariableRecoveryFast visited
                    twice.
        """
        visitor = FunctionGraphVisitor(self.function, graph=func_graph)
        visits: dict[ailment.Block, int] = defaultdict(int)
        blocks: list[ailment.Block] = []
        while (block := visitor.next_node()) is not None:
            if visits[block] >= 2:
                continue
            if visits[block] == 0:
                blocks.append(block)
            visits[block] += 1
            visitor.revisit_successors(block, include_self=False)
        return blocks, {block for block, count in visits.items() if count == 2}

    def _initial_state(
        self, engine: SimEngineVRSSA, func_graph: networkx.DiGraph[ailment.Block]
    ) -> VariableRecoverySSAState:
        arch = self.project.arch
        state = VariableRecoverySSAState(
            self,
            self.function,
            tv_manager=self.tv_manager,
            typevars=self.typevars,
            type_constraints=self.type_constraints,
            func_typevar=self.func_typevar,
            stack_offset_typevars=self.stack_offset_typevars,
            func_graph=func_graph,
        )
        initial_sp = state.stack_address(arch.bytes if arch.call_pushes_ret else 0)
        if arch.sp_offset is not None:
            state.register_store(arch.sp_offset, initial_sp)
        # We do not store a stack address to bp when the function uses bp as a general-purpose register
        if arch.bp_offset is not None and not self.function.info.get("bp_as_gpr", False):
            state.register_store(arch.bp_offset, initial_sp + 0x100000)

        if arch.call_pushes_ret:
            ret_addr_var = self._return_address_variable()
            ret_addr = state.annotate_with_variables(claripy.BVS("ret_addr", arch.bits), [(0, ret_addr_var)])
            state.stack_store(ret_addr_var.offset, ret_addr)
            self.variable_manager[self.function.addr].add_variable("stack", ret_addr_var.offset, ret_addr_var)

        if arch.name.startswith("MIPS"):
            t9_offset, t9_size = arch.registers["t9"]
            state.register_store(t9_offset, claripy.BVV(self.function.addr, t9_size * arch.byte_width))

        if self._func_arg_vvars:
            self._seed_argument_vvars(state, engine.vvar_region, self._func_arg_vvars)
        return state

    def _post_analysis(self):
        VariableRecoveryBase._post_analysis(self)

        self.global_variable_manager.assign_variable_names(labels=self.kb.labels)
        self.variable_manager[self.function.addr].assign_variable_names()

        if self._unify_variables:
            self.variable_manager[self.function.addr].unify_variables()

        for var, typevar_set in self.typevars._typevars.items():
            self.var_to_typevars[var] = typevar_set
        self._finalize_type_constraints(self.var_to_typevars, self.type_constraints, self.func_typevar)

        self.variable_manager[self.function.addr].ret_val_size = self.ret_val_size


AnalysesHub.register_default("VariableRecoverySSA", VariableRecoverySSA)
