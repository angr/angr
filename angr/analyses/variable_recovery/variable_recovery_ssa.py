from __future__ import annotations

import logging
from collections import defaultdict
from typing import TYPE_CHECKING

import networkx

from angr import ailment
from angr.ailment.expression import VirtualVariable
from angr.analyses.analysis import AnalysesHub
from angr.analyses.forward_analysis.visitors import FunctionGraphVisitor
from angr.analyses.typehoon.translator import TypeTranslator
from angr.analyses.typehoon.typevars import TypeVariable, TypeVariableManager, TypeVariables
from angr.enums import Flavors
from angr.errors import AngrVariableRecoveryError
from angr.knowledge_plugins import Function
from angr.knowledge_plugins.key_definitions import atoms
from angr.rust.typehoon.translator import RustTypeTranslator
from angr.rustylib.variable_recovery_ssa import run as run_native_engine
from angr.sim_variable import SimComboRegisterVariable, SimRegisterVariable, SimStackVariable, SimVariable

from .engine_ail import _QUAD_FP_ARCHES
from .variable_recovery_base import VariableRecoveryBase
from .variable_recovery_ssa_native import VariableRecoverySSANativeSupport

if TYPE_CHECKING:
    from angr.analyses.typehoon.typevars import TypeConstraint

l = logging.getLogger(name=__name__)


class VariableRecoverySSA(VariableRecoveryBase):
    """
    Recover variables from the SSA AIL graph of a function.

    Each virtual variable has one definition, so this analysis uses one state for the whole function and processes
    each block once. This analysis does not merge states.

    :param func:            The function to recover variables for.
    :param func_graph:      The AIL graph of the function. The graph must be in SSA form.
    :param flavor:          The decompilation flavor. Only `"rust"` lifts types through the Rust type translator.
    :param vvar_sizes:      A dict of mapped virtual variable IDs -> the widest sizes of the register or temporary
                            variables whose virtual variables differ in size.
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
        vvar_sizes: dict[int, int] | None = None,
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

        self._analyze(func_graph, stack_region_vars, multi_value_returns, vvar_sizes)

    def _analyze(
        self,
        func_graph: networkx.DiGraph[ailment.Block],
        stack_region_vars: dict[int, tuple[SimStackVariable, int]] | None,
        multi_value_returns: bool,
        vvar_sizes: dict[int, int] | None,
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
        records = []
        for i, block in enumerate(blocks):
            for stmt_idx in range(len(block.statements)):
                key = (block.addr, stmt_idx) if block.idx is None else (block.addr, block.idx, stmt_idx)
                for var, offset in manager._stmt_to_variable.get(key, ()):
                    records.append((i, stmt_idx, None, var, offset))
                for atom_hash, entries in manager._atom_to_variable.get(key, {}).items():
                    for var, offset in entries:
                        records.append((i, stmt_idx, atom_hash, var, offset))
        loader = self.project.loader
        support = VariableRecoverySSANativeSupport(self, self._variable_map)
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
            records,
            vvar_sizes or {},
        )
        support.apply_results(results)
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
                # a graph-rewriting pass may replace the entry block with a block of a different idx, so we fall
                # back to matching the address alone
                entry = next((block for block in func_graph if block.addr == entry_addr[0]), None)
        if entry is None:
            roots = [block for block in func_graph if func_graph.in_degree(block) == 0]
            if len(roots) != 1:
                return set(func_graph)
            entry = roots[0]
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
