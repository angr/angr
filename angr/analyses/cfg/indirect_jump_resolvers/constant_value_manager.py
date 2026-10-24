from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import networkx

from angr import claripy
from angr.analyses.propagator.vex_vars import VEXReg
from angr.code_location import CodeLocation

from .propagator_utils import PropagatorLoadCallback

if TYPE_CHECKING:
    from angr import SimState
    from angr.knowledge_plugins import Function
    from angr.project import Project


l = logging.getLogger(name=__name__)

# The maximum number of successor levels from the function start within which a block is selected for constant
# propagation.
# We use this value together with `MAX_LEVELS_BEFORE_JUMP` to select the blocks whose register values the indirect
# jump resolvers can use.
# Constant propagation does not process a block that is not selected, so we do not see a register write in such a
# block.
# Remember to rebuild `table_base_far_from_jump` in the binaries repository if you change this number, because its
# code under test must be within `MAX_LEVELS_FROM_START` levels of the function start.
MAX_LEVELS_FROM_START = 20
# The maximum number of predecessor levels before the indirect jump block within which a block is selected for
# constant propagation.
# Remember to run `test_decompiling_reused_entries_between_switch_cases` if you raise this number, because an
# indirect jump is resolved when some of its predecessors are not in the function graph yet.
MAX_LEVELS_BEFORE_JUMP = 5


class ConstantValueManager:
    """
    Manages the loading of registers who hold constant values.
    """

    __slots__ = (
        "func",
        "indirect_jump_addr",
        "kb",
        "mapping",
        "project",
    )

    def __init__(self, project: Project, kb, func: Function | None, ij_addr: int):
        self.project = project
        self.kb = kb
        self.func = func
        self.indirect_jump_addr = ij_addr

        self.mapping: dict[Any, dict[Any, claripy.ast.Base]] | None = None

    def release(self) -> None:
        """
        Drop the function and the mapping. A breakpoint that outlives the resolver (e.g., on a state the engine still
        holds) then keeps neither alive.
        """
        self.func = None
        self.mapping = {}

    def reg_read_callback(self, state: SimState):
        if self.mapping is None:
            self._build_mapping()
            assert self.mapping is not None

        codeloc = CodeLocation(state.scratch.bbl_addr, state.scratch.stmt_idx, ins_addr=state.scratch.ins_addr)
        if codeloc in self.mapping:
            reg_read_offset = state.inspect.attrs.reg_read_offset
            if isinstance(reg_read_offset, claripy.ast.BV) and reg_read_offset.op == "BVV":
                reg_read_offset = reg_read_offset.args[0]
            variable = VEXReg(reg_read_offset, state.inspect.attrs.reg_read_length)
            if variable in self.mapping[codeloc]:
                v = self.mapping[codeloc][variable]
                if isinstance(v, int):
                    v = claripy.BVV(v, state.inspect.attrs.reg_read_length * state.arch.byte_width)
                state.inspect.attrs.reg_read_expr = v

    def _build_mapping(self):
        # constant propagation
        l.debug("JumpTable: Propagating for %r at %#x.", self.func, self.indirect_jump_addr)

        # determine blocks to run FCP on; nodes are the function's FunctionGraph IDs
        self.mapping = {}
        assert self.func is not None
        func = self.func
        graph = func._graph
        start = graph.startpoint
        if start is None:
            return

        blocks: set[int] = set()
        succ_and_levels = [(start, 0)]
        while succ_and_levels:
            new_succs = []
            for node, level in succ_and_levels:
                if node in blocks:
                    continue
                blocks.add(node)
                if graph.node_addr(node) == self.indirect_jump_addr:
                    # stop at the indirect jump block
                    continue
                if not graph.in_local_view(node):
                    raise networkx.NetworkXError(f"The node {func._node_obj(node)} is not in the digraph.")
                for succ, data in graph.local_out_edges_with_data(node):
                    new_level = level if data.get("type") == "fake_return" else level + 1
                    if new_level <= MAX_LEVELS_FROM_START:
                        new_succs.append((succ, new_level))
            succ_and_levels = new_succs

        # - include the indirect jump block and at most `MAX_LEVELS_BEFORE_JUMP` levels of its predecessors
        ij_block = graph.block_node_at(self.indirect_jump_addr)
        if ij_block is None:
            raise networkx.NetworkXError("The node None is not in the digraph.")
        preds = [ij_block]
        for _ in range(MAX_LEVELS_BEFORE_JUMP + 1):
            new_preds = []
            for node in preds:
                if node in blocks:
                    continue
                blocks.add(node)
                if not graph.in_local_view(node):
                    raise networkx.NetworkXError(f"The node {func._node_obj(node)} is not in the digraph.")
                new_preds += graph.local_predecessors(node)
            preds = new_preds
            if not preds:
                break

        prop = self.project.analyses.FastConstantPropagation(
            func,
            block_addrs={graph.node_addr(node) for node in blocks},
            vex_cross_insn_opt=True,
            load_callback=PropagatorLoadCallback(self.project).propagator_load_callback,
        )
        self.mapping = prop.replacements
