from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING

from angr import ailment
from angr.analyses.decompiler.ailgraph_walker import traverse_in_order
from angr.enums import Flavors
from angr.utils.ail import GraphVVarDefs
from angr.utils.ssa import get_reg_offset_base_and_size

from .traversal_engine import SimEngineSSATraversal
from .traversal_state import TraversalState

if TYPE_CHECKING:
    import networkx

    from angr.knowledge_plugins.functions.function import Function
    from angr.project import Project


l = logging.getLogger(__name__)


class _AddressTaken(ailment.AILBlockViewer):
    """Collect the frame offsets whose addresses the function takes for a use other than accessing the slot."""

    def __init__(self):
        super().__init__()
        self.offsets: set[int] = set()
        self.expr_handlers[ailment.Expr.StackBaseOffset] = self._handle_StackBaseOffset

    def _handle_Store(self, stmt_idx, stmt, block):
        if isinstance(stmt.addr, ailment.Expr.StackBaseOffset):
            self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
            if stmt.guard is not None:
                self._handle_expr(2, stmt.guard, stmt_idx, stmt, block)
            return None
        return super()._handle_Store(stmt_idx, stmt, block)

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr.addr, ailment.Expr.StackBaseOffset):
            return None
        return super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_StackBaseOffset(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr.offset, int):
            self.offsets.add(expr.offset)


class _CallCollector(ailment.AILBlockViewer):
    """Invoke a callback on every call expression."""

    def __init__(self, callback):
        super().__init__()
        self._callback = callback

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        self._callback(expr)
        return super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)


class TraversalAnalysis:
    """
    TraversalAnalysis traverses the AIL graph and collects definitions.
    """

    def __init__(
        self,
        project: Project,
        func: Function,
        ail_graph: networkx.DiGraph[ailment.Block],
        sp_tracker,
        bp_as_gpr: bool,
        stackvars: bool,
        tmps: bool,
        func_args: set[ailment.Expr.VirtualVariable],
        functions: Callable[[int | str], Function | None] | None,
        variable_map=None,
        ail_manager=None,
        start_state_blocks: set[tuple[int, int]] | None = None,
        flavor: str = Flavors.DEFAULT_FLAVOR,
        entry: ailment.Block | None = None,
        frame_store_reach: str | None = None,
    ):
        # the entry block is not always at the function address, e.g., when a leading alignment block is removed
        self._entry_key: tuple[int, int | None] = (func.addr, 0) if entry is None else (entry.addr, entry.idx)
        self.project = project
        self._stackvars = stackvars
        self._tmps = tmps
        self._function = func
        self._ail_graph = ail_graph
        self._func_args = func_args
        self.input_states: dict[ailment.Block, dict[ailment.Block | None, TraversalState]] = {}
        self.start_states: dict[ailment.Block, TraversalState] = {}
        self._start_state_blocks = start_state_blocks
        self._pending: set[ailment.Block] = set()

        self._engine_ail = SimEngineSSATraversal(
            self.project,
            self.project.simos,
            sp_tracker=sp_tracker,
            bp_as_gpr=bp_as_gpr,
            stackvars=self._stackvars,
            use_tmps=self._tmps,
            functions=functions,
            variable_map=variable_map,
            ail_manager=ail_manager,
            flavor=flavor,
        )

        if self._engine_ail._model_escapes:
            taken = _AddressTaken()
            calls = _CallCollector(self._engine_ail.collect_typed_objects)
            for block in ail_graph:
                taken.walk(block)
                calls.walk(block)
            self._engine_ail.taken_offsets = sorted(taken.offsets)
            self._engine_ail.frame_defs = GraphVVarDefs(ail_graph)
            self._engine_ail.frame_store_reach = frame_store_reach

        self._analyze()

        self.def_info = self._engine_ail.def_info
        self.clobber_defs_by_loc = self._engine_ail.clobber_defs_by_loc
        # When frame stores are modelled for devirtualized VM code, overlapping slots may create a 10-byte variable
        # that no x87 access touched. We record the offsets that an x87 access touched.
        self.fp80_stack_offsets = self._engine_ail.fp80_offsets if frame_store_reach is not None else None
        # frame offset -> start of the next stack object, for offsets that are only used to access that object
        self.pre_start_bases = {
            base: start
            for base, start in self._engine_ail.next_object_bases.items()
            if base not in self._engine_ail.direct_bases
        }
        self.clobber_def_for = self._engine_ail.clobber_def_for
        self.stack_clobber_def_for = self._engine_ail.stack_clobber_def_for
        self.stack_clobber_defs = self._engine_ail.stack_clobber_defs
        self.stack_clobber_reach = self._engine_ail.stack_clobber_reach

    #
    # Main analysis routines
    #

    def _analyze(self):
        for _ in range(2):
            entry_block = next((n for n in self._ail_graph if (n.addr, n.idx) == self._entry_key), None)
            entry_blocks = {n for n in self._ail_graph if not self._ail_graph.pred[n]}
            if entry_block is not None:
                entry_blocks.add(entry_block)
            traverse_in_order(self._ail_graph, sorted(entry_blocks), self._run_on_node)
            if not self._pending:
                break
        self._engine_ail.finalize()

    def _initial_abstract_state(self) -> TraversalState:
        state = TraversalState(self.project.arch, self._function)
        # update it with function arguments
        if self._func_args:
            for func_arg in self._func_args:
                if func_arg.parameter_category == ailment.Expr.VirtualVariableCategory.REGISTER:
                    reg_offset = func_arg.parameter_reg_offset
                    assert reg_offset is not None
                    reg_size = func_arg.size
                    state.live_registers[reg_offset].update(())
                    # get the full register if needed
                    basereg_offset, basereg_size = get_reg_offset_base_and_size(
                        reg_offset, self.project.arch, size=reg_size
                    )
                    if basereg_size != reg_size or basereg_offset != reg_offset:
                        state.live_registers[basereg_offset].update(())
                elif func_arg.parameter_category == ailment.Expr.VirtualVariableCategory.STACK:
                    offset = func_arg.parameter_stack_offset
                    assert offset is not None
                    state.live_stackvars[offset].update(())
                    state.stackvar_unify(offset, func_arg.size)
        return state

    def _record_start_state(self, node: ailment.Block, state: TraversalState) -> bool:
        if self._start_state_blocks is None or (node.addr, node.idx) in self._start_state_blocks:
            self.start_states[node] = state
            return True
        return False

    def _run_on_node(self, node: ailment.Block):
        """

        :param node:    The current node.
        :param state:   The analysis state.
        :return:        A tuple: (any changes occur, successor state)
        """

        # We keep the input states of a node with more than one predecessor for later merges
        retained = self._ail_graph.in_degree[node] > 1
        input_states = self.input_states.get(node, None)
        if input_states is None:
            state = self._initial_abstract_state()
            self.input_states[node] = {None: state}
            recorded = self._record_start_state(node, state)
            # We keep the initial state for later merges if the entry node has any predecessor
            retained = self._ail_graph.in_degree[node] > 0
        else:
            if node not in self._pending:
                return
            self._pending.discard(node)

            if len(input_states) == 1:
                state = next(iter(input_states.values()))
                recorded = self._record_start_state(node, state)
            else:
                all_states = list(input_states.values())
                state = all_states[0].copy()
                for other_state in all_states[1:]:
                    state.merge(other_state)
                recorded = self._record_start_state(node, state)
                retained = False
        # Only one slot in `input_states` references each input state, so we process the state in place unless we
        # keep it
        if recorded or retained:
            state = state.copy()
        else:
            state.reset_block_locals()
        self._engine_ail.process(state, block=node)

        succ_count = len(self._ail_graph.succ[node])
        for i, succ in enumerate(self._ail_graph.succ[node]):
            if succ is not node and self._engine_ail.hclb_side_exit_state is not None:
                succ_state = self._engine_ail.hclb_side_exit_state
            else:
                succ_state = state
            if succ not in self.input_states:
                self.input_states[succ] = {}
            existing = self.input_states[succ].get(node, None)
            self.input_states[succ][node] = succ_state.copy() if i != succ_count - 1 else succ_state
            if existing != succ_state:
                self._pending.add(succ)
        self._engine_ail.hclb_side_exit_state = None

        # memory optimization:
        if self._ail_graph.in_degree[node] <= 1:
            del self.input_states[node]
