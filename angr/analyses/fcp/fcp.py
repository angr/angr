from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

import networkx
import pyvex

from angr import claripy
from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.propagator.vex_vars import VEXReg, VEXTmp
from angr.block import Block
from angr.calling_conventions import SimStackArg
from angr.engines.light import RegisterOffset, SimEngineLight, SimEngineNostmtVEX, SpOffset
from angr.knowledge_plugins.functions import Function
from angr.rustylib.function_graph import NodeKind  # pylint:disable=import-error,no-name-in-module
from angr.utils.bits import s2u


class SV:
    """
    SizedValue: A faster implementation of claripy.ast.BV.
    """

    __slots__ = ("bits", "value")

    def __init__(self, value, bits):
        self.value = value
        self.bits = bits

    def __eq__(self, other):
        return isinstance(other, SV) and self.value == other.value and self.bits == other.bits

    def __hash__(self):
        return hash((self.value, self.bits))


class FCPState:
    """
    The abstract state for FastConstantPropagation.
    """

    __slots__ = (
        "bp_value",
        "callee_stored_regs",
        "regs",
        "simple_stack",
        "sp_value",
        "stack",
        "tmps",
    )

    def __init__(self):
        self.tmps = {}
        self.simple_stack = {}

        self.regs: dict[int, SV] = {}
        self.stack: dict[int, SV] = {}
        self.sp_value = 0
        self.bp_value = 0

    def register_read(self, offset, size_in_bytes: int) -> int | None:
        if offset in self.regs:
            v = self.regs[offset]
            if v.bits == size_in_bytes * 8:
                return v.value
        return None

    def register_written(self, offset: int, size_in_bytes: int, value: int | None):
        if value is None:
            to_remove = set()
            for off, v in self.regs.items():
                if (off <= offset < off + v.bits // 8) or (offset <= off < offset + size_in_bytes):
                    to_remove.add(off)
            for off in to_remove:
                del self.regs[off]
        else:
            self.regs[offset] = SV(value, size_in_bytes * 8)

    def stack_read(self, offset: int, size_int_bytes: int) -> int | None:
        if offset in self.stack:
            v = self.stack[offset]
            if v.bits == size_int_bytes * 8:
                return v.value
        return None

    def stack_written(self, offset: int, size_int_bytes: int, value: int | None):
        if value is None:
            to_remove = set()
            for off, v in self.stack.items():
                if (off <= offset < off + v.bits // 8) or (offset <= off < offset + size_int_bytes):
                    to_remove.add(off)
            for off in to_remove:
                del self.stack[off]
        else:
            self.stack[offset] = SV(value, size_int_bytes * 8)

    def copy(self, with_tmps: bool = False) -> FCPState:
        new_state = FCPState()
        new_state.stack = self.stack.copy()
        new_state.regs = self.regs.copy()
        new_state.sp_value = self.sp_value
        new_state.bp_value = self.bp_value
        new_state.simple_stack = self.simple_stack.copy()
        if with_tmps:
            new_state.tmps = self.tmps.copy()
        return new_state


binop_handler = SimEngineNostmtVEX[FCPState, claripy.ast.BV, FCPState].binop_handler
dirty_handler = SimEngineNostmtVEX[FCPState, claripy.ast.BV, FCPState].dirty_handler


class SimEngineFCPVEX(
    SimEngineNostmtVEX[FCPState, SpOffset | RegisterOffset | int, None],
    SimEngineLight[type[FCPState], SpOffset | RegisterOffset | int, Block, None],
):
    """
    THe engine for FastConstantPropagation.
    """

    def __init__(self, project, bp_as_gpr: bool, replacements: dict[int, dict], load_callback: Callable | None = None):
        self.bp_as_gpr = bp_as_gpr
        self.replacements = replacements
        self._load_callback = load_callback
        self.base_state = None
        super().__init__(project)

    def _allow_loading(self, addr: int, size: int) -> bool:
        if self._load_callback is None:
            return True
        return self._load_callback(addr, size)

    def _process_block_end(self, stmt_result: list, whitelist: set[int] | None) -> None:
        if self.block.vex.jumpkind == "Ijk_Call":
            self.state.register_written(self.arch.ret_offset, self.arch.bytes, None)

    def _top(self, bits: int):
        return None

    def _is_top(self, expr: Any) -> bool:
        raise NotImplementedError

    def _handle_conversion(self, from_size: int, to_size: int, signed: bool, operand: pyvex.IRExpr) -> Any:
        return None

    def _handle_stmt_Put(self, stmt):
        v = self._expr(stmt.data)
        if stmt.offset == self.arch.sp_offset and isinstance(v, SpOffset):
            self.state.sp_value = v.offset
        elif stmt.offset == self.arch.bp_offset and not self.bp_as_gpr and isinstance(v, SpOffset):
            self.state.bp_value = v.offset
        elif isinstance(v, int):
            size = stmt.data.result_size(self.tyenv) // self.arch.byte_width
            codeloc = self._codeloc()
            self.state.register_written(stmt.offset, size, v)
            if stmt.offset != self.arch.ip_offset:
                self.replacements[codeloc][VEXReg(stmt.offset, size)] = v
        else:
            size = stmt.data.result_size(self.tyenv) // self.arch.byte_width
            self.state.register_written(stmt.offset, size, None)

    def _handle_stmt_Store(self, stmt: pyvex.IRStmt.Store):
        addr = self._expr(stmt.addr)
        if isinstance(addr, SpOffset):
            data = self._expr(stmt.data)
            if isinstance(data, int):
                self.state.stack_written(addr.offset, stmt.data.result_size(self.tyenv) // self.arch.byte_width, data)
            else:
                self.state.stack_written(addr.offset, stmt.data.result_size(self.tyenv) // self.arch.byte_width, None)

    def _handle_stmt_WrTmp(self, stmt: pyvex.IRStmt.WrTmp):
        if isinstance(stmt.data, pyvex.IRExpr.Binop) and not (
            stmt.data.op.startswith("Iop_Add")
            or stmt.data.op.startswith("Iop_Sub")
            or stmt.data.op.startswith("Iop_And")
        ):
            return
        v = self._expr(stmt.data)
        if v is not None:
            self.state.tmps[stmt.tmp] = v
            if isinstance(v, int):
                codeloc = self._codeloc()
                self.replacements[codeloc][VEXTmp(stmt.tmp)] = v

    def _handle_expr_Const(self, expr: pyvex.IRExpr.Const):
        return expr.con.value

    def _handle_expr_GSPTR(self, expr):
        return None

    def _handle_expr_Get(self, expr) -> SpOffset | None:
        if expr.offset == self.arch.sp_offset:
            return SpOffset(self.arch.bits, self.state.sp_value, is_base=False)
        if expr.offset == self.arch.bp_offset and not self.bp_as_gpr:
            return SpOffset(self.arch.bits, self.state.bp_value, is_base=False)
        size = expr.result_size(self.tyenv) // self.arch.byte_width
        v = self.state.register_read(expr.offset, size)
        if v is not None:
            codeloc = self._codeloc()
            self.replacements[codeloc][VEXReg(expr.offset, size)] = v
        return v

    def _handle_expr_GetI(self, expr):
        return None

    def _handle_expr_ITE(self, expr):
        return None

    def _handle_expr_Load(self, expr) -> int | SpOffset | None:
        addr = self._expr(expr.addr)
        if isinstance(addr, SpOffset):
            return self.state.stack.get(addr.offset)
        if isinstance(addr, int):
            size = expr.result_size(self.tyenv) // self.arch.byte_width
            if self._allow_loading(addr, size):
                # Try loading from the state
                if self.base_state is not None:
                    data = self.base_state.memory.load(addr, size, endness=expr.endness)
                    if not data.symbolic:
                        return data.args[0]
                else:
                    try:
                        return self.project.loader.memory.unpack_word(addr, size=size, endness=expr.endness)
                    except KeyError:
                        pass
        return None

    def _handle_expr_RdTmp(self, expr):
        return self.state.tmps.get(expr.tmp, None)

    def _dummy_handler(self, expr):  # pylint:disable=unused-argument,no-self-use
        return None

    _handle_expr_VECRET = _dummy_handler
    _handle_expr_CCall = _dummy_handler
    _handle_expr_Unop = _dummy_handler
    _handle_expr_Triop = _dummy_handler

    # x87 dirty helpers -- the FCP doesn't track float values, so top is correct.
    @dirty_handler
    def _handle_dirty_noop(self, expr):  # pylint:disable=unused-argument,no-self-use
        return None

    _handle_dirty_x86g_dirtyhelper_loadF80le = _handle_dirty_noop
    _handle_dirty_x86g_dirtyhelper_storeF80le = _handle_dirty_noop
    _handle_dirty_amd64g_dirtyhelper_loadF80le = _handle_dirty_noop
    _handle_dirty_amd64g_dirtyhelper_storeF80le = _handle_dirty_noop

    @binop_handler
    def _handle_binop_Add(self, expr):
        op0, op1 = self._expr(expr.args[0]), self._expr(expr.args[1])
        if isinstance(op0, SpOffset) and isinstance(op1, int):
            return SpOffset(op0.bits, s2u(op0.offset + op1, op0.bits), is_base=op0.is_base)
        if isinstance(op1, SpOffset) and isinstance(op0, int):
            return SpOffset(op1.bits, s2u(op1.offset + op0, op1.bits), is_base=op1.is_base)
        if isinstance(op0, int) and isinstance(op1, int):
            mask = (1 << expr.result_size(self.tyenv)) - 1
            return (op0 + op1) & mask
        return None

    @binop_handler
    def _handle_binop_Sub(self, expr):
        op0, op1 = self._expr(expr.args[0]), self._expr(expr.args[1])
        if isinstance(op0, SpOffset) and isinstance(op1, int):
            return SpOffset(op0.bits, s2u(op0.offset - op1, op0.bits), is_base=op0.is_base)
        if isinstance(op1, SpOffset) and isinstance(op0, int):
            return SpOffset(op1.bits, s2u(op1.offset - op0, op1.bits), is_base=op1.is_base)
        if isinstance(op0, int) and isinstance(op1, int):
            mask = (1 << expr.result_size(self.tyenv)) - 1
            return (op0 - op1) & mask
        return None

    @binop_handler
    def _handle_binop_And(self, expr):
        op0, op1 = self._expr(expr.args[0]), self._expr(expr.args[1])
        if isinstance(op0, SpOffset):
            return op0
        if isinstance(op1, SpOffset):
            return op1
        if isinstance(op0, int) and isinstance(op1, int):
            return op0 & op1
        return None


class FastConstantPropagation(Analysis):
    """
    An extremely fast constant propagation analysis that finds function-wide constant values with potentially high
    false negative rates.
    """

    def __init__(
        self,
        func: Function,
        blocks: set[Block] | None = None,
        vex_cross_insn_opt: bool = False,
        load_callback: Callable | None = None,
        block_addrs: set[int] | None = None,
    ):
        """
        :param blocks:      Only process these blocks (and what flows into them); only their addresses are used.
        :param block_addrs: The same as ``blocks``, given as addresses.
        """
        self.function = func
        self._block_addrs = block_addrs if blocks is None else {b.addr for b in blocks}
        self._vex_cross_insn_opt = vex_cross_insn_opt
        self._load_callback = load_callback

        self.replacements = {}

        self._analyze()

    def _analyze(self):
        # traverse the function graph, collect registers and stack variables that are written to
        func = self.function
        graph = func._graph
        bp_as_gpr = func._info_data().get("bp_as_gpr", False)
        replacements = defaultdict(dict)
        engine = SimEngineFCPVEX(self.project, bp_as_gpr, replacements, load_callback=self._load_callback)
        init_state = FCPState()
        if self.project.arch.call_pushes_ret:
            init_state.sp_value = self.project.arch.bytes
        init_state.bp_value = init_state.sp_value

        if self.project.arch.name in ("X86", "AMD64"):
            init_state.register_written(
                *self.project.arch.registers["ftop"],
                0,
            )

        # nodes are FunctionGraph IDs (one per distinct CodeNode); the order follows func.graph without building the
        # networkx view
        start = graph.startpoint
        if start is None:
            sorted_nodes = [
                idx for n in networkx.dfs_postorder_nodes(func.graph, None) if (idx := func._find_node(n)) is not None
            ]
        else:
            if not graph.in_local_view(start):
                raise networkx.NetworkXError(f"The node {func.startpoint} is not in the digraph.")
            sorted_nodes = graph.local_dfs_postorder(start)
        sorted_nodes.reverse()

        preds_of: dict[int, list[int]] = {}
        block_addrs = self._block_addrs or None
        if block_addrs is not None:
            # only the processed nodes and the nodes whose states flow into them (through predecessors that come
            # earlier in the order) matter
            pos = {node: i for i, node in enumerate(sorted_nodes)}
            needed = {node for node in sorted_nodes if graph.node_addr(node) in block_addrs}
            worklist = list(needed)
            while worklist:
                node = worklist.pop()
                node_pos = pos[node]
                preds_of[node] = preds = graph.local_view_predecessors(node)
                for pred in preds:
                    if pred not in needed and pos.get(pred, node_pos) < node_pos:
                        needed.add(pred)
                        worklist.append(pred)
            sorted_nodes = [node for node in sorted_nodes if node in needed]

        # stored states are never mutated, so they are shared between nodes; a block is processed on a fresh copy
        states: dict[int, FCPState] = {}
        functions = self.kb.functions
        for node in sorted_nodes:
            preds = preds_of.get(node)
            if preds is None:
                preds = graph.local_view_predecessors(node)
            input_states = [states[pred] for pred in preds if pred in states]
            state = init_state if not input_states else self._merge_states(input_states)

            kind, addr, size, _ = graph.node(node)
            if block_addrs is not None and addr not in block_addrs:
                # skip this block
                states[node] = state
                continue

            # process the block
            if kind == NodeKind.BLOCK and size == 0:
                continue
            if kind != NodeKind.BLOCK:
                # a callee (FuncNode, HookNode or SyscallNode), not a block of this function
                if functions.contains_addr(addr):
                    callee = functions.get_by_addr(addr, meta_only=True)
                    if callee.calling_convention is not None and callee.prototype is not None:
                        # consume args and overwrite the return register
                        self._handle_function(state, callee)
                continue

            state = state.copy()
            block = self.project.factory.block(addr, size=size, cross_insn_opt=self._vex_cross_insn_opt)
            engine.process(state, block=block)

            # if the node ends with a function call, call _handle_function
            callee_idx = graph.first_callee_successor(node)
            if callee_idx is not None:
                # attempt to convert it into a function
                callee_addr = graph.node_addr(callee_idx)
                callee = (
                    functions.get_by_addr(callee_addr, meta_only=True) if functions.contains_addr(callee_addr) else None
                )
                state = self._handle_function(state, callee)

            states[node] = state

        self.replacements = replacements

    @staticmethod
    def _merge_states(states: list[FCPState]) -> FCPState:
        """
        The meet of the input states (registers and stack slots that agree, maximum sp and bp). Returns an input
        state when the meet equals it, since stored states are immutable.
        """
        first = states[0]
        others = [s for s in states[1:] if s is not first]
        regs = first.regs
        stack = first.stack
        # FCPState() starts at sp = bp = 0
        sp_value = max(0, first.sp_value)
        bp_value = max(0, first.bp_value)
        if not others and sp_value == first.sp_value and bp_value == first.bp_value:
            return first
        for s in others:
            if s.regs is not regs:
                s_regs = s.regs
                regs = {k: v for k, v in regs.items() if (w := s_regs.get(k)) is v or w == v}
            if s.stack is not stack:
                s_stack = s.stack
                stack = {k: v for k, v in stack.items() if (w := s_stack.get(k)) is v or w == v}
            sp_value = max(sp_value, s.sp_value)
            bp_value = max(bp_value, s.bp_value)
        # the meet is a subset of every input, so equal sizes mean equal contents
        for s in states:
            if (
                len(s.regs) == len(regs)
                and len(s.stack) == len(stack)
                and s.sp_value == sp_value
                and s.bp_value == bp_value
            ):
                return s
        state = FCPState()
        state.regs = regs
        state.stack = stack
        state.sp_value = sp_value
        state.bp_value = bp_value
        return state

    def _handle_function(self, state: FCPState, func: Function | None) -> FCPState:
        cc = self.project.factory.cc() if func is None or func.calling_convention is None else func.calling_convention

        out_state = state.copy()
        if func is not None and func.prototype is not None:
            arg_locs = None
            try:
                arg_locs = cc.arg_locs(func.prototype)
            except (TypeError, ValueError):
                arg_locs = None

            if arg_locs is not None and None not in arg_locs:
                for arg_loc in arg_locs:
                    for loc in arg_loc.get_footprint():
                        if isinstance(loc, SimStackArg):
                            sp_value = out_state.sp_value
                            if sp_value is not None:
                                out_state.stack_read(sp_value + loc.stack_offset, loc.size)

        # clobber caller-saved regs
        for reg_name in cc.CALLER_SAVED_REGS:
            offset = self.project.arch.registers[reg_name][0]
            out_state.register_written(offset, self.project.arch.registers[reg_name][1], None)

        return out_state


AnalysesHub.register_default("FastConstantPropagation", FastConstantPropagation)
