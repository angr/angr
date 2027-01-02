from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, MutableMapping
from functools import partial
from itertools import chain
from typing import TYPE_CHECKING, TypeVar

import networkx

from angr import ailment
from angr.ailment import Block
from angr.ailment.expression import Phi, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Label, Statement
from angr.analyses.decompiler.ailgraph_walker import traverse_in_order
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.functions.function import Function
from angr.utils.ail import is_head_controlled_loop_block, same_statements
from angr.utils.ssa import is_phi_assignment

from .rewriting_engine import SimEngineSSARewriting
from .rewriting_state import RewritingState

if TYPE_CHECKING:
    from angr.ailment import Manager
    from angr.analyses.decompiler.ssailification.ssailification import Def, UDef
    from angr.project import Project

l = logging.getLogger(__name__)
T = TypeVar("T")
U = TypeVar("U")


class RewritingAnalysis:
    """
    RewritingAnalysis traverses the AIL graph, inserts phi nodes, and rewrites all expression uses to virtual variables
    when necessary.
    """

    def __init__(
        self,
        project: Project,
        func: Function,
        ail_graph: networkx.DiGraph[Block],
        phiid_to_udef: dict[int, UDef],
        block_to_phiids: dict[Block, list[int]],
        rewrite_tmps: bool,
        ail_manager: Manager,
        func_args: set[VirtualVariable],
        def_to_udef: MutableMapping[Def, UDef],
        extern_defs: set[UDef],
        incomplete_defs: set[Def],
        vvar_id_start: int = 0,
        stackvars: bool = False,
        fail_fast: bool = False,
        clobber_defs_by_loc: dict[tuple[int, int, int], list[Def]] | None = None,
        entry: Block | None = None,
    ):
        self.project = project
        self._fail_fast = fail_fast
        self._function = func
        # the entry block is not always at the function address, e.g., when a leading alignment block is removed
        self._entry_key: tuple[int, int | None] = (func.addr, 0) if entry is None else (entry.addr, entry.idx)

        self._graph = ail_graph
        self._phiid_to_udef = phiid_to_udef
        self._block_to_phiids = block_to_phiids
        self._rewrite_tmps = rewrite_tmps
        self._ail_manager = ail_manager
        self._func_args = func_args
        self._extern_defs = extern_defs
        self._engine_ail = SimEngineSSARewriting(
            self.project,
            rewrite_tmps=self._rewrite_tmps,
            incomplete_defs=incomplete_defs,
            ail_manager=ail_manager,
            vvar_id_start=vvar_id_start,
            def_to_udef=def_to_udef,
            extern_defs=extern_defs,
            stackvars=stackvars,
            fail_fast=self._fail_fast,
            clobber_defs_by_loc=clobber_defs_by_loc,
        )

        self._pending_states: dict[ailment.Block, RewritingState] = {}
        self.out_blocks = {}
        self.out_states = {}
        self.resized_func_args: dict[VirtualVariable, VirtualVariable] = {}
        # varids of the vvars the initial state holds for extern defs that are not function arguments
        self._extern_vvar_ids: set[int] = set()
        # exact-extent sources made for stack phis whose source is a wider entry definition; see
        # _exact_stack_phi_source
        self._stack_phi_arg_slices: dict[tuple[tuple[int, int | None], int, int, int], Assignment] = {}
        self._stack_phi_extern_slices: dict[tuple[int, int, int], VirtualVariable] = {}
        # loop_states stores states at the beginning of a loop block *after a loop iteration*, where the block is the
        # following:
        #    0x4036df | t4 = (rcx<8> == 0x0<64>)
        #    0x4036df | if (t4) { Goto 0x4036e2<64> } else { Goto 0x4036df<64> }
        #    0x4036df | STORE(addr=t3, data=t2, size=8, endness=Iend_LE, guard=None)
        #    0x4036df | rdi<8> = t8
        #
        self.head_controlled_loop_outstates = {}

        self._analyze()

        self.out_graph = self._make_new_graph(ail_graph)

    def _analyze(self):
        self._pre_analysis()
        entry_block = next((n for n in self._graph if (n.addr, n.idx) == self._entry_key), None)
        entry_blocks = {n for n in self._graph if not self._graph.pred[n]}
        if entry_block is not None:
            entry_blocks.add(entry_block)
        traverse_in_order(self._graph, sorted(entry_blocks), self._run_on_node)
        self._post_analysis()

    @property
    def max_vvar_id(self) -> int | None:
        return self._engine_ail.current_vvar_id

    def _make_new_graph(self, old_graph: networkx.DiGraph[ailment.Block]) -> networkx.DiGraph[ailment.Block]:
        new_graph: networkx.DiGraph[ailment.Block] = networkx.DiGraph()
        for node in old_graph:
            new_graph.add_node(self.out_blocks.get((node.addr, node.idx), node))

        for src, dst, data in old_graph.edges(data=True):
            new_graph.add_edge(
                self.out_blocks.get((src.addr, src.idx), src),
                self.out_blocks.get((dst.addr, dst.idx), dst),
                **data,
            )

        return new_graph

    def create_phi_statements(
        self, node: Block, phiid_to_udef: dict[int, UDef], phi_ids: Iterable[int]
    ) -> list[Assignment]:
        phi_stmts: list[Assignment] = []
        seen: set[tuple[str, int]] = set()
        for phi_id in phi_ids:
            udef = phiid_to_udef[phi_id]
            category = udef[0]
            for suboffset in range(udef[1], udef[1] + udef[2]):
                key = (udef[0], suboffset)
                assert not self._fail_fast or key not in seen, "Overlapping phis in a single block"
                seen.add(key)

            match category:
                case "reg":
                    _, reg_offset, reg_bytes = udef

                    phi_var = Phi(
                        self._ail_manager.next_atom(),
                        reg_bytes * self.project.arch.byte_width,
                        src_and_vvars=[],  # back patch later
                        ins_addr=node.addr,
                    )
                    phi_dst = VirtualVariable(
                        self._ail_manager.next_atom(),
                        self._engine_ail.current_vvar_id,
                        reg_bytes * self.project.arch.byte_width,
                        VirtualVariableCategory.REGISTER,
                        oident=reg_offset,
                        ins_addr=node.addr,
                    )
                    self._engine_ail.current_vvar_id += 1

                case "stack":
                    _, stack_offset, stack_size = udef

                    phi_var = Phi(
                        self._ail_manager.next_atom(),
                        stack_size * self.project.arch.byte_width,
                        src_and_vvars=[],  # back patch later
                        ins_addr=node.addr,
                    )
                    phi_dst = VirtualVariable(
                        self._ail_manager.next_atom(),
                        self._engine_ail.current_vvar_id,
                        stack_size * self.project.arch.byte_width,
                        VirtualVariableCategory.STACK,
                        oident=stack_offset,
                        ins_addr=node.addr,
                    )
                    self._engine_ail.current_vvar_id += 1
                case _:
                    raise NotImplementedError

            phi_stmt = Assignment(
                self._ail_manager.next_atom(),
                phi_dst,
                phi_var,
                ins_addr=node.addr,
            )
            phi_stmts.append(phi_stmt)

        return phi_stmts

    @staticmethod
    def insert_phi_statements(node: Block, phi_stmts: list[Assignment]) -> int:
        """
        Insert phi statements after the leading labels of the block; return the index they were inserted at.
        """
        idx = 0
        while idx < len(node.statements):
            if not isinstance(node.statements[idx], Label):
                break
            idx += 1

        if idx >= len(node.statements):
            node.statements += phi_stmts
            return idx
        node.statements = node.statements[:idx] + phi_stmts + node.statements[idx:]
        return idx

    def _reg_predicate(self, node_: Block, *, reg_offset: int) -> tuple[bool, VirtualVariable | None]:
        out_state: RewritingState = (
            self.head_controlled_loop_outstates[(node_.addr, node_.idx)]
            if is_head_controlled_loop_block(node_) and (node_.addr, node_.idx) in self.head_controlled_loop_outstates
            else self.out_states[(node_.addr, node_.idx)]
        )
        if reg_offset in out_state.registers:
            # we found a perfect hit
            existing_var = out_state.registers[reg_offset]
            if existing_var is None:
                # the vvar is not set. it should never be referenced
                return True, None
            vvar = existing_var.deep_copy(self._ail_manager)
            return True, vvar

        return False, None

    def _stack_predicate(self, node_: Block, *, stack_offset: int) -> tuple[bool, VirtualVariable | None]:
        states = self.head_controlled_loop_outstates if is_head_controlled_loop_block(node_) else self.out_states
        out_state: RewritingState | None = states.get((node_.addr, node_.idx))
        if out_state is None:
            # the node was never given an out-state (unreachable along this backward path): the stack slot is not
            # set here, so keep walking predecessors rather than raising
            return False, None
        if stack_offset in out_state.stackvars:
            existing_var = out_state.stackvars[stack_offset]
            if existing_var is None:
                # the vvar is not set. it should never be referenced
                return True, None
            vvar = existing_var.deep_copy(self._ail_manager)
            return True, vvar
        return False, None

    #
    # Main analysis routines
    #

    def _pre_analysis(self):
        for node in self._graph:
            phi_stmts = self.create_phi_statements(node, self._phiid_to_udef, self._block_to_phiids[node])
            if phi_stmts:
                pos = self.insert_phi_statements(node, phi_stmts)
                # the traversal recorded statement indices of the original block; the engine maps them back
                self._engine_ail.phi_insertions[(node.addr, node.idx)] = (pos, len(phi_stmts))

    def _initial_abstract_state(self, node) -> RewritingState:
        func_args_map = {}
        # maps the varid of each constituent register vvar of a combo-register argument to the argument vvar itself
        combo_reg_vvar_to_arg = {}
        # maps the varid of each non-combo argument vvar to its own starting offset
        arg_offset_by_varid: dict[int, int] = {}
        # we may identify args that are not identified by Traversal. make sure these still get used
        unused_func_args = set(self._func_args)
        for arg_vvar in self._func_args:
            if arg_vvar.parameter_category == VirtualVariableCategory.COMBO_REGISTER:
                # a combo-register argument spans multiple (usually non-contiguous) registers; the function body
                # reads the constituent registers individually, so we expose each constituent register vvar in the
                # initial state and keep the link back to the combo argument
                for reg_vvar in arg_vvar.reg_vvars:
                    combo_reg_vvar_to_arg[reg_vvar.varid] = arg_vvar
                    for suboffset in range(reg_vvar.reg_offset, reg_vvar.reg_offset + reg_vvar.size):
                        func_args_map[(VirtualVariableCategory.REGISTER, suboffset)] = reg_vvar
                continue
            offset = (
                arg_vvar.parameter_reg_offset
                if arg_vvar.parameter_category == VirtualVariableCategory.REGISTER
                else (
                    arg_vvar.parameter_stack_offset
                    if arg_vvar.parameter_category == VirtualVariableCategory.STACK
                    else (
                        arg_vvar.reg_offset
                        if arg_vvar.category == VirtualVariableCategory.REGISTER
                        else arg_vvar.stack_offset
                        if arg_vvar.category == VirtualVariableCategory.STACK
                        else None
                    )
                )
            )
            assert offset is not None
            arg_offset_by_varid[arg_vvar.varid] = offset
            for suboffset in range(offset, offset + arg_vvar.size):
                func_args_map[(arg_vvar.parameter_category, suboffset)] = arg_vvar

        # bytes of each (non-combo) argument that extern defs read; when the extern defs jointly read the entire
        # argument (e.g., a wide stack argument slot accessed as two narrower slices), the argument must stay
        # full-width, and the narrower reads extract from it
        arg_extern_coverage: dict[int, set[int]] = {}
        # stack arguments read as more than one slice (fields of a by-value aggregate) also stay full-width:
        # resizing to one slice would leave every other slice an undefined stack variable
        multi_slice_stack_args: set[int] = set()
        arg_first_slice: dict[int, tuple[int, int]] = {}
        for kind, offset, size in self._extern_defs:
            category = VirtualVariableCategory.REGISTER if kind == "reg" else VirtualVariableCategory.STACK
            arg_vvar = func_args_map.get((category, offset))
            if arg_vvar is not None and arg_vvar.varid not in combo_reg_vvar_to_arg:
                arg_extern_coverage.setdefault(arg_vvar.varid, set()).update(range(offset, offset + size))
                if category == VirtualVariableCategory.STACK:
                    first = arg_first_slice.setdefault(arg_vvar.varid, (offset, size))
                    if first != (offset, size):
                        multi_slice_stack_args.add(arg_vvar.varid)

        state = RewritingState(
            AILCodeLocation(node.addr, node.idx, 0, node.addr),
            self.project.arch,
            self._function,
            node,
        )
        more_args: list[VirtualVariable] = []
        for kind, offset, size in sorted(self._extern_defs):
            category = VirtualVariableCategory.REGISTER if kind == "reg" else VirtualVariableCategory.STACK
            vvar = None
            arg_vvar = func_args_map.get((category, offset))
            if (
                arg_vvar is not None
                and category == VirtualVariableCategory.STACK
                and offset >= (arg_offset := arg_offset_by_varid[arg_vvar.varid])
                and offset + size > arg_offset + arg_vvar.size
            ):
                # the def starts at or inside the argument and runs past its end (a read across adjacent stack slots);
                # resizing the argument would make it own adjacent stack storage, so the def gets its own extern vvar
                arg_vvar = None
            if arg_vvar is not None:
                unused_func_args.discard(combo_reg_vvar_to_arg.get(arg_vvar.varid, arg_vvar))
                if arg_vvar.varid in combo_reg_vvar_to_arg or arg_vvar.size == size:
                    # never resize constituent register vvars of combo-register arguments; they stay full-width, and
                    # narrower uses are handled by extraction
                    vvar = arg_vvar
                elif (
                    (arg_offset := arg_offset_by_varid[arg_vvar.varid]) <= offset
                    and offset + size <= arg_offset + arg_vvar.size
                    and (
                        arg_vvar.varid in multi_slice_stack_args
                        or arg_extern_coverage[arg_vvar.varid] >= set(range(arg_offset, arg_offset + arg_vvar.size))
                        # a register argument resized to a slice that does not start at the register would no longer
                        # be the argument the prototype names (movmskpd reads only the high half of a double)
                        or (category == VirtualVariableCategory.REGISTER and offset != arg_offset)
                    )
                ):
                    # the argument contains this def, and the entirety of the argument is read, just in multiple
                    # slices; keep the argument full-width and let the narrower reads extract from it
                    vvar = arg_vvar
                elif (resized := self.resized_func_args.get(arg_vvar)) is None:
                    # rewriting the size the arg
                    vvar = VirtualVariable(
                        arg_vvar.idx,
                        arg_vvar.varid,
                        size * 8,
                        VirtualVariableCategory.PARAMETER,
                        (category, offset),
                        **arg_vvar.tags,
                    )
                    self.resized_func_args[arg_vvar] = vvar
                else:
                    resized_offset = (
                        resized.parameter_reg_offset
                        if category == VirtualVariableCategory.REGISTER
                        else resized.parameter_stack_offset
                    )
                    if resized_offset == offset and resized.size == size:
                        vvar = resized
                    # otherwise, the argument has already been resized for a different sub-range of the same
                    # argument (e.g., a wide stack argument slot that the function accesses as two narrower
                    # slices). reusing the resized vvar would seed the resized sub-range again and leave this
                    # def's bytes out of the initial state, so this slice gets its own extern vvar below.
            if vvar is None:
                varid = self._engine_ail.current_vvar_id
                self._engine_ail.current_vvar_id += 1
                vvar = VirtualVariable(self._engine_ail.ail_manager.next_atom(), varid, size * 8, category, offset)
                self._extern_vvar_ids.add(varid)
            more_args.append(vvar)

        # update state with function arguments
        for func_arg in chain(more_args, unused_func_args):
            if func_arg.category == VirtualVariableCategory.REGISTER:
                reg_offset = func_arg.reg_offset
                for suboff in range(reg_offset, reg_offset + func_arg.size):
                    state.registers[suboff] = func_arg
            elif func_arg.category == VirtualVariableCategory.STACK:
                stack_offset = func_arg.stack_offset
                state.stackvars.assign(stack_offset, stack_offset + func_arg.size, func_arg)
            elif func_arg.parameter_category == VirtualVariableCategory.REGISTER:
                reg_offset = func_arg.parameter_reg_offset
                assert reg_offset is not None
                for suboff in range(reg_offset, reg_offset + func_arg.size):
                    state.registers[suboff] = func_arg
            elif func_arg.parameter_category == VirtualVariableCategory.STACK:
                stack_offset = func_arg.parameter_stack_offset
                assert stack_offset is not None
                state.stackvars.assign(stack_offset, stack_offset + func_arg.size, func_arg)
            elif func_arg.parameter_category == VirtualVariableCategory.COMBO_REGISTER:
                for reg_vvar in func_arg.reg_vvars:
                    for suboff in range(reg_vvar.reg_offset, reg_vvar.reg_offset + reg_vvar.size):
                        state.registers[suboff] = reg_vvar

        return state

    def _run_on_node(self, node: Block):
        """

        :param node:    The current node.
        :param state:   The analysis state.
        :return:        A tuple: (any changes occur, successor state)
        """

        state = self._pending_states.get(node, None)
        state = self._initial_abstract_state(node) if state is None else state.copy()
        block_key = (node.addr, node.idx)

        state.loc = AILCodeLocation(node.addr, node.idx, 0, node.addr)

        self._engine_ail.process(
            state,
            block=node,
        )

        if self._engine_ail.hclb_side_exit_state is not None:
            self.head_controlled_loop_outstates[block_key] = state
            state = self._engine_ail.hclb_side_exit_state
            self._engine_ail.hclb_side_exit_state = None
        self.out_states[block_key] = state
        self.out_blocks[block_key] = self._engine_ail.out_block
        for succ in self._graph.succ[node]:
            self._pending_states[succ] = state

    def _post_analysis(self):
        # update phi nodes
        for original_node in self._graph:
            node_key = original_node.addr, original_node.idx
            node = self.out_blocks.get(node_key, original_node)

            if any(
                isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and isinstance(stmt.src, Phi)
                for stmt in node.statements
            ):
                # there we go
                phi_stmts = []
                phi_extraction_stmts = []
                other_stmts = []
                for stmt in node.statements:
                    if (
                        isinstance(stmt, Assignment)
                        and isinstance(stmt.dst, VirtualVariable)
                        and isinstance(stmt.src, Phi)
                        and len(stmt.src.src_and_vvars) > 0
                    ):
                        # avoid re-assignment
                        phi_stmts.append(stmt)
                        continue
                    if not is_phi_assignment(stmt):
                        other_stmts.append(stmt)
                        continue
                    assert isinstance(stmt, Assignment)
                    assert isinstance(stmt.dst, VirtualVariable)
                    assert isinstance(stmt.src, Phi)

                    src_and_vvars: list[tuple[tuple[int, int] | None, VirtualVariable | None]] = []
                    if stmt.dst.was_reg:
                        perfect_matches = []
                        any_pred = False
                        for pred in self._graph.predecessors(original_node):
                            any_pred = True
                            vvar = self._follow_one_path_backward(
                                self._graph,
                                pred,
                                partial(self._reg_predicate, reg_offset=stmt.dst.reg_offset),
                            )
                            src_and_vvars.append(((pred.addr, pred.idx), vvar))
                            perfect_matches.append(
                                (vvar.reg_offset == stmt.dst.reg_offset and vvar.size == stmt.dst.size)
                                if vvar is not None
                                else True
                            )
                        if any_pred and (original_node.addr, original_node.idx) == self._entry_key:
                            arg_vvar = next(
                                (
                                    arg
                                    for arg in self._func_args
                                    if arg.oident
                                    in (stmt.dst.oident, (VirtualVariableCategory.REGISTER, stmt.dst.oident))
                                ),
                                None,
                            )
                            if arg_vvar is not None:
                                src_and_vvars.append((None, arg_vvar))
                        if all(perfect_matches):
                            phi_var = Phi(stmt.src.idx, stmt.src.bits, src_and_vvars=src_and_vvars)
                            phi_stmt = Assignment(stmt.idx, stmt.dst, phi_var, **stmt.tags)
                            phi_stmts.append(phi_stmt)
                        else:
                            # different sizes of vvars found; this means the variable is unused from this point on
                            continue

                    elif stmt.dst.was_stack:
                        any_pred = False
                        for pred in self._graph.predecessors(original_node):
                            any_pred = True
                            vvar = self._follow_one_path_backward(
                                self._graph,
                                pred,
                                partial(
                                    self._stack_predicate,
                                    stack_offset=stmt.dst.stack_offset,
                                ),
                            )
                            if vvar is not None:
                                vvar = self._exact_stack_phi_source(pred, vvar, stmt.dst)
                            src_and_vvars.append(((pred.addr, pred.idx), vvar))
                        if any_pred and (original_node.addr, original_node.idx) == self._entry_key:
                            arg_vvar = next(
                                (
                                    arg
                                    for arg in self._func_args
                                    if arg.oident in (stmt.dst.oident, (VirtualVariableCategory.STACK, stmt.dst.oident))
                                ),
                                None,
                            )
                            if arg_vvar is not None:
                                src_and_vvars.append((None, arg_vvar))

                        phi_var = Phi(stmt.src.idx, stmt.src.bits, src_and_vvars=src_and_vvars)
                        phi_stmt = Assignment(stmt.idx, stmt.dst, phi_var, **stmt.tags)
                        phi_stmts.append(phi_stmt)
                    else:
                        raise NotImplementedError

                stmts = phi_stmts + phi_extraction_stmts + other_stmts
                node = node.copy() if same_statements(stmts, node.statements) else node.copy(statements=stmts)
                self.out_blocks[node_key] = node

        # an argument is defined before every block, so its slice can go at the start of the predecessor, which every
        # edge out of the block passes, including the side exit of a head-controlled loop
        slices_by_pred: dict[tuple[int, int | None], list[Assignment]] = {}
        for (pred_key, *_), assignment in self._stack_phi_arg_slices.items():
            slices_by_pred.setdefault(pred_key, []).append(assignment)
        for pred_key, assignments in slices_by_pred.items():
            stmts = self.out_blocks[pred_key].statements
            idx = next(
                (i for i, s in enumerate(stmts) if not isinstance(s, Label) and not is_phi_assignment(s)), len(stmts)
            )
            self.out_blocks[pred_key] = self.out_blocks[pred_key].copy(
                statements=stmts[:idx] + assignments + stmts[idx:]
            )

    def _exact_stack_phi_source(self, pred: Block, src: VirtualVariable, dst: VirtualVariable) -> VirtualVariable:
        """
        Return a source for the stack phi `dst` that holds exactly the phi's bytes, given `src`, the vvar holding them
        at the end of `pred`. Only an entry definition that is wider than the phi and covers its bytes is replaced; any
        other source is returned as is.

        The entry definitions the initial state holds can be wider than the phis they reach: a stack argument read in
        several slices stays one full-width vvar, and an extern placeholder is seeded on every path, including paths
        that never reach the read the traversal recorded it at. A wider argument is read the way every narrower read of
        it is (`_vvar_extract`), in an assignment that `_post_analysis` inserts at the start of `pred`. A wider extern
        placeholder is replaced by the placeholder of the phi's own bytes.
        """
        src_off, dst_off = src.stack_offset, dst.stack_offset
        if (src_off, src.size) == (dst_off, dst.size) or not (
            src_off <= dst_off and dst_off + dst.size <= src_off + src.size
        ):
            return src
        if src.varid in self._extern_vvar_ids:
            key = src.varid, dst_off, dst.size
            if (placeholder := self._stack_phi_extern_slices.get(key)) is None:
                varid = self._engine_ail.current_vvar_id
                self._engine_ail.current_vvar_id += 1
                placeholder = VirtualVariable(
                    self._ail_manager.next_atom(), varid, dst.bits, VirtualVariableCategory.STACK, dst_off
                )
                self._stack_phi_extern_slices[key] = placeholder
            return placeholder.deep_copy(self._ail_manager)
        pred_key = pred.addr, pred.idx
        if not src.was_parameter or self.out_blocks.get(pred_key) is None:
            return src
        key = pred_key, src.varid, dst_off, dst.size
        if (assignment := self._stack_phi_arg_slices.get(key)) is None:
            varid = self._engine_ail.current_vvar_id
            self._engine_ail.current_vvar_id += 1
            sliced = VirtualVariable(
                self._ail_manager.next_atom(),
                varid,
                dst.bits,
                VirtualVariableCategory.STACK,
                dst_off,
                ins_addr=pred.addr,
            )
            value = self._engine_ail._vvar_extract(  # pylint:disable=protected-access
                src, dst.size, dst_off - src_off, sliced
            )
            assignment = Assignment(self._ail_manager.next_atom(), sliced, value, ins_addr=pred.addr)
            self._stack_phi_arg_slices[key] = assignment
        assert isinstance(assignment.dst, VirtualVariable)
        return assignment.dst.deep_copy(self._ail_manager)

    @staticmethod
    def _follow_one_path_backward(
        graph: networkx.DiGraph[T], src: T, predicate: Callable[[T], tuple[bool, U]]
    ) -> U | None:
        visited = set()
        return_value = None
        the_node = src
        while the_node not in visited:
            visited.add(the_node)
            stop, return_value = predicate(the_node)
            if stop:
                break
            # keep going
            more_preds = list(graph.predecessors(the_node))
            if len(more_preds) != 1:
                # no longer a single path back
                break
            the_node = more_preds[0]
        return return_value

    @staticmethod
    def _find_phi_vvar_for_reg(reg_offset: int, reg_size: int, stmts: list[Statement]) -> VirtualVariable | None:
        for stmt in stmts:
            if (
                isinstance(stmt, Assignment)
                and isinstance(stmt.src, Phi)
                and isinstance(stmt.dst, VirtualVariable)
                and stmt.dst.was_reg
                and stmt.dst.reg_offset == reg_offset
                and stmt.dst.size == reg_size
            ):
                return stmt.dst
        return None
