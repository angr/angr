from __future__ import annotations

import logging
from collections import defaultdict

import networkx

from angr import ailment
from angr.ailment import Expr, Stmt
from angr.ailment.block_walker import AILBlockViewer
from angr.analyses.stack_pointer_tracker import vm_entry_sp_alignment
from angr.code_location import CodeLocation, ExternalCodeLocation
from angr.knowledge_plugins.key_definitions import atoms
from angr.knowledge_plugins.key_definitions.constants import OP_AFTER
from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
from angr.sim_type import (
    SimCppClass,
    SimStruct,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeInt,
    SimTypeLong,
    SimTypeLongLong,
    SimTypeNum,
    SimTypeShort,
)
from angr.sim_variable import SimRegisterVariable, SimVariable
from angr.utils.ail import has_call
from angr.utils.ssa import AILBlacklistExprTypeWalker

from .ailgraph_walker import AILGraphWalker, RemoveNodeNotice
from .dead_global_stores import CallGlobalReads
from .equal_value_reuse import EqualValueReuser
from .format_calls import FormatCallModel, find_defs_overwritten_by_calls
from .frame_may_reads import frame_read_vvars
from .optimization_passes.duplicate_branch_merger import (
    DEFAULT_MAX_DUPLICATED_BRANCH_STMTS,
    merge_duplicate_branches,
)
from .optimization_passes.optimization_pass import OptimizationPassStage
from .optimization_passes.vm_equivalent_definition_sinker import EquivalentDefinitionSinker
from .peephole_optimizations.vm_variable_rotate import VariableRotateFromShifts, VariableRotateRewriter
from .vm_canonical_forms import CanonicalFormResolver
from .vm_context_globals import find_vm_context_layout, forward_vm_context_stores, promote_vm_context_slots
from .vm_packed_slots import forward_packed_slot_reads
from .vm_stack_select import fold_stack_select_loads

l = logging.getLogger(name=__name__)


def _same_vvar(a, b) -> bool:
    if a is None or b is None:
        return a is b
    return a.varid == b.varid


def _phi_sources_moved(block, old_src, new_srcs):
    """
    Return the statements of `block` with every phi entry of the predecessor `old_src` moved to `new_srcs`.

    This function returns None if no phi names `old_src`.
    This function returns False if a phi already has an entry from one of `new_srcs` with a different value.
    """
    new_statements = None
    for idx, stmt in enumerate(block.statements):
        if not (isinstance(stmt, Stmt.Assignment) and isinstance(stmt.src, Expr.Phi)):
            continue
        srcs = list(stmt.src.src_and_vvars)
        moved = [vvar for src, vvar in srcs if src == old_src]
        if not moved:
            continue
        value = moved[0]
        kept = [(src, vvar) for src, vvar in srcs if src != old_src]
        for new_src in new_srcs:
            existing = [vvar for src, vvar in kept if src == new_src]
            if existing:
                if any(not _same_vvar(e, value) for e in existing):
                    return False
            else:
                kept.append((new_src, value))
        if new_statements is None:
            new_statements = list(block.statements)
        new_phi = Expr.Phi(stmt.src.idx, stmt.src.bits, kept, **stmt.src.tags)
        new_statements[idx] = Stmt.Assignment(stmt.idx, stmt.dst, new_phi, **stmt.tags)
    return new_statements


def _retarget_past(pred, node, succ, graph) -> bool:
    """
    Point the final jump of `pred` at `succ` instead of `node`, which is being removed.
    The new target uses `succ.idx`, because `succ` may be a copy of another block.
    This function returns False if the final statement is a conditional jump that does not name `node`.
    """
    stmt = pred.statements[-1]
    if isinstance(stmt, Stmt.Jump):
        target = Expr.Const(None, succ.addr, stmt.target.bits)
        pred.statements[-1] = Stmt.Jump(stmt.idx, target, target_idx=succ.idx, **stmt.tags)
        return True
    if not isinstance(stmt, Stmt.ConditionalJump):
        return True
    # `pred` has another successor at the address of `node`, so we also match the idx
    by_idx = any(s is not node and s.addr == node.addr for s in graph.successors(pred))

    def _names(target, target_idx):
        return (
            isinstance(target, Expr.Const)
            and target.value == node.addr
            and (not by_idx or (target_idx or None) == (node.idx or None))
        )

    tt, ft = stmt.true_target, stmt.false_target
    tt_idx, ft_idx = stmt.true_target_idx, stmt.false_target_idx
    updated = False
    if _names(tt, tt_idx):
        tt, tt_idx, updated = Expr.Const(None, succ.addr, tt.bits), succ.idx, True
    if _names(ft, ft_idx):
        ft, ft_idx, updated = Expr.Const(None, succ.addr, ft.bits), succ.idx, True
    if updated:
        pred.statements[-1] = Stmt.ConditionalJump(
            stmt.idx, stmt.condition, tt, ft, true_target_idx=tt_idx, false_target_idx=ft_idx, **stmt.tags
        )
    return updated


def _successor_named(graph, block, target, target_idx):
    """
    Find the successor of `block` that a jump target names.
    We match by address, and also by idx when several successors share the address.
    This function returns None if no single successor matches.
    """
    if not isinstance(target, Expr.Const):
        return None
    cands = [s for s in graph.successors(block) if s.addr == target.value]
    if len(cands) > 1:
        cands = [s for s in cands if (s.idx or None) == (target_idx or None)]
    return cands[0] if len(cands) == 1 else None


def _flag_check_folded_jump(graph, head, check, setter):
    """
    Build the jump of `head` that goes directly to the targets of `check`.
    The arm through `setter` takes the false target of `check`.
    This function returns None if a target of `check` does not name a single successor.
    """
    last, chk = head.statements[-1], check.statements[-1]
    taken = _successor_named(graph, head, last.true_target, last.true_target_idx)
    t_node = _successor_named(graph, check, chk.true_target, chk.true_target_idx)
    f_node = _successor_named(graph, check, chk.false_target, chk.false_target_idx)
    if taken not in (check, setter) or t_node is None or f_node is None:
        return None
    if taken is setter:
        t_node, f_node = f_node, t_node
    return Stmt.ConditionalJump(
        None,
        last.condition,
        Expr.Const(None, t_node.addr, chk.true_target.bits),
        Expr.Const(None, f_node.addr, chk.false_target.bits),
        true_target_idx=t_node.idx,
        false_target_idx=f_node.idx,
        **chk.tags,
    )


def _flag_check_copy(graph, head, check, setter) -> bool:
    """
    Check whether `setter` jumps to `check`, or to a copy of `check` that only `setter` reaches while only `head`
    reaches `check`.
    `setter` is the block that stores 1 to the flag copy of Themida.
    """
    (target,) = graph.successors(setter)
    if target == check:
        return True
    return (
        target.addr == check.addr
        and len(target.statements) == len(check.statements) == 2
        and target.statements[-1].likes(check.statements[-1])
        and list(graph.predecessors(target)) == [setter]
        and list(graph.predecessors(check)) == [head]
        and set(graph.successors(target)) == set(graph.successors(check))
    )


class VMDeobfuscationSimplifierMixin:
    """
    The AIL graph transforms that PUSHAN runs on a devirtualized function.
    This mixin attaches the transforms to the stage-based Clinic of angr.

    Each transform takes the AIL graph and returns the AIL graph. Some transforms change the graph in place.
    The transforms only use `self.project`, `self.kb` and `self.function` of the Clinic.
    """

    #
    # Driver
    #

    #: The number of rounds of un-referencing, stack SSA and simplification that we run after the transforms.
    #: Each round resolves one more level of indirection through the emulated operand stack of a VM.
    VM_DEOBF_SSA_ROUNDS = 6

    #: The maximum number of statements in a duplicated if/else arm that we merge.
    VM_DEOBF_MAX_DUPLICATED_STMTS = DEFAULT_MAX_DUPLICATED_BRANCH_STMTS

    #: Transform names and whether we re-simplify the function afterwards, in the order of PUSHAN.
    VM_DEOBF_TRANSFORMS = (
        ("remove_all_empty_nodes", False),
        ("_remove_cyclic_def_use", True),
        ("remove_same_branches", True),
        ("calculate_flags_simplifier", True),
        ("_remove_cyclic_def_use", True),
        ("remove_all_empty_nodes", True),
        ("consecutive_store_load_across_blocks", True),
        ("separate_overlapping_blocks", True),
        ("move_common_suffix_to_next_node", True),
        ("conseq_xor_simplification", True),
        ("_remove_cyclic_def_use", True),
        ("remove_redundant_conditional_check", True),
        ("remove_all_empty_nodes", True),
        ("and_multiple_conditions", False),
        ("and_multiple_conditions", False),
        ("and_multiple_conditions", False),
        ("remove_redundant_conditional_check", False),
        ("run_global_simplification_passes", False),
        ("_remove_cyclic_def_use", False),
        ("remove_same_branches", False),
        ("coalesce_stack_copies", True),
    )

    def coalesce_stack_copies(self, ail_graph):
        """Collapse the chains of stack-slot copies that the VM leaves behind. See StackCopyCoalescer."""
        from angr.analyses.decompiler.stack_copy_coalescer import StackCopyCoalescer

        entry = next((bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr), None)
        coalescer = StackCopyCoalescer(ail_graph, entry=entry)
        graph = coalescer.run()
        l.debug(
            "coalesce_stack_copies: %d uses rewritten, %d assignments removed",
            coalescer.propagated,
            coalescer.removed,
        )
        return graph

    def run_global_simplification_passes(self, ail_graph):
        """Run the AFTER_GLOBAL_SIMPLIFICATION optimization passes again on the output of the transforms."""
        _, ail_graph = self._run_simplification_passes(
            ail_graph,
            stack_items=self.stack_items,
            stage=OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION,
            arg_vvars=self.arg_vvars,
        )
        return ail_graph

    def _run_vm_deobfuscation_simplifications(self, ail_graph):
        """
        Run the devirtualization clean-up transforms of PUSHAN, and re-simplify the function between the transforms.
        """
        for idx, (name, resimplify) in enumerate(self.VM_DEOBF_TRANSFORMS):
            transform = getattr(self, name)
            try:
                returned = transform(ail_graph)
            except Exception:  # pylint:disable=broad-except
                l.warning("VM-deobfuscation transform %s failed; skipping it", name, exc_info=True)
                continue
            if returned is not None:
                ail_graph = returned
            if resimplify:
                ail_graph = self._vm_deobf_resimplify(ail_graph)
        return ail_graph

    def _vm_seed_initial_values(self, ail_graph):
        """
        Add `ail_propagator_init_values` as statements at the top of the entry block.

        The deobfuscator starts in the middle of a function, so the recovered graph reads the pointers that the
        caller set up before any statement writes them. For Tigress, these pointers are the addresses of the input
        and output buffers of the VM.
        """
        init = self.ail_propagator_init_values
        if not init:
            return ail_graph
        entry = next((bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr), None)
        if entry is None:
            return ail_graph

        arch = self.project.arch
        ins_addr = next(
            (stmt.tags.get("ins_addr") for stmt in entry.statements if stmt.tags.get("ins_addr")), entry.addr
        )

        def _fresh(expr):
            # the caller built these expressions, so we give them ids from our manager
            if isinstance(expr, Expr.StackBaseOffset):
                return Expr.StackBaseOffset(self._ail_manager.next_atom(), expr.bits, expr.offset)
            return expr

        seeded = []
        for stack_offset, propvalue in init.get("stack", []):
            value = propvalue.one_expr
            if value is None:
                continue
            addr = Expr.StackBaseOffset(self._ail_manager.next_atom(), arch.bits, stack_offset)
            seeded.append(
                Stmt.Store(
                    self._ail_manager.next_atom(),
                    addr,
                    _fresh(value),
                    value.bits // arch.byte_width,
                    arch.memory_endness,
                    ins_addr=ins_addr,
                )
            )
        for reg_offset, propvalue in init.get("reg", []):
            value = propvalue.one_expr
            if value is None or reg_offset in (arch.sp_offset, arch.bp_offset):
                # the stack pointer tracker already seeds sp and bp with the frame base
                continue
            dst = Expr.Register(self._ail_manager.next_atom(), reg_offset, value.bits)
            seeded.append(Stmt.Assignment(self._ail_manager.next_atom(), dst, _fresh(value), ins_addr=ins_addr))

        if not seeded:
            return ail_graph
        at = 1 if entry.statements and isinstance(entry.statements[0], Stmt.Label) else 0
        entry.statements = entry.statements[:at] + seeded + entry.statements[at:]
        l.info("Seeded %d initial value(s) at the devirtualized entry block", len(seeded))
        return ail_graph

    @staticmethod
    def _vm_graph_fingerprint(ail_graph):
        """
        Count the statements and the unresolved memory accesses in the graph.
        """
        stmts = 0
        memory_ops = 0
        for block in ail_graph.nodes():
            stmts += len(block.statements)
            text = block.dbg_repr()
            memory_ops += text.count("Load(") + text.count("STORE(")
        return stmts, memory_ops

    def _vm_drop_unreachable(self, ail_graph):
        """
        Remove the blocks that the entry block no longer reaches.
        Dephication fails on these blocks, because liveness only covers the blocks that the entry block reaches.
        """
        entry = next((bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr), None)
        if entry is None:
            return ail_graph
        reachable = networkx.descendants(ail_graph, entry) | {entry}
        unreachable = [bb for bb in ail_graph if bb not in reachable]
        if unreachable:
            l.debug("Dropping %d block(s) the devirtualized entry no longer reaches", len(unreachable))
            ail_graph.remove_nodes_from(unreachable)
        return ail_graph

    def _vm_repair_phis(self, ail_graph):
        """
        Remove the phi entries whose source blocks are no longer predecessors.
        The transforms remove and rewire blocks, and dephication raises on the stale entries.
        A phi that keeps a single source becomes a plain copy.
        """
        new_blocks = {}
        for block in ail_graph.nodes():
            preds = {(p.addr, p.idx) for p in ail_graph.predecessors(block)}
            new_statements = None
            for idx, stmt in enumerate(block.statements):
                if not (isinstance(stmt, Stmt.Assignment) and isinstance(stmt.src, Expr.Phi)):
                    continue
                kept = [(src, vvar) for src, vvar in stmt.src.src_and_vvars if src in preds]
                if len(kept) == len(stmt.src.src_and_vvars):
                    continue
                if not kept:
                    # No entry is left. We keep one entry without a value for each current predecessor, so that
                    # the block keys exist.
                    kept = [(src, None) for src in sorted(preds)]
                    if not kept:
                        continue
                if new_statements is None:
                    new_statements = list(block.statements)
                if len(kept) == 1 and kept[0][1] is not None:
                    new_src = kept[0][1]
                else:
                    new_src = Expr.Phi(stmt.src.idx, stmt.src.bits, kept, **stmt.src.tags)
                new_statements[idx] = Stmt.Assignment(stmt.idx, stmt.dst, new_src, **stmt.tags)
            if new_statements is not None:
                new_block = block.copy()
                new_block.statements = new_statements
                new_blocks[block] = new_block

        if new_blocks:
            AILGraphWalker(ail_graph, lambda node: new_blocks.get(node, None), replace_nodes=True).walk()
        return ail_graph

    def _vm_sink_equivalent_definitions(self, ail_graph):
        """
        Replace each phi whose operands hold one value with a single definition at the join.
        We run this in every stack-SSA round.
        """
        entry = next((bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr), None)
        if entry is None:
            return ail_graph
        sinker = EquivalentDefinitionSinker(ail_graph, entry, self._ail_manager)
        replacements = sinker.run()
        if replacements:
            l.debug("Sank %d equivalent definition(s) into their joins", sinker.sunk)
            AILGraphWalker(ail_graph, replacements.get, replace_nodes=True).walk()
        return ail_graph

    def _vm_drop_defs_overwritten_by_calls(self, ail_graph):
        """
        Remove a stack-variable definition when the next mention of the variable is a scanf-family call that writes
        every byte that is read later.
        An example is the VM flag word that is pushed into the slot that the program passes to `scanf("%d", ...)`.
        """
        dead = find_defs_overwritten_by_calls(ail_graph, FormatCallModel(self.project, self.kb), self.project.arch)
        if not dead:
            return ail_graph
        new_blocks = {}
        for block in ail_graph:
            drop = dead.get((block.addr, block.idx))
            if drop:
                new_block = block.copy()
                new_block.statements = [stmt for i, stmt in enumerate(block.statements) if i not in drop]
                new_blocks[block] = new_block
        l.debug("Dropped %d definition(s) overwritten by a call", sum(len(v) for v in dead.values()))
        AILGraphWalker(ail_graph, lambda node: new_blocks.get(node, None), replace_nodes=True).walk()
        return ail_graph

    def _vm_recognize_variable_rotates(self, ail_graph):
        """
        Rewrite shift pairs that rotate a value by a variable amount as rotates.
        We run this last, because the earlier simplifications match shifts.
        """
        rewriter = VariableRotateRewriter(
            VariableRotateFromShifts(self.project, self.kb, self._ail_manager, self.function.addr)
        )
        new_blocks = {}
        for block in ail_graph:
            before = rewriter.rewritten
            new_block = rewriter.walk(block)
            if rewriter.rewritten != before:
                new_blocks[block] = new_block
        if new_blocks:
            AILGraphWalker(ail_graph, new_blocks.get, replace_nodes=True).walk()
        return ail_graph

    def _vm_reuse_equal_values(self, ail_graph):
        """
        Rewrite recomputations of a value to the virtual variable that already holds the value. See EqualValueReuser.
        """
        entry = next((bb for bb in ail_graph if (bb.addr, bb.idx) == self.entry_node_addr), None)
        if entry is None:
            return ail_graph
        reuser = EqualValueReuser(ail_graph, entry)
        replacements = reuser.run()
        if replacements:
            l.debug("Reused %d equal value(s)", reuser.reused)
            AILGraphWalker(ail_graph, replacements.get, replace_nodes=True).walk()
        return ail_graph

    def _vm_resolve_canonical_forms(self, ail_graph):
        """
        Rewrite expressions whose rolling-key terms cancel into the constant, stack address or value that they equal.
        See CanonicalFormResolver.
        """
        resolver = CanonicalFormResolver(ail_graph, self.project.arch.bits, self._ail_manager, self._next_vvar_id)
        replacements = resolver.run()
        if replacements:
            l.debug("Resolved %d keyed expression(s), named %d load(s)", resolver.resolved, resolver.named)
            AILGraphWalker(ail_graph, replacements.get, replace_nodes=True).walk()
        return ail_graph

    def _vm_deobf_resimplify(self, ail_graph):
        """
        Run `_simplify_function` and `_simplify_blocks` with the arguments that the post-SSA simplification of
        Clinic uses.
        """
        forward_packed_slot_reads(ail_graph)
        ail_graph = self._vm_reuse_equal_values(ail_graph)
        ail_graph = self._vm_resolve_canonical_forms(ail_graph)
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stackarg_offset_manager=self._stackarg_offset_manager,
            unify_variables=True,
            narrow_expressions=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            removed_vvar_ids=self._removed_vvar_ids,
            arg_vvars=self.arg_vvars,
            preserve_vvar_ids=self._preserve_vvar_ids,
        )
        ail_graph = self._simplify_blocks(
            ail_graph,
            stack_pointer_tracker=self._spt,
            preserve_vvar_ids=self._preserve_vvar_ids,
            type_hints=self._type_hints,
        )
        if self._vm_fold_constant_branches(ail_graph):
            ail_graph = self._vm_drop_unreachable(ail_graph)
            ail_graph = self._vm_repair_phis(ail_graph)
        return ail_graph

    @staticmethod
    def _vm_fold_constant_branches(ail_graph) -> int:
        """
        Replace a conditional jump on a constant with a jump to the taken target, and remove the edge to the other
        target. We skip a block when the two targets are not two distinct successors.
        """
        folded = 0
        for block in list(ail_graph):
            if not block.statements:
                continue
            last = block.statements[-1]
            if not (
                isinstance(last, Stmt.ConditionalJump)
                and isinstance(last.condition, Expr.Const)
                and isinstance(last.condition.value, int)
                and isinstance(last.true_target, Expr.Const)
                and isinstance(last.false_target, Expr.Const)
                and last.true_target.value != last.false_target.value
            ):
                continue
            if last.condition.value:
                taken, taken_idx, other = last.true_target, last.true_target_idx, last.false_target
            else:
                taken, taken_idx, other = last.false_target, last.false_target_idx, last.true_target
            succs = list(ail_graph.successors(block))
            taken_succs = [s for s in succs if s.addr == taken.value]
            other_succs = [s for s in succs if s.addr == other.value]
            if len(succs) != 2 or len(taken_succs) != 1 or len(other_succs) != 1:
                continue
            block.statements = [*block.statements[:-1], Stmt.Jump(last.idx, taken, taken_idx, **last.tags)]
            ail_graph.remove_edge(block, other_succs[0])
            folded += 1
        return folded

    def and_multiple_conditions(self, ail_graph):
        """
        Merge two consecutive guards around the same body into one guard.

            node:    if (c1) goto merge_a; else goto body_a;     node:    if (c1 && c2) goto merge_b;
            body_a:  S                                     ==>                else goto body_b;
            merge_a: if (c2) goto merge_b; else goto body_b;     body_b:  S
            body_b:  S

        The merged code does not run S a second time when both guards fail, and does not evaluate c2 when c1 fails.
        We therefore require that S only has stores of values without loads and calls, and that c2 has no calls.
        """

        def find_if_else_triangle(node):
            # find this shape in the graph
            #                       node_a
            #                      /    \
            #                node_b      \
            #                     \      /
            #                      node_c
            succs = list(ail_graph.successors(node))
            if len(succs) != 2:
                return None, None
            for merge, body in (succs, succs[::-1]):
                if (
                    ail_graph.in_degree(merge) == 2
                    and ail_graph.has_edge(body, merge)
                    and ail_graph.in_degree(body) == 1
                    and ail_graph.out_degree(body) == 1
                ):
                    return merge, body
            return None, None

        def arm_statements(node):
            return [stmt for stmt in node.statements if not isinstance(stmt, (Stmt.Label, Stmt.Jump))]

        def is_idempotent_arm(stmts):
            for stmt in stmts:
                if not isinstance(stmt, Stmt.Store):
                    return False
                walker = AILBlacklistExprTypeWalker((Expr.Load, Expr.Call, Expr.DirtyExpression))
                walker.walk_statement(stmt)
                if walker.has_blacklisted_exprs:
                    return False
            return bool(stmts)

        def same_statements(stmts_a, stmts_b):
            return len(stmts_a) == len(stmts_b) and all(a.likes(b) for a, b in zip(stmts_a, stmts_b))

        def jumps_to(block, true_node, false_node):
            stmt = block.statements[-1]
            return (
                isinstance(stmt, Stmt.ConditionalJump)
                and _successor_named(ail_graph, block, stmt.true_target, stmt.true_target_idx) is true_node
                and _successor_named(ail_graph, block, stmt.false_target, stmt.false_target_idx) is false_node
            )

        new_blocks = {}
        touched = set()
        merges = []
        for node in list(ail_graph.nodes()):
            merge_a, body_a = find_if_else_triangle(node)
            if merge_a is None or len(merge_a.statements) != 2:
                continue
            merge_b, body_b = find_if_else_triangle(merge_a)
            if merge_b is None or len(merge_b.statements) != 2:
                continue
            if touched.intersection((node, merge_a, body_a, merge_b, body_b)):
                continue
            if not (node.statements and jumps_to(node, merge_a, body_a) and jumps_to(merge_a, merge_b, body_b)):
                continue
            arm_a, arm_b = arm_statements(body_a), arm_statements(body_b)
            if not (is_idempotent_arm(arm_a) and same_statements(arm_a, arm_b)):
                continue
            cond_b = merge_a.statements[-1]
            if has_call(cond_b.condition):
                continue

            cond_a = node.statements[-1]
            new_condition = Expr.BinaryOp(
                self._ail_manager.next_atom(),
                "LogicalAnd",
                (cond_a.condition, cond_b.condition),
                False,
                **cond_a.condition.tags,
            )
            new_node = node.copy()
            new_node.statements = node.statements[:-1] + [
                Stmt.ConditionalJump(
                    cond_a.idx,
                    new_condition,
                    Expr.Const(None, merge_b.addr, cond_b.true_target.bits),
                    Expr.Const(None, body_b.addr, cond_b.false_target.bits),
                    true_target_idx=merge_b.idx,
                    false_target_idx=body_b.idx,
                    **cond_a.tags,
                )
            ]
            new_blocks[node] = new_node
            touched.update((node, merge_a, body_a, merge_b, body_b))
            merges.append((node, merge_a, body_a, merge_b, body_b))

        if not merges:
            return ail_graph

        for node, merge_a, body_a, merge_b, body_b in merges:
            # `merge_a` defines nothing, so the values that reached `merge_b` through `merge_a` now come from `node`
            new_statements = []
            phi_updated = False
            for stmt in merge_b.statements:
                if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.src, Expr.Phi):
                    phi_updated = True
                    src_and_vvars = [
                        ((node.addr, node.idx) if src == (merge_a.addr, merge_a.idx) else src, vvar)
                        for src, vvar in stmt.src.src_and_vvars
                    ]
                    new_phi = Expr.Phi(stmt.src.idx, stmt.src.bits, src_and_vvars, **stmt.src.tags)
                    stmt = Stmt.Assignment(stmt.idx, stmt.dst, new_phi, **stmt.tags)
                new_statements.append(stmt)
            if phi_updated:
                new_merge_b = merge_b.copy()
                new_merge_b.statements = new_statements
                new_blocks[merge_b] = new_merge_b
            ail_graph.remove_nodes_from((merge_a, body_a))
            ail_graph.add_edge(node, merge_b)
            ail_graph.add_edge(node, body_b)

        AILGraphWalker(ail_graph, lambda node: new_blocks.get(node, None), replace_nodes=True).walk()
        return ail_graph

    def conseq_xor_simplification(self, ail_graph):
        # tmp_4075 = 82 ^ tmp_4071;                   ==>>              tmp_4075 = 82 ^ tmp_4071;
        # tmp_4080 = tmp_4075 ^ tmp_4071;                               tmp_4080 = 82;
        new_blocks = {}

        for node in ail_graph.nodes():
            new_stmts = []
            idx = 0
            while idx < len(node.statements):
                stmt = node.statements[idx]
                if idx + 1 < len(node.statements):
                    nex_stmt = node.statements[idx + 1]
                    if (
                        isinstance(stmt, Stmt.Assignment)
                        and isinstance(stmt.src, Expr.BinaryOp)
                        and stmt.src.op == "Xor"
                        and isinstance(nex_stmt, Stmt.Assignment)
                        and isinstance(nex_stmt.src, Expr.BinaryOp)
                        and nex_stmt.src.op == "Xor"
                        and nex_stmt.src.operands[0].likes(stmt.dst)
                        and nex_stmt.src.operands[1].likes(stmt.src.operands[1])
                    ):
                        new_stmt = Stmt.Assignment(
                            src=stmt.src.operands[0], dst=nex_stmt.dst, idx=stmt.idx, **stmt.tags
                        )
                        new_stmts.append(stmt)
                        new_stmts.append(new_stmt)
                        idx += 1
                    else:
                        new_stmts.append(stmt)
                else:
                    new_stmts.append(stmt)

                idx += 1

            if new_stmts != node.statements:
                new_block = node.copy()
                new_block.statements = new_stmts
                new_blocks[node] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def move_common_suffix_to_next_node(self, ail_graph):
        # if (tmp_1369)
        #     {
        #         v20 = v1;
        #     v56 = & v18;
        #     }
        #     else
        #     {
        #         v52 = (v1 >> 10 == 1 ? -1: 1);
        #     v53 = (v1 >> 21 == 1 ? 1: 0);
        #     v54 = (v1 >> 18 == 1 ? 1: 0);
        #     (unsigned int)
        #     v55 = K32EnumProcessModules(v29, & v35, 8, & v31);
        #     v5 = v55;
        #     v26 = ~((int)v5);
        #     v25 = ~((int)v5);
        #     v15 = [D]
        #     amd64g_calculate_rflags_all(0x13 < 64 >, Conv(32->64, ((BitwiseNeg
        #                                                             Load(addr=stack_base-4784, size=4, endness=Iend_LE)) & (
        #                                                               BitwiseNeg
        #                                                               Load(addr=stack_base-4780, size=4, endness=Iend_LE)))), 0x0 < 64 >, 0x0 < 64 >) | v52 & 0x400 | v53 * 0x200000 & 0x200000 | v54 * 0x40000 & 0x40000;
        #     v0 = ~(~(-1 + ((64 & ~(~(v15))) >> 6)) | -5368823256) + ~(~(~(-1 + ((64 & ~(~(v15))) >> 6))) | -5368823472);
        #     if (5369814829 + -(__ROL__(*(v0) ^ (int)v0, 1) - 1) - 919160423 != sub_1400d5150)
        #     {
        #     v20 = v15;
        #     v56 = & v18;
        #     }
        #     else
        #     {
        #     v21 = v15;
        #     v57 = * ((long long * ) & v35);
        #     v7 =[D] amd64g_calculate_rflags_all(0x0 < 64 >, cc_dep1 < 8 >, 0x0 < 64 >, 0x1 < 64 > ) | (v21 >> 10 == 1 ? -1: 1) & 0x400 | (
        #                 v21 >> 21 == 1 ? 1: 0) * 0x200000 & 0x200000 | (v21 >> 18 == 1 ? 1: 0) * 0x40000 & 0x40000;
        #     v3 = K32GetModuleBaseNameA(v29, v57, & v37, 260);
        #     v20 = v7;
        #     v56 = & v18;
        #     }
        #     }
        # move v56=&18 to the common successor
        new_blocks = {}

        for node in ail_graph.nodes():
            preds = list(ail_graph.predecessors(node))
            # We only move statements out of predecessors whose only successor is `node`.
            # A predecessor with another successor would lose the moved statements on that edge.
            if len(preds) > 1 and node not in preds and all(ail_graph.out_degree(pred) == 1 for pred in preds):
                common_stmts = preds[0].statements[:]

                for pred in preds[1:]:
                    tmp_comon_stmts = []
                    iter_ind = -1
                    while abs(iter_ind) <= min(len(common_stmts), len(pred.statements)):
                        if common_stmts[iter_ind].likes(pred.statements[iter_ind]) and not isinstance(
                            common_stmts[iter_ind], (Expr.Call, Stmt.Label)
                        ):
                            tmp_comon_stmts.append(common_stmts[iter_ind])
                        else:
                            common_stmts = list(reversed(tmp_comon_stmts[:]))
                            break
                        iter_ind = iter_ind - 1
                    if len(common_stmts) == 0:
                        break

                if len(common_stmts) != 0:
                    keep_jmp_stmt = False
                    if isinstance(common_stmts[-1], Stmt.Jump):
                        keep_jmp_stmt = True

                    # we remove these statements from the predecessors
                    for pred in preds:
                        new_stmts = pred.statements[: -len(common_stmts)]
                        if keep_jmp_stmt:
                            new_stmts.append(common_stmts[-1])
                        new_block = pred.copy()
                        new_block.statements = new_stmts
                        new_blocks[pred] = new_block

                    new_stmts = []
                    if isinstance(node.statements[0], Stmt.Label):
                        new_stmts.append(node.statements[0])

                    # we add the statements to the common successor
                    if keep_jmp_stmt:
                        # we do not move the jump statement to the common successor
                        new_stmts = new_stmts + common_stmts[:-1]
                    else:
                        new_stmts = new_stmts + common_stmts

                    if isinstance(node.statements[0], Stmt.Label):
                        new_stmts = new_stmts + node.statements[1:]
                    else:
                        new_stmts = new_stmts + node.statements[:]

                    new_block = node.copy()
                    new_block.statements = new_stmts
                    new_blocks[node] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def calculate_flags_simplifier(self, ail_graph):
        # this siplifies if (!(((char)[D] x86g_calculate_eflags_all(0xf<32>, Load(addr=0x4260bc0<32>, size=4, endness=Iend_LE), 0x0<32>, 0x0<32>) | 2 | (char)v31 & 0 | (char)(v32 << 21) & 0 | (char)(v33 << 18) & 0) & 64))
        # to this        if (!(((char)[D] x86g_calculate_eflags_all(0xf<32>, Load(addr=0x4260bc0<32>, size=4, endness=Iend_LE), 0x0<32>, 0x0<32>) & 64 ))
        # We only need the zero bit, which `& 64` selects, so we remove the other flag bits that are ORed into the
        # result of x86g_calculate_eflags_all.

        new_blocks = {}
        for node in ail_graph:
            if isinstance(node.statements[-1], Stmt.ConditionalJump):
                if (
                    isinstance(node.statements[-1].condition, Expr.BinaryOp)
                    and node.statements[-1].condition.op == "CmpEQ"
                    and isinstance(node.statements[-1].condition.operands[1], Expr.Const)
                    and node.statements[-1].condition.operands[1].value == 0
                ):
                    # check if the outermost operation is an AND with 64
                    if (
                        isinstance(node.statements[-1].condition.operands[0], Expr.BinaryOp)
                        and node.statements[-1].condition.operands[0].op == "And"
                        and isinstance(node.statements[-1].condition.operands[0].operands[1], Expr.Const)
                        and node.statements[-1].condition.operands[0].operands[1].value == 64
                    ):
                        if (
                            isinstance(node.statements[-1].condition.operands[0].operands[0], Expr.BinaryOp)
                            and node.statements[-1].condition.operands[0].operands[0].op == "Or"
                            and isinstance(
                                node.statements[-1].condition.operands[0].operands[0].operands[0], Expr.BinaryOp
                            )
                            and node.statements[-1].condition.operands[0].operands[0].operands[0].op == "Or"
                            and isinstance(
                                node.statements[-1].condition.operands[0].operands[0].operands[0].operands[0],
                                Expr.BinaryOp,
                            )
                            and node.statements[-1].condition.operands[0].operands[0].operands[0].operands[0].op == "Or"
                            and isinstance(
                                node.statements[-1]
                                .condition.operands[0]
                                .operands[0]
                                .operands[0]
                                .operands[0]
                                .operands[0],
                                Expr.BinaryOp,
                            )
                            and node.statements[-1]
                            .condition.operands[0]
                            .operands[0]
                            .operands[0]
                            .operands[0]
                            .operands[0]
                            .op
                            == "Or"
                        ):
                            ccall = (
                                node.statements[-1]
                                .condition.operands[0]
                                .operands[0]
                                .operands[0]
                                .operands[0]
                                .operands[0]
                                .operands[0]
                            )
                            if (
                                isinstance(ccall, Expr.VEXCCallExpression)
                                and ccall.callee == "x86g_calculate_eflags_all"
                            ):
                                new_cond_stmt = Stmt.ConditionalJump(
                                    node.statements[-1].idx,
                                    condition=Expr.BinaryOp(
                                        node.statements[-1].condition.idx,
                                        "CmpEQ",
                                        (
                                            Expr.BinaryOp(
                                                node.statements[-1].condition.operands[0].idx,
                                                "And",
                                                (ccall, node.statements[-1].condition.operands[0].operands[1]),
                                                node.statements[-1].condition.operands[0].signed,
                                                **node.statements[-1].condition.operands[0].tags,
                                            ),
                                            node.statements[-1].condition.operands[1],
                                        ),
                                        node.statements[-1].condition.signed,
                                        **node.statements[-1].condition.tags,
                                    ),
                                    true_target=node.statements[-1].true_target,
                                    false_target=node.statements[-1].false_target,
                                    true_target_idx=node.statements[-1].true_target_idx,
                                    false_target_idx=node.statements[-1].false_target_idx,
                                    **node.statements[-1].tags,
                                )

                                new_stmts = node.statements[:-1] + [new_cond_stmt]
                                new_block = node.copy()
                                new_block.statements = new_stmts
                                new_blocks[node] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def separate_overlapping_blocks(self, ail_graph):
        # When the successors of a branch share the same suffix instructions, we split the suffix into another block.
        #
        #               node_a
        #                /\
        #           node_b node_c               node_b is a subset of node_c, with the same suffix insts
        #             /\    /\
        #            /  \  /  \
        #           /    \/    \
        #        node_d node_e node_d                    both node_d are the same node, just for representation they ahve been drawn as separate
        new_blocks = {}
        for node in ail_graph.nodes:
            skip_node = False
            succs = list(ail_graph.successors(node))
            if len(succs) == 2:
                l_succ = succs[0]
                r_succ = succs[1]

                # the two successors must also have the same successors
                succs_succ_l = set(ail_graph.successors(l_succ))
                succs_succ_r = set(ail_graph.successors(r_succ))

                if succs_succ_l == succs_succ_r and len(l_succ.statements) != len(r_succ.statements):
                    # every statement of the smaller block must match a statement of the bigger block
                    no_match_stmts = 0
                    for stmt_l, stmt_r in zip(reversed(l_succ.statements), reversed(r_succ.statements)):
                        # we do not compare labels
                        if not isinstance(stmt_r, Stmt.Label) and not isinstance(stmt_l, Stmt.Label):
                            if not stmt_l.likes(stmt_r):
                                skip_node = True
                                break
                            no_match_stmts += 1

                    if skip_node:
                        continue

                    if len(l_succ.statements) < len(r_succ.statements):
                        non_match_idx = len(r_succ.statements) - no_match_stmts
                        new_stmts = r_succ.statements[:non_match_idx]

                        # we cannot separate the remaining statements if they define a tmp
                        for stmt in new_stmts:
                            if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp):
                                skip_node = True
                                break

                        if skip_node:
                            continue

                        new_block = r_succ.copy()
                        new_block.statements = new_stmts

                        new_blocks[r_succ] = new_block

                        for succ_node in succs_succ_r:
                            ail_graph.remove_edge(r_succ, succ_node)

                        ail_graph.add_edge(r_succ, l_succ)

                    else:
                        non_match_idx = len(l_succ.statements) - no_match_stmts
                        new_stmts = l_succ.statements[:non_match_idx]

                        # we cannot separate the remaining statements from the other statements if they define a tmp
                        for stmt in new_stmts:
                            if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp):
                                skip_node = True
                                break
                        if skip_node:
                            continue

                        new_block = l_succ.copy()
                        new_block.statements = new_stmts

                        new_blocks[l_succ] = new_block

                        for succ_node in succs_succ_l:
                            ail_graph.remove_edge(l_succ, succ_node)

                        ail_graph.add_edge(l_succ, r_succ)

                    if skip_node:
                        continue

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

    def remove_redundant_conditional_check(self, ail_graph):
        # We look for this structure, which happens in Themida. `node_c` only sets a global variable to 1.
        # `node_b` jumps to the true branch if the global variable is set, so we can remove `node_b` and `node_c`.
        #             node_k set g_var=0
        #               |
        #             node_a
        #              /\
        #             / node_c set g_var=1
        #             \  /
        #              \/
        #             node_b check g_var, if set jmp to node_d else jmp to node_e
        #              /\
        #        node_d  node_e
        #
        new_blocks = {}
        to_remove = set()
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            track_tmps=True,
            track_consts=False,
            # init_context=(),    <-- in case of fire break glass
            observe_all=False,
            use_callee_saved_regs_at_return=False,
            dep_graph=True,
            vm_deobfuscation=True,
        )

        for node in ail_graph.nodes():
            succs = list(ail_graph.successors(node))
            if len(succs) == 2:
                global_const_addr = None
                for stmt in reversed(node.statements):
                    # check if the current node sets a global variable to 0
                    if (
                        isinstance(stmt, ailment.statement.Store)
                        and isinstance(stmt.addr, ailment.expression.Const)
                        and isinstance(stmt.data, ailment.expression.Const)
                        and stmt.data.value == 0
                    ):
                        global_const_addr = stmt.addr.value
                        break

                if global_const_addr:
                    l_succ = succs[0]
                    r_succ = succs[1]

                    if len(list(ail_graph.successors(l_succ))) == 2 and len(list(ail_graph.successors(r_succ))) == 1:
                        # check if the right branch jumps to the left successor or to a copy of the left successor
                        if _flag_check_copy(ail_graph, node, l_succ, r_succ):
                            # check if the right branch sets the global variable to 1
                            if (
                                isinstance(r_succ.statements[1], ailment.statement.Store)
                                and global_const_addr == r_succ.statements[1].addr.value
                                and isinstance(r_succ.statements[1].data, ailment.expression.Const)
                                and r_succ.statements[1].data.value == 1
                                and len(r_succ.statements) == 3
                            ):
                                global_store_stmt_idx = 1

                                # check if the left branch only has the second conditional check
                                if (
                                    len(l_succ.statements) == 2
                                    and isinstance(l_succ.statements[1], ailment.statement.ConditionalJump)
                                    and isinstance(l_succ.statements[1].condition, ailment.expression.BinaryOp)
                                ):
                                    conditional_check_stmt_idx = 1

                                    codeloc = CodeLocation(
                                        r_succ.addr,
                                        global_store_stmt_idx,
                                        ins_addr=r_succ.statements[1].tags.get("ins_addr"),
                                        block_idx=r_succ.idx,
                                    )
                                    matom = atoms.MemoryLocation(
                                        addr=r_succ.statements[1].addr.value, size=r_succ.statements[1].size
                                    )

                                    defs = list(rd.model.get_defs(matom, codeloc, OP_AFTER))
                                    global_store_def = None
                                    for d in defs:
                                        if d.codeloc == codeloc:
                                            global_store_def = d
                                            break

                                    if not global_store_def:
                                        l.warning("Unexpected state")

                                    uses = list(rd.model.all_uses.get_uses(global_store_def))
                                    # make sure that this atom has no other uses before we remove the branches
                                    if (
                                        len(uses) == 1
                                        and uses[0].block_addr == l_succ.addr
                                        and uses[0].ins_addr == l_succ.statements[1].tags.get("ins_addr")
                                        and uses[0].stmt_idx == conditional_check_stmt_idx
                                    ):
                                        # check if the conditional check is CmpEQ or CmpNE
                                        if (
                                            l_succ.statements[1].condition.op == "CmpEQ"
                                            and isinstance(
                                                l_succ.statements[1].condition.operands[0], ailment.expression.Load
                                            )
                                            and isinstance(
                                                l_succ.statements[1].condition.operands[0].addr,
                                                ailment.expression.Const,
                                            )
                                            and l_succ.statements[1].condition.operands[0].addr.value
                                            == global_const_addr
                                            and isinstance(
                                                l_succ.statements[1].condition.operands[1], ailment.expression.Const
                                            )
                                            and l_succ.statements[1].condition.operands[1].value == 0
                                        ):
                                            new_cond_stmt = _flag_check_folded_jump(ail_graph, node, l_succ, r_succ)
                                            if new_cond_stmt is not None:
                                                new_block = node.copy()
                                                new_stmts = node.statements[::]

                                                new_stmts[-1] = new_cond_stmt
                                                new_block.statements = new_stmts

                                                new_blocks[node] = new_block

                                                true_succs = list(ail_graph.successors(l_succ))
                                                ail_graph.add_edge(node, true_succs[0])
                                                ail_graph.add_edge(node, true_succs[1])

                                                to_remove.add(l_succ)
                                                to_remove.add(r_succ)
                                                # the setter may jump to its own copy of the check, which we also remove
                                                to_remove.update(ail_graph.successors(r_succ))

                                        elif (
                                            l_succ.statements[1].condition.op == "CmpNE"
                                            and isinstance(
                                                l_succ.statements[1].condition.operands[0], ailment.expression.Load
                                            )
                                            and isinstance(
                                                l_succ.statements[1].condition.operands[0].addr,
                                                ailment.expression.Const,
                                            )
                                            and l_succ.statements[1].condition.operands[0].addr.value
                                            == global_const_addr
                                            and isinstance(
                                                l_succ.statements[1].condition.operands[1], ailment.expression.Const
                                            )
                                            and l_succ.statements[1].condition.operands[1].value == 0
                                        ):
                                            l.warning("please implement")

                    elif len(list(ail_graph.successors(r_succ))) == 2 and len(list(ail_graph.successors(l_succ))) == 1:
                        if _flag_check_copy(ail_graph, node, r_succ, l_succ):
                            # check if the left branch sets the global variable to 1
                            if (
                                isinstance(l_succ.statements[1], ailment.statement.Store)
                                and global_const_addr == l_succ.statements[1].addr.value
                                and isinstance(l_succ.statements[1].data, ailment.expression.Const)
                                and l_succ.statements[1].data.value == 1
                            ):
                                global_store_stmt_idx = 1

                                # check if the right branch has the second conditional check
                                if (
                                    len(r_succ.statements) == 2
                                    and isinstance(r_succ.statements[1], ailment.statement.ConditionalJump)
                                    and isinstance(r_succ.statements[1].condition, ailment.expression.BinaryOp)
                                ):
                                    conditional_check_stmt_idx = 1

                                    codeloc = CodeLocation(
                                        l_succ.addr,
                                        global_store_stmt_idx,
                                        ins_addr=l_succ.statements[1].tags.get("ins_addr"),
                                        block_idx=l_succ.idx,
                                    )
                                    matom = atoms.MemoryLocation(
                                        addr=l_succ.statements[1].addr.value, size=l_succ.statements[1].size
                                    )

                                    defs = list(rd.model.get_defs(matom, codeloc, OP_AFTER))
                                    global_store_def = None
                                    for d in defs:
                                        if d.codeloc == codeloc:
                                            global_store_def = d
                                            break

                                    if not global_store_def:
                                        l.warning("Unexpected state")

                                    uses = list(rd.model.all_uses.get_uses(global_store_def))
                                    # make sure that this atom has no other uses before we remove the branches
                                    if (
                                        len(uses) == 1
                                        and uses[0].block_addr == r_succ.addr
                                        and uses[0].ins_addr == r_succ.statements[1].tags.get("ins_addr")
                                        and uses[0].stmt_idx == conditional_check_stmt_idx
                                    ):
                                        # check if the conditional check is CmpEQ or CmpNE
                                        if (
                                            r_succ.statements[1].condition.op == "CmpEQ"
                                            and isinstance(
                                                r_succ.statements[1].condition.operands[0], ailment.expression.Load
                                            )
                                            and isinstance(
                                                r_succ.statements[1].condition.operands[0].addr,
                                                ailment.expression.Const,
                                            )
                                            and r_succ.statements[1].condition.operands[0].addr.value
                                            == global_const_addr
                                            and isinstance(
                                                r_succ.statements[1].condition.operands[1], ailment.expression.Const
                                            )
                                            and r_succ.statements[1].condition.operands[1].value == 0
                                        ):
                                            new_cond_stmt = _flag_check_folded_jump(ail_graph, node, r_succ, l_succ)
                                            if new_cond_stmt is not None:
                                                new_block = node.copy()
                                                new_stmts = node.statements[::]

                                                new_stmts[-1] = new_cond_stmt
                                                new_block.statements = new_stmts

                                                new_blocks[node] = new_block

                                                true_succs = list(ail_graph.successors(r_succ))
                                                ail_graph.add_edge(node, true_succs[0])
                                                ail_graph.add_edge(node, true_succs[1])

                                                to_remove.add(l_succ)
                                                to_remove.add(r_succ)
                                                # the setter may jump to its own copy of the check, which we also remove
                                                to_remove.update(ail_graph.successors(l_succ))

        for node in to_remove:
            ail_graph.remove_node(node)

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def consecutive_store_load_across_blocks(self, ail_graph):
        # This handles a very specific case. We should replace it with a more generic version in the future.
        new_blocks = {}
        for node in ail_graph.nodes():
            preds = list(pred for pred in ail_graph.predecessors(node) if pred is not node)
            succs = list(succ for succ in ail_graph.successors(node) if succ is not node)

            if len(preds) == 1 and len(succs) == 1:
                cur_succ = succs[0]
                succs_of_succ = list(succ for succ in ail_graph.successors(cur_succ) if succ is not cur_succ)
                preds_of_succs = list(succ for succ in ail_graph.predecessors(cur_succ) if succ is not cur_succ)

                # we skip a cur_succ with a self loop because its load may run again without the store
                if len(succs_of_succ) == 1 and len(preds_of_succs) == 1 and not ail_graph.has_edge(cur_succ, cur_succ):
                    if isinstance(node.statements[-1], Stmt.Jump):
                        first_last_stmt = node.statements[-2]
                    else:
                        first_last_stmt = node.statements[-1]
                    if isinstance(cur_succ.statements[0], Stmt.Label):
                        second_first_stmt = cur_succ.statements[1]
                        second_idx = 1
                    else:
                        second_first_stmt = cur_succ.statements[0]
                        second_idx = 0

                    if (
                        isinstance(first_last_stmt, Stmt.Store)
                        and isinstance(first_last_stmt.addr, Expr.Const)
                        and isinstance(first_last_stmt.data, Expr.BinaryOp)
                        and first_last_stmt.data.op == "Sub"
                        and isinstance(first_last_stmt.data.operands[0], Expr.Load)
                        and isinstance(first_last_stmt.data.operands[0].addr, Expr.Const)
                        and isinstance(first_last_stmt.data.operands[1], Expr.Const)
                        and abs(first_last_stmt.addr.value - first_last_stmt.data.operands[0].addr.value)
                        >= first_last_stmt.size
                    ):
                        # pattern match this
                        # STORE(addr=0x7ff6b5bfeba0<64>, data=(Load(addr=0x7ff6b5bfebe4<64>, size=8, endness=Iend_LE) - 0x330af03c<64>), size=8, endness=Iend_LE, guard=None)
                        first_store_size = first_last_stmt.data.size
                        first_store_addr = first_last_stmt.addr.value

                        to_replace_with_load_expr = first_last_stmt.data.operands[0]

                        if (
                            isinstance(second_first_stmt, Stmt.Assignment)
                            and isinstance(second_first_stmt.src, Expr.BinaryOp)
                            and second_first_stmt.src.op == "Add"
                            and isinstance(second_first_stmt.src.operands[1], Expr.Const)
                            and isinstance(second_first_stmt.src.operands[0], Expr.Load)
                            and isinstance(second_first_stmt.src.operands[0].addr, Expr.Const)
                        ):
                            # pattern match this
                            # rdi<8> = (Load(addr=0x7ff6b5bfeba0<64>, size=8, endness=Iend_LE) + 0x330af06c<64>)
                            second_load_addr = second_first_stmt.src.operands[0].addr.value
                            second_load_size = second_first_stmt.src.operands[0].size

                            if first_store_addr == second_load_addr and first_store_size == second_load_size:
                                simplified_offset = (
                                    second_first_stmt.src.operands[1].value - first_last_stmt.data.operands[1].value
                                )
                                if (
                                    simplified_offset > 0
                                    and not second_first_stmt.src.signed
                                    and not first_last_stmt.data.signed
                                ):
                                    # we replace the Load in the second statement with the data of the first Store,
                                    # and simplify the arithmetic
                                    new_expr = Expr.BinaryOp(
                                        None,
                                        "Add",
                                        [
                                            to_replace_with_load_expr,
                                            Expr.Const(None, simplified_offset, second_first_stmt.src.operands[1].bits),
                                        ],
                                        False,
                                    )
                                    new_stmt = Stmt.Assignment(
                                        None, second_first_stmt.dst, new_expr, **second_first_stmt.tags
                                    )
                                    new_block = cur_succ.copy()
                                    new_stmts = cur_succ.statements[::]

                                    new_stmts[second_idx] = new_stmt
                                    new_block.statements = new_stmts

                                    new_blocks[cur_succ] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def remove_all_empty_nodes(self, ail_graph):
        def handle_node(node: ailment.Block):
            # we never remove the entry block, which has no predecessors
            if (node.addr, node.idx) == self.entry_node_addr:
                return None
            if (
                (len(node.statements) == 1 and isinstance(node.statements[0], ailment.statement.Label))
                or (
                    len(node.statements) == 2
                    and isinstance(node.statements[0], ailment.statement.Label)
                    and isinstance(node.statements[1], ailment.statement.Jump)
                )
                or len(node.statements) == 0
            ):
                preds = list(pred for pred in ail_graph.predecessors(node) if pred is not node)
                succs = list(succ for succ in ail_graph.successors(node) if succ is not node)
                if len(preds) == 1 and len(succs) == 1:
                    pred = preds[0]
                    succ = succs[0]
                    # The phis of `succ` name this node as a source. They must name `pred` after we remove this node.
                    succ_statements = _phi_sources_moved(succ, (node.addr, node.idx), [(pred.addr, pred.idx)])
                    if succ_statements is False:
                        return None

                    def _remove():
                        if succ_statements is not None:
                            succ.statements = succ_statements
                        raise RemoveNodeNotice()

                    if pred.statements and _retarget_past(pred, node, succ, ail_graph):
                        ail_graph.add_edge(pred, succ)
                        _remove()
                elif len(preds) == 2 and len(succs) == 1:
                    succ = succs[0]
                    succ_statements = _phi_sources_moved(
                        succ, (node.addr, node.idx), [(pred.addr, pred.idx) for pred in preds]
                    )
                    if succ_statements is False:
                        return None
                    edges_to_add = set()
                    for pred in preds:
                        if pred.statements and _retarget_past(pred, node, succ, ail_graph):
                            edges_to_add.add((pred, succ))

                    for n1, n2 in edges_to_add:
                        ail_graph.add_edge(n1, n2)

                    if succ_statements is not None:
                        succ.statements = succ_statements
                    raise RemoveNodeNotice()

                elif not preds or not succs:
                    raise RemoveNodeNotice()

        AILGraphWalker(ail_graph, handle_node, replace_nodes=True).walk()

        return ail_graph

    def remove_same_branches(self, ail_graph):
        """Collapse if/else constructs whose two arms compute the same thing.

        This transform calls `merge_duplicate_branches` of optimization_passes.duplicate_branch_merger.
        """
        merge_duplicate_branches(ail_graph, self.VM_DEOBF_MAX_DUPLICATED_STMTS)
        return ail_graph

    def _remove_cyclic_def_use(self, ail_graph):
        # This is an experimental dead assignment elimination for constant-address stores in a loop.
        # The regular dead assignment elimination cannot remove these stores, because the last definition is used
        # at the beginning of the loop.
        # We follow the def-use chain of each constant-address store and check if the chain ends up in a loop.
        # We remove all these statements if the chain ends up in a loop.
        # The dep graph does not have the use-def edges inside a SimProcedure, so we assume that a definition
        # without further uses is used by a function or a sink.
        addr_and_idx_to_block = {}
        for block in ail_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            track_tmps=True,
            track_consts=False,
            # init_context=(),    <-- in case of fire break glass
            observe_all=False,
            use_callee_saved_regs_at_return=False,
            dep_graph=True,
            vm_deobfuscation=True,
        )

        possible_global_stores_to_remove = {}
        stmts_to_remove = defaultdict(set)

        def check_use_chain(def_node, root_def_node, visiting_nodes, completed_nodes):
            use_nodes = list(rd.dep_graph._graph.successors(def_node))

            if len(use_nodes) == 0:
                return False

            if def_node in completed_nodes:
                return completed_nodes[def_node]
            elif def_node in visiting_nodes:
                # the chain is in a loop, so we can remove the definition
                return True
            elif len(rd.all_uses.get_uses(def_node)) > len(use_nodes):
                # there is a use that does not create a definition, for example a guard of a jump
                return False

            visiting_nodes[def_node] = True

            to_remove = True
            for use_node in use_nodes:
                to_remove = to_remove and check_use_chain(use_node, root_def_node, visiting_nodes, completed_nodes)

            completed_nodes[def_node] = to_remove
            visiting_nodes.pop(def_node)

            return to_remove

        for def_node in rd.dep_graph._graph.nodes():
            visiting_nodes = {}
            completed_nodes = {}
            if isinstance(def_node.codeloc, ExternalCodeLocation):
                continue
            # we do not remove the constant-address stores that are already set to False
            if def_node not in possible_global_stores_to_remove or possible_global_stores_to_remove[def_node]:
                if check_use_chain(def_node, def_node, visiting_nodes, completed_nodes):
                    possible_global_stores_to_remove[def_node] = True
                else:
                    possible_global_stores_to_remove[def_node] = False

        all_stmts_to_remove = set()
        for def_node in possible_global_stores_to_remove:
            if possible_global_stores_to_remove[def_node]:
                all_stmts_to_remove.add(def_node.codeloc)

        new_blocks = {}
        for block in ail_graph.nodes():
            new_statements = []
            for idx, stmt in enumerate(block.statements):
                codeloc = CodeLocation(block.addr, idx, ins_addr=stmt.tags.get("ins_addr"), block_idx=block.idx)

                skip = False

                # we keep statements with calls because a call may have side effects
                if has_call(stmt):
                    skip = True

                if not skip and codeloc in all_stmts_to_remove:
                    continue

                new_statements.append(stmt)

            new_block = block.copy()
            new_block.statements = new_statements
            new_blocks[block] = new_block

        # rebuild the graph
        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def simplify_vm_protect_mba_branching_condition(self, ail_graph, jump_addr_to_load_addr_map):
        for node in ail_graph.nodes():
            for stmt in node.statements:
                if (
                    isinstance(stmt, ailment.statement.Store)
                    and isinstance(stmt.data, ailment.expression.BinaryOp)
                    and stmt.data.op == "Shr"
                    and isinstance(stmt.data.operands[1], ailment.expression.Const)
                    and stmt.data.operands[1].value == 6
                ):
                    jump_cond_load_addr_map = {}
                    saved_stmt = ailment.expression.Load(0, addr=stmt.addr, size=stmt.size, endness=stmt.endness)
                    cur_node = node
                    while not isinstance(cur_node.statements[-1], ailment.statement.ConditionalJump):
                        new_statements = []
                        for cur_node_stmt in cur_node.statements:
                            # we keep the Shr statement of the first node
                            if node is cur_node and stmt is cur_node_stmt:
                                new_statements.append(cur_node_stmt)
                                continue

                            # this statement has the first load address
                            if (
                                isinstance(cur_node_stmt, ailment.statement.Store)
                                and isinstance(cur_node_stmt.data, ailment.expression.BinaryOp)
                                and cur_node_stmt.data.op == "Or"
                                and isinstance(cur_node_stmt.data.operands[1], ailment.expression.Const)
                            ):
                                # the load address is the bitwise NOT of the constant
                                load_addr = (
                                    (1 << cur_node_stmt.data.operands[1].size * 8)
                                    - 1
                                    - cur_node_stmt.data.operands[1].value
                                )
                                # We check if this condition must be 1 for the branching condition to be true.
                                # A BinaryOp probably looks like this.
                                #         v37 = !(v35) | !(v37); or v37 = !(v35) & !(v37);
                                #         v39 = !(v37) | -4358253;
                                # In this case the condition must be 1 to use this address.
                                if isinstance(
                                    list(ail_graph.predecessors(cur_node))[0].statements[-2].data,
                                    ailment.expression.BinaryOp,
                                ):
                                    jump_cond_load_addr_map[load_addr] = 1
                                else:
                                    jump_cond_load_addr_map[load_addr] = 0

                            if (
                                isinstance(cur_node_stmt, ailment.statement.Store)
                                and isinstance(cur_node_stmt.addr, ailment.expression.StackBaseOffset)
                                and cur_node_stmt.addr.offset == saved_stmt.addr.offset
                            ):
                                continue
                            else:
                                new_statements.append(cur_node_stmt)
                        cur_node.statements = new_statements

                        cur_node = next(ail_graph.successors(cur_node))

                    # we match the destination jump address with the correct condition, `x>>6 == 1` or `x>>6 == 0`
                    dst_jump_addr = cur_node.statements[-1].condition.operands[0].value
                    load_addr_from_analysis = jump_addr_to_load_addr_map[dst_jump_addr]

                    # The load address from the analysis may differ from the load address in VEX by 4 or 8.
                    jump_cond_to_use = None
                    for load_addr_from_vex, jump_cond in jump_cond_load_addr_map.items():
                        if abs(load_addr_from_analysis - load_addr_from_vex) <= 8:
                            jump_cond_to_use = jump_cond

                    new_stmt = ailment.expression.BinaryOp(
                        cur_node.statements[-1].condition.idx,
                        cur_node.statements[-1].condition.op,
                        (saved_stmt, ailment.expression.Const(None, None, jump_cond_to_use, self.project.arch.bits)),
                        cur_node.statements[-1].condition.signed,
                    )
                    cur_node.statements[-1] = cur_node.statements[-1].copy_with(condition=new_stmt)

        return ail_graph

    def _vm_fold_stack_select_loads(self) -> None:
        arch = self.project.arch
        bp = None if self.function.info.get("bp_as_gpr", False) else arch.bp_offset
        frame_regs = tuple(off for off in (arch.sp_offset, bp) if off is not None)
        fold_stack_select_loads(self._ail_graph, self._ail_manager, frame_regs)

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

    def _vm_deobfuscation_stage(self) -> None:
        """
        Run the devirtualization clean-up passes of PUSHAN.
        """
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

    def _entry_sp_alignment(self) -> tuple[int, int] | None:
        """Get the `(modulus, residue)` of sp on entry for exact stack alignment, or None to keep ignoring masks."""
        if not self.vm_deobfuscation:
            return None
        return vm_entry_sp_alignment(self.project)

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
                    tags = dict(stmt.tags)
                    if kept:
                        tags["clobber_stack_defs"] = kept
                    else:
                        tags.pop("clobber_stack_defs", None)
                    retagged = stmt.copy_with(tags=tags)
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
                                and all(
                                    o is value or o[0][1] <= r[0] or r[1] <= o[0][0]
                                    for o in inserts
                                    if o[1] is not value
                                )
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
                    offset = ailment.Expr.Const(
                        self._ail_manager.next_atom(), k[1][0] - extent[v][0], self.project.arch.bits
                    )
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
                                (
                                    src,
                                    temp_of((vv.varid, None))
                                    if vv is not None and (tuple(src), vv.varid) in hits
                                    else vv,
                                )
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

    VM_DEOBFUSCATION_SPT_REGS = {
        "AMD64": ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
        "X86": ("eax", "ebx", "ecx", "edx", "esi", "edi"),
    }

    def _vm_deobfuscation_spt_regs(self) -> set[int]:
        # VM handlers copy the stack pointer into scratch registers and compute the stack pointer from them again
        names = self.VM_DEOBFUSCATION_SPT_REGS.get(self.project.arch.name, ())
        return {self.project.arch.registers[name][0] for name in names}
