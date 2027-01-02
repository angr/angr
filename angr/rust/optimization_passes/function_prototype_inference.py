from __future__ import annotations

from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Call, Const, UnaryOp, UnaryOpKind, VirtualVariable
from angr.ailment.statement import (
    Assignment,
    ConditionalJump,
    Jump,
    Label,
    Return,
    SideEffectStatement,
    Statement,
)
from angr.analyses.decompiler.mixins import CFAMixin, SSAVariableMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.utils import copy_expr_with_tags
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.enums import Flavors
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.rust.analyses.rust_calling_convention import Pathfinder
from angr.rust.sim_type import RustSimEnum, RustSimTypeFunction, is_composite_type
from angr.sim_type import SimTypeFunction


class FunctionPrototypeInference(OptimizationPass, CFAMixin, SSAVariableMixin):
    """Infer potential struct/enum argument types and return types for function calls."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Infer potential struct/enum argument types and return types"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        CFAMixin.__init__(self, self._graph, self.project)
        SSAVariableMixin.__init__(self, self)

        self.librust = self.project.kb.librust
        self.analyze()

    def _check(self):
        return self.project.is_rust_binary, None

    @staticmethod
    def _return_type(prototype):
        if not isinstance(prototype, RustSimTypeFunction):
            return None
        return prototype.normalize().returnty

    @classmethod
    def _can_refine_call_prototype(cls, prototype):
        returnty = cls._return_type(prototype)
        return is_composite_type(returnty) and not isinstance(returnty, RustSimEnum)

    @classmethod
    def _should_refine_call_prototype(cls, prototype, callsite_discriminant_hint):
        return callsite_discriminant_hint is not None and cls._can_refine_call_prototype(prototype)

    @classmethod
    def _is_more_precise_prototype(cls, candidate, current):
        if current is None:
            return candidate is not None
        if candidate is None:
            return False
        candidate_returnty = cls._return_type(candidate)
        current_returnty = cls._return_type(current)
        return isinstance(candidate_returnty, RustSimEnum) and not isinstance(current_returnty, RustSimEnum)

    def _infer_call_prototype(self, call_expr: Call, block):
        """Perform calling convention analysis on the target function when needed."""
        if not (isinstance(call_expr.target, Const) and call_expr.target.value in self.kb.functions):
            return

        func = self.kb.functions[call_expr.target.value]
        vm = variable_map_of(self.manager)
        existing_prototype = None
        call_prototype = vm.prototype(call_expr)
        if isinstance(call_prototype, RustSimTypeFunction):
            existing_prototype = call_prototype
        elif isinstance(func_prototype := func.get_prototype(Flavors.RUST_FLAVOR), RustSimTypeFunction):
            existing_prototype = func_prototype

        if existing_prototype is not None and not self._can_refine_call_prototype(existing_prototype):
            vm.set_prototype(call_expr, existing_prototype)
            return

        pathfinder = Pathfinder(self._graph)
        post_callsite_block = self.get_one_successor(block) if self.num_successors(block) == 1 else None
        post_callsite_path = pathfinder.find_forward_path(post_callsite_block) if post_callsite_block else None
        callsite_discriminant_hint = self._detect_callsite_discriminant_hint(post_callsite_path)

        if existing_prototype is not None and not self._should_refine_call_prototype(
            existing_prototype, callsite_discriminant_hint
        ):
            vm.set_prototype(call_expr, existing_prototype)
            return

        rcc = self.project.analyses.RustCallingConvention(
            func,
            ail_manager=self.manager,
            callsite_path=pathfinder.find_backward_path(block),
            post_callsite_path=post_callsite_path,
            is_call_expr=False,
            callsite_discriminant_hint=callsite_discriminant_hint,
        )
        inferred_prototype = rcc.model.inferred_prototype
        if inferred_prototype is None:
            vm.set_prototype(call_expr, existing_prototype)
            return
        if existing_prototype is not None and not self._is_more_precise_prototype(
            inferred_prototype, existing_prototype
        ):
            inferred_prototype = existing_prototype

        vm.set_prototype(call_expr, inferred_prototype)
        func.set_prototype(Flavors.RUST_FLAVOR, inferred_prototype, source=PrototypeSource.CCA_DECOMPILER)

    def _rewrite_retbuf_call(self, call_expr: Call):
        """If the call has a retbuf arg0, rewrite it into Assignment(dst_stack_vvar, call)."""
        vm = variable_map_of(self.manager)
        call_prototype = vm.prototype(call_expr)
        if not isinstance(call_prototype, RustSimTypeFunction):
            return None
        if not call_prototype.is_arg0_retbuf:
            return None
        prototype = call_prototype.normalize()
        returnty = prototype.returnty
        if returnty is None or not is_composite_type(returnty):
            return None
        arg0 = call_expr.args[0] if call_expr.args else None
        if not (
            isinstance(arg0, UnaryOp)
            and arg0.op == UnaryOpKind.Reference
            and isinstance(arg0.operand, VirtualVariable)
            and arg0.operand.was_stack
        ):
            return None
        call = Call(
            call_expr.idx,
            call_expr.target,
            call_expr.args[1:] if call_expr.args is not None else None,
            bits=returnty.size,
            arg_vvars=call_expr.arg_vvars,
            **call_expr.tags,
        )
        # The copy reuses call_expr.idx; the original stmt is being replaced, so updating the shared entry is fine.
        vm.set_prototype(call, prototype)
        dst_vvar = self.new_stack_vvar(arg0.operand.stack_offset, call.bits, {**arg0.operand.tags, "type": returnty})
        return Assignment(self.manager.next_atom(), dst_vvar, call, **call.tags)

    def _apply_return_type_hint(self, call_expr: Call, stmt):
        """For non-retbuf calls with composite return type in Assignment(dst, Call), add type hint to dst. Returns
        the statement to keep: ``stmt`` or its hinted copy."""
        call_prototype = variable_map_of(self.manager).prototype(call_expr)
        if not isinstance(call_prototype, RustSimTypeFunction):
            return stmt
        prototype = call_prototype.normalize()
        returnty = prototype.returnty
        if (
            is_composite_type(returnty)
            and not call_prototype.is_arg0_retbuf
            and isinstance(stmt, Assignment)
            and isinstance(stmt.dst, VirtualVariable)
            and stmt.dst.was_reg
        ):
            new_stmt = Assignment(stmt.idx, copy_expr_with_tags(stmt.dst, type=returnty), stmt.src, **stmt.tags)
            self.project.kb.type_hints.add_type_hint(new_stmt.dst, returnty, self._func.addr)
            return new_stmt
        return stmt

    def _detect_callsite_discriminant_hint(self, post_callsite_path):
        """
        Detect the pattern: if (return_value == discriminant) { early return }
        in the post-callsite path.

        Returns (discriminant_value, is_err) or None:
          - is_err=True:  discriminant_value corresponds to the Err variant
          - is_err=False: discriminant_value corresponds to the Ok variant
        """
        if not post_callsite_path:
            return None

        last_block = post_callsite_path[-1]
        if not last_block.statements:
            return None
        last_stmt = last_block.statements[-1]
        if not isinstance(last_stmt, ConditionalJump):
            return None

        cond = last_stmt.condition
        if not (isinstance(cond, BinaryOp) and cond.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE)):
            return None

        _, op1 = cond.operands
        if not isinstance(op1, Const):
            return None

        discriminant_value = op1.value

        block_map = {(b.addr, b.idx): b for b in self._graph.nodes}

        true_block = false_block = None
        if isinstance(last_stmt.true_target, Const):
            true_block = block_map.get((last_stmt.true_target.value, last_stmt.true_target_idx))
        if isinstance(last_stmt.false_target, Const):
            false_block = block_map.get((last_stmt.false_target.value, last_stmt.false_target_idx))

        true_early = self._is_early_return_block(true_block, block_map) if true_block else False
        false_early = self._is_early_return_block(false_block, block_map) if false_block else False

        if true_early == false_early:
            return None

        # CmpEQ: true branch → ret == X,  false branch → ret != X
        # CmpNE: true branch → ret != X,  false branch → ret == X
        eq_is_early = true_early if cond.op == BinaryOpKind.CmpEQ else false_early
        if eq_is_early:
            return (discriminant_value, True)  # ret == X → early return → X is Err
        return (discriminant_value, False)  # ret != X → early return → X is Ok

    def _is_early_return_block(self, block, block_map, visited=None):
        """Check if a block leads to a simple early return (only labels, register assignments, and returns)."""
        if visited is None:
            visited = set()
        if block in visited:
            return False
        visited.add(block)
        has_return = False
        for stmt in block.statements:
            if isinstance(stmt, Return):
                has_return = True
            elif isinstance(stmt, Jump) and isinstance(stmt.target, Const):
                next_block = block_map.get((stmt.target.value, stmt.target_idx))
                if next_block:
                    return self._is_early_return_block(next_block, block_map, visited)
                return False
            elif isinstance(stmt, Label) or (
                isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_reg
            ):
                continue
            else:
                return False
        return has_return

    def _analyze(self, cache=None):
        vm = variable_map_of(self.manager)
        # (block, stmt_idx, original stmt, original call prototype, rewritten stmt)
        rewrites: list[tuple[Block, int, Statement, SimTypeFunction | None, Assignment]] = []
        for block in self._graph.nodes:
            for stmt_idx, stmt in enumerate(block.statements):
                if isinstance(stmt, SideEffectStatement) and isinstance(stmt.expr, Call):
                    call_expr = stmt.expr
                elif isinstance(stmt, Assignment) and isinstance(stmt.src, Call):
                    call_expr = stmt.src
                else:
                    continue
                self._infer_call_prototype(call_expr, block)
                old_prototype = vm.prototype(call_expr)
                new_stmt = self._rewrite_retbuf_call(call_expr)
                if new_stmt is not None:
                    block.statements[stmt_idx] = new_stmt
                    rewrites.append((block, stmt_idx, stmt, old_prototype, new_stmt))
                elif isinstance(stmt, Assignment):
                    hinted_stmt = self._apply_return_type_hint(call_expr, stmt)
                    if hinted_stmt is not stmt:
                        block.statements[stmt_idx] = hinted_stmt

        # arg0 is not a pure out-buffer if the slot's earlier value still reaches a use the call also reaches (e.g.,
        # a &mut self method); without a phi no single vvar holds that value, so keep the call writing through &slot
        ambiguous = self.ambiguous_new_stack_vvars()
        for block, stmt_idx, old_stmt, old_prototype, new_stmt in rewrites:
            assert isinstance(new_stmt.dst, VirtualVariable)
            if new_stmt.dst.varid in ambiguous:
                block.statements[stmt_idx] = old_stmt
                vm.set_prototype(new_stmt.src, old_prototype)
                del self._new_stack_vvars[new_stmt.dst.varid]
            else:
                self.project.kb.type_hints.add_type_hint(new_stmt.dst, new_stmt.dst.tags["type"], self._func.addr)

        self.fix_stack_vvar_uses()
        self.out_graph = self._graph
