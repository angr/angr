from __future__ import annotations

from collections import OrderedDict

from angr import ailment
from angr.ailment.expression import BinaryOpKind, Convert, Expression, Load, VirtualVariable
from angr.ailment.statement import Assignment, Label, Return
from angr.analyses.decompiler.mixins import DFAMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import (
    OptimizationPassStage,
    SequenceOptimizationPass,
)
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import ConditionNode
from angr.analyses.decompiler.utils import replace_statement
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.rust.optimization_passes.pre_pattern_match_simplifier import PrePatternMatchSimplifier
from angr.rust.sim_type import EnumVariant, RustSimTypeOption, RustSimTypeResult
from angr.rust.structuring.structurer_nodes import IfLetNode, PatternMatchNode
from angr.utils.ail import unwrap_stack_vvar_reference


class PatternMatchWalker(SequenceWalker, DFAMixin):
    """Walker that converts condition nodes into pattern match or if-let nodes."""

    def __init__(self, var_manager, graph, variable_map, vvar_defs: dict[int, Expression] | None = None):
        super().__init__()
        self.var_manager = var_manager
        self.graph = graph
        self._variable_map = variable_map
        self._vvar_defs = vvar_defs if vvar_defs is not None else {}

    @staticmethod
    def _find_first_block(node):
        class BlockFinder(SequenceWalker):
            """Finds the first block in a sequence node."""

            def __init__(self):
                super().__init__(
                    handlers={ailment.Block: self._handle_Block}, force_forward_scan=True, update_seqnode_in_place=False
                )
                self.block = None

            def _handle(self, node, **kwargs):
                if self.block:
                    return None
                return super()._handle(node, **kwargs)

            def _handle_Block(self, block, **_kwargs):
                self.block = block

        finder = BlockFinder()
        finder.walk(node)
        return finder.block

    @staticmethod
    def _find_first_non_label_stmt(block):
        for stmt in block.statements or []:
            if isinstance(stmt, Label):
                continue
            return stmt
        return None

    def _collect_move_stmts(self, scrutinee: VirtualVariable, variant: EnumVariant, node):
        """The statements that move the variant's fields out of the scrutinee, hidden in their block."""
        # if node.addr == 0x416C09:
        #     import ipdb
        #

        #     ipdb.set_trace()
        # TODO: Support the case when scrutinee.was_combo_reg
        if not scrutinee.was_stack:
            return (None,) * len(variant.fields)
        block = self._find_first_block(node)
        if block:
            src_offset_to_stmt = {}
            for stmt in block.statements:
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and (stmt.dst.was_stack or stmt.dst.was_reg)
                ):
                    src_vvar = None
                    if isinstance(stmt.src, Load):
                        src_vvar = unwrap_stack_vvar_reference(stmt.src.addr)
                    elif isinstance(stmt.src, VirtualVariable):
                        src_vvar = stmt.src
                    if (
                        isinstance(src_vvar, VirtualVariable)
                        and src_vvar.was_stack
                        and src_vvar.stack_offset not in src_offset_to_stmt
                    ):
                        src_offset_to_stmt[src_vvar.stack_offset] = stmt
            field_offsets = variant.field_offsets
            move_stmts = []
            for field_offset in sorted(field_offsets.keys()):
                field_ty = field_offsets[field_offset]
                field_offset += scrutinee.stack_offset
                if (
                    field_offset in src_offset_to_stmt
                    and src_offset_to_stmt[field_offset].dst.size == field_ty.size // 8
                ):
                    move_stmt = src_offset_to_stmt[field_offset]
                    hidden_stmt = Assignment(
                        move_stmt.idx, move_stmt.dst, move_stmt.src, **{**move_stmt.tags, "hidden": True}
                    )
                    replace_statement(block, move_stmt, hidden_stmt)
                    move_stmts.append(hidden_stmt)
                else:
                    move_stmts.append(None)
            return tuple(move_stmts)
        return (None,) * len(variant.fields)

    def _build_pattern_match(
        self,
        true_node,
        false_node,
        true_variant,
        false_variant,
        scrutinee,
        addr,
        leftover,
    ):
        true_move_stmts = self._collect_move_stmts(scrutinee, true_variant, true_node)
        false_move_stmts = self._collect_move_stmts(scrutinee, false_variant, false_node)
        if leftover:
            true_node = ConditionNode(addr, None, leftover, true_node, None)
        arms = OrderedDict(
            [
                ((true_variant, true_move_stmts), true_node),
                ((false_variant, false_move_stmts), false_node),
            ]
        )
        return PatternMatchNode(scrutinee, arms, None, addr)  # pyright: ignore[reportArgumentType]

    def _build_if_let(self, true_node, true_variant, scrutinee, addr, leftover, false_node=None):
        true_move_stmts = self._collect_move_stmts(scrutinee, true_variant, true_node)
        pattern = (true_variant, true_move_stmts)
        if leftover:
            true_node = ConditionNode(addr, None, leftover, true_node, None)
        return IfLetNode(pattern, scrutinee, true_node, false_node, addr)

    def _is_simple_return(self, node):
        if isinstance(node, ailment.Block):
            last_stmt = self._find_first_non_label_stmt(node)
            if isinstance(last_stmt, Return):
                return True
        return False

    def _try_build_if_let(self, body_node, variant, scrutinee, addr, leftover, false_node=None, **kwargs):
        """Helper to build an IfLetNode and handle it. Returns the new node or None."""
        if_let = self._build_if_let(body_node, variant, scrutinee, addr, leftover, false_node=false_node)
        if if_let:
            new_node = super()._handle_IfLet(if_let, **kwargs)
            return new_node or if_let
        return None

    def _try_build_pattern_match(
        self, true_node, false_node, true_variant, false_variant, scrutinee, addr, leftover, **kwargs
    ):
        """Helper to build a PatternMatchNode and handle it. Returns the new node or None."""
        pattern_match = self._build_pattern_match(
            true_node, false_node, true_variant, false_variant, scrutinee, addr, leftover
        )
        if pattern_match:
            new_node = super()._handle_PatternMatch(pattern_match, **kwargs)
            return new_node or pattern_match
        return None

    def _get_enum_type(self, scrutinee: VirtualVariable):
        """Get the enum type from scrutinee's tags or variable manager."""
        enum_ty = scrutinee.tags.get("type", None)
        if enum_ty is None:
            enum_ty = self.var_manager.get_variable_type(self._variable_map.variable(scrutinee))
        if isinstance(enum_ty, (RustSimTypeOption, RustSimTypeResult)):
            return enum_ty
        return None

    def _truncated_enum_scrutinee(self, vvar: VirtualVariable):
        """
        Return the enum-typed vvar that ``vvar`` truncates, e.g., the low register of an Option returned in rax:rdx,
        when the truncation keeps every discriminant.
        """
        src = self._vvar_defs.get(vvar.varid)
        if not (isinstance(src, Convert) and src.from_bits > src.to_bits and isinstance(src.operand, VirtualVariable)):
            return None, None
        enum_ty = self._get_enum_type(src.operand)
        if enum_ty is None:
            return None, None
        if any(variant.discriminant_size * 8 > src.to_bits for variant in enum_ty.variants):
            return None, None
        return src.operand, enum_ty

    def _handle_Condition(self, node, **kwargs):  # pyright: ignore[reportIncompatibleMethodOverride]
        scrutinee, discriminant, cmp_op, leftover = PrePatternMatchSimplifier.extract_scrutinee_and_discriminant(
            node.condition
        )

        # Early return if basic preconditions are not met
        if not node.true_node or scrutinee is None or discriminant is None:
            return super()._handle_Condition(node, **kwargs)

        # Handle VirtualVariable scrutinee with Option/Result types
        if isinstance(scrutinee, VirtualVariable):
            enum_ty = self._get_enum_type(scrutinee)
            if enum_ty is None:
                truncated_scrutinee, enum_ty = self._truncated_enum_scrutinee(scrutinee)
                if truncated_scrutinee is not None:
                    scrutinee = truncated_scrutinee
            if enum_ty is not None:
                result = self._handle_enum_condition(node, scrutinee, enum_ty, discriminant, cmp_op, leftover, **kwargs)
                if result is not None:
                    return result

        # TODO: Handle Call scrutinee case
        # elif isinstance(scrutinee, Call):
        #     pass

        return super()._handle_Condition(node, **kwargs)

    def _handle_enum_condition(self, node, scrutinee, enum_ty, discriminant, cmp_op, leftover, **kwargs):
        """Handle condition nodes where the scrutinee is an Option or Result type."""
        true_node = node.true_node
        false_node = node.false_node

        true_variant = enum_ty.get_variant(discriminant)
        false_variant = PrePatternMatchSimplifier.inverse_variant(enum_ty, discriminant)

        # Swap variants if comparison is "not equal"
        if cmp_op == BinaryOpKind.CmpNE:
            true_variant, false_variant = false_variant, true_variant

        # Case 1: Both variants exist and we have a false node - can build PatternMatch or IfLet
        if true_variant and false_variant and false_node:
            # Prefer idiomatic if-let/else for the data-carrying success branch of Option/Result.
            if leftover is None:
                if true_variant.name in {"Ok", "Some"}:
                    return self._try_build_if_let(
                        true_node, true_variant, scrutinee, node.addr, leftover, false_node=false_node, **kwargs
                    )
                if false_variant.name in {"Ok", "Some"}:
                    return self._try_build_if_let(
                        false_node, false_variant, scrutinee, node.addr, None, false_node=true_node, **kwargs
                    )
            # If false branch is a simple return, build IfLet for the true branch
            if self._is_simple_return(false_node):
                return self._try_build_if_let(true_node, true_variant, scrutinee, node.addr, leftover, **kwargs)
            # If true branch is a simple return, build IfLet for the false branch
            if self._is_simple_return(true_node):
                return self._try_build_if_let(false_node, false_variant, scrutinee, node.addr, leftover, **kwargs)
            # Otherwise, build a full PatternMatch with both arms
            return self._try_build_pattern_match(
                true_node, false_node, true_variant, false_variant, scrutinee, node.addr, leftover, **kwargs
            )

        # Case 2: Only true variant exists (no false node) - build IfLet
        if true_variant:
            return self._try_build_if_let(true_node, true_variant, scrutinee, node.addr, leftover, **kwargs)

        return None


class PatternMatchSimplifier(SequenceOptimizationPass):
    """Recover idiomatic Rust pattern match constructs from condition nodes."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_STRUCTURING
    NAME = "Recover idiomatic Rust error handling code"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        self._graph = kwargs.get("graph")
        self._dvars_kb = kwargs.get("kb")
        self.analyze()

    def _check(self):
        return bool(self.seq is not None and self.seq.nodes), None

    def _collect_vvar_defs(self) -> dict[int, Expression]:
        defs: dict[int, Expression] = {}

        def handle_block(block: ailment.Block, **_kwargs):
            for stmt in block.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    defs[stmt.dst.varid] = stmt.src

        SequenceWalker(handlers={ailment.Block: handle_block}, update_seqnode_in_place=False).walk(self.seq)
        return defs

    def _analyze(self, cache=None):
        if self._dvars_kb is None:
            return
        walker = PatternMatchWalker(
            self._dvars_kb.dec_variables.get_function_manager(self._func.addr),
            self._graph,
            variable_map_of(self.manager),
            vvar_defs=self._collect_vvar_defs(),
        )
        walker.walk(self.seq)
        self.out_seq = self.seq
