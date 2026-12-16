from __future__ import annotations

from collections import OrderedDict

from angr.ailment import AILBlockRewriter, Block
from angr.ailment.expression import Const, StringLiteral, Struct
from angr.ailment.statement import Assignment, Statement
from angr.analyses.decompiler.mixins import DFAMixin, SSAVariableMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.optimization_passes.rewriter_utils import extract_str


class StringLiteralOutliner(OptimizationPass, DFAMixin, SSAVariableMixin):
    """Replace string literal construction patterns with StringLiteral expressions."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Outline struct fields to string literals"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        DFAMixin.__init__(self, self._graph)
        SSAVariableMixin.__init__(self, self)
        self.analyze()

    def _check(self):
        return self.project.is_rust_binary, None

    def _analyze(self, cache=None):
        def callback(expr: Struct):
            new_fields = OrderedDict()
            new_field_offsets = {}
            field_names = sorted(expr.field_names.items(), key=lambda ele: ele[0])
            changed = False
            while len(field_names) >= 2:
                offset, field_name = field_names.pop(0)
                field = expr.fields.get(offset, None)
                next_offset, next_field_name = field_names.pop(0)
                next_field = expr.fields.get(next_offset, None)
                if (
                    field
                    and next_field
                    and next_offset - offset == self.project.arch.bytes
                    and field.size == self.project.arch.bytes
                    and next_field.size == self.project.arch.bytes
                    and isinstance(field, Const)
                    and isinstance(next_field, Const)
                ):
                    string_literal = extract_str(self.project, field.value, next_field.value)
                    if string_literal is not None:
                        new_fields[offset] = StringLiteral(
                            self.manager.next_atom(), string_literal, self.project.arch.bits * 2
                        )
                        new_field_offsets[field_name] = offset
                        changed = True
                        continue
                new_fields[offset] = field
                new_field_offsets[field_name] = offset
                field_names.insert(0, (next_offset, next_field_name))
            if len(field_names):
                offset, field_name = field_names.pop(0)
                field = expr.fields.get(offset, None)
                new_fields[offset] = field
                new_field_offsets[field_name] = offset
            if changed:
                return Struct(expr.idx, expr.name, new_fields, new_field_offsets, expr.bits, **expr.tags)
            return expr

        class StructWalker(AILBlockRewriter):
            """Walk blocks rewriting Struct expressions via a callback."""

            def _handle_Struct(
                self, expr_idx: int, expr: Struct, stmt_idx: int, stmt: Statement | None, block: Block | None
            ):
                return callback(expr)

        walker = StructWalker()
        for block in self._graph.nodes:
            walker.walk(block)

        # Simplify string literal assignments
        for block in self._graph.nodes:
            stack_defs = self.collect_stack_defs_at(block)
            stmt_to_stack_def = {}
            for stack_offset, stack_def in stack_defs.items():
                stmt_to_stack_def[stack_def.stmt] = (stack_offset, stack_def)

            new_stmts = []
            stmts = list(block.statements)
            changed = False
            while stmts:
                stmt = stmts.pop(0)
                next_stmt = stmts.pop(0) if stmts else None
                if stmt in stmt_to_stack_def and next_stmt in stmt_to_stack_def:
                    offset, stmt_def = stmt_to_stack_def[stmt]
                    next_offset, next_stmt_def = stmt_to_stack_def[next_stmt]
                    if (
                        next_offset - offset == self.project.arch.bytes
                        and isinstance(stmt_def.data, Const)
                        and isinstance(next_stmt_def.data, Const)
                        and (decoded_str := extract_str(self.project, stmt_def.data.value, next_stmt_def.data.value))
                    ):
                        changed = True
                        new_stmt = Assignment(
                            stmt.idx,
                            self.new_stack_vvar(offset, self.project.arch.bits * 2, {}),
                            StringLiteral(self.manager.next_atom(), decoded_str, self.project.arch.bits * 2),
                            **stmt.tags,
                        )
                        new_stmts.append(new_stmt)
                        continue
                new_stmts.append(stmt)
                if next_stmt:
                    stmts.insert(0, next_stmt)

            if changed:
                block.statements = new_stmts

        self.out_graph = self._graph
