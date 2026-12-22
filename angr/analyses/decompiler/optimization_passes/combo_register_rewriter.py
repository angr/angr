from __future__ import annotations

from angr.ailment import Block, Statement, UnaryOpKind
from angr.ailment.expression import Call, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.analyses.decompiler.mixins import SRDAMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.variable_map import variable_map_of

from .rewriter_utils import CallRewriter, replace_argument_pairs


class ComboRegisterRewriter(OptimizationPass, SRDAMixin):
    """Rewrite return expressions for calls to functions returning several values via multiple registers."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Rewrite return expressions for calls to functions returning several values via multiple registers"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        SRDAMixin.__init__(self, func, self._graph, self.project, variable_map_of(manager))

        self.analyze()

    def _check(self):
        return self.project.is_rust_binary or self.project.is_go_binary, None

    def _analyze(self, cache=None):
        ident_to_vvar = {}
        first_offset_to_vvar = {}
        if self._arg_vvars is None:
            return
        for arg_vvar, _ in self._arg_vvars.values():
            if (
                isinstance(arg_vvar, VirtualVariable)
                and arg_vvar.was_parameter
                and arg_vvar.parameter_category == VirtualVariableCategory.COMBO_REGISTER
            ):
                ident_to_vvar[":".join(str(reg_offset) for reg_offset in arg_vvar.reg_offsets)] = arg_vvar
                first_offset_to_vvar[arg_vvar.reg_offsets[0]] = arg_vvar

        def handle_Call(call: Call, _block, _stmt):
            def replace_argument_pair(arg, next_arg):
                if (
                    (
                        isinstance(arg, VirtualVariable)
                        and isinstance(next_arg, VirtualVariable)
                        and arg.was_reg
                        and next_arg.was_reg
                    )
                    and self.get_vvar_value(arg) is None
                    and self.get_vvar_value(next_arg) is None
                ):
                    ident = f"{arg.reg_offset}:{next_arg.reg_offset}"
                    combo = ident_to_vvar.get(ident)
                    # only the parameter's own constituents: another call's result may live in the same registers
                    if combo is not None and [arg.varid, next_arg.varid] == [rv.varid for rv in combo.reg_vvars]:
                        return True, [combo]
                return False, None

            if isinstance(call, Call):
                return replace_argument_pairs(call, replace_argument_pair)
            return call

        def handle_UnaryOp(_expr_idx: int, expr: UnaryOp, _stmt_idx: int, _stmt: Statement, _block: Block | None):
            if (
                expr.op == UnaryOpKind.Reference
                and isinstance(expr.operand, VirtualVariable)
                and expr.operand.was_reg
                and expr.operand.reg_offset in first_offset_to_vvar
                and self.get_vvar_value(expr.operand) is None
            ):
                vvar = first_offset_to_vvar[expr.operand.reg_offset]
                if vvar.reg_vvars and expr.operand.varid == vvar.reg_vvars[0].varid:
                    result = expr.copy()
                    result.operand = vvar
                    return result
            return expr

        rewriter = CallRewriter(handle_Call)
        rewriter.expr_handlers[UnaryOp] = handle_UnaryOp  # pyright: ignore[reportArgumentType]

        for block in self._graph.nodes:
            rewriter.walk(block)

        self.out_graph = self._graph
