from __future__ import annotations

import logging

from angr.ailment import BinaryOp, BinaryOpKind, Block, Const
from angr.ailment.block_walker import AILBlockRewriter
from angr.ailment.expression import Call, FunctionLikeMacro, StringLiteral, VirtualVariable
from angr.ailment.statement import Statement
from angr.analyses.decompiler.mixins import CFAMixin, SRDAMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.optimization_passes.rewriter_utils import CallRewriter
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.rust.sim_type import RustSimStruct

l = logging.getLogger(__name__)

STR_CMP_NE_FUNCTION = "<alloc::string::String as core::cmp::PartialEq<&str>>::ne"
STR_CMP_EQ_FUNCTION = "<alloc::string::String as core::cmp::PartialEq<&str>>::eq"


class StrCmpSimplifierWalker(AILBlockRewriter):
    """Rewrite string comparison expressions to use simplified binary ops."""

    def __init__(self, context: DerefCoercionSimplifier):
        super().__init__()
        self.context = context

    def _handle_BinaryOp(
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):  # pyright: ignore[reportIncompatibleMethodOverride]
        if expr.op == BinaryOpKind.CmpEQ and isinstance(expr.operands[1], Const) and expr.operands[1].value == 0:  # noqa: SIM102
            if (
                isinstance(expr.operands[0], Call)
                and expr.operands[0].args
                and self.context.match_call(
                    expr.operands[0], [STR_CMP_NE_FUNCTION, STR_CMP_EQ_FUNCTION], monopolize=False, use_trait_name=False
                )
            ):
                op = (
                    BinaryOpKind.CmpNE
                    if self.context.match_call(
                        expr.operands[0], STR_CMP_NE_FUNCTION, monopolize=False, use_trait_name=False
                    )
                    else BinaryOpKind.CmpEQ
                )
                operands = list(expr.operands[0].args)
                if len(operands) == 1:
                    operands.append(StringLiteral(self.context.manager.next_atom(), "", operands[0].bits))
                if len(operands) == 2:
                    return BinaryOp(self.context.manager.next_atom(), op, operands, **expr.tags)
        return expr


class DerefCoercionSimplifier(OptimizationPass, SRDAMixin, CFAMixin):
    """Simplify explicit deref coercion operations on string arguments."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Simplify explict deref coercion operations"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        SRDAMixin.__init__(self, func, self._graph, self.project, variable_map_of(manager))
        CFAMixin.__init__(self, self._graph, self.project)

        self.analyze()

    def _simplify_str_arguments(self, call: Call, block, stmt):
        string_ty = self.project.kb.known_structs.get("alloc::string::String")
        if string_ty is None:
            return call
        ptr_offset = (
            string_ty.get_field_offset("vec.buf.ptr.pointer")
            or string_ty.get_field_offset("vec.buf.inner.ptr.pointer")
            or 0
        )
        len_offset = string_ty.get_field_offset("vec.len") or self.project.arch.bytes
        if call.args:
            changed = False
            args = list(call.args)
            new_args = []
            while len(args) >= 2:
                arg0 = args.pop(0)
                vvar = arg0
                if isinstance(vvar, VirtualVariable) and vvar.was_stack:
                    assert isinstance(arg0, VirtualVariable)
                    vvar = self.get_stack_vvar_by_insn(vvar.stack_offset - ptr_offset, stmt.tags["ins_addr"], block.idx)
                    if isinstance(vvar, VirtualVariable) and vvar.was_stack:
                        returnty = None
                        value = self.get_terminal_vvar_value(vvar)
                        if isinstance(value, FunctionLikeMacro):
                            returnty = variable_map_of(self.manager).returnty(value)
                        elif (
                            isinstance(value, Call)
                            and (_proto := variable_map_of(self.manager).prototype(value)) is not None
                        ):
                            returnty = _proto.returnty
                        if isinstance(returnty, RustSimStruct) and returnty.name == string_ty.name:
                            arg1 = args.pop(0)
                            if (
                                isinstance(arg1, VirtualVariable)
                                and arg1.was_stack
                                and arg1.stack_offset - arg0.stack_offset == len_offset - ptr_offset
                            ):
                                new_args.append(vvar)
                                changed = True
                                continue
                new_args.append(arg0)

            new_args.extend(args)
            if changed:
                return Call(call.idx, call.target, new_args, bits=call.bits, arg_vvars=call.arg_vvars, **call.tags)
        return call

    def _check(self):
        return self.project.is_rust_binary, None

    def _analyze(self, cache=None):
        rewriter = CallRewriter(self._simplify_str_arguments)
        for block in self._graph.nodes():
            rewriter.walk(block)
        walker = StrCmpSimplifierWalker(self)
        for block in self._graph.nodes():
            walker.walk(block)
