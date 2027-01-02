from __future__ import annotations

from archinfo import Endness

from angr.ailment import AILBlockRewriter, BinaryOp, BinaryOpKind, Const
from angr.ailment.expression import Convert, Load, StringLiteral
from angr.ailment.statement import ConditionalJump
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage


class StringCmpOutliner(OptimizationPass):
    """Outline string comparison operations into simplified expressions."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Outline string comparisons"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        self.analyze()

    def _check(self):
        return self.project.is_rust_binary, None

    def _try_decode_str(self, value, size):
        try:
            byteorder = "big" if self.project.arch.memory_endness == Endness.BE else "little"
            decoded_str = int.to_bytes(value, size, byteorder).decode("UTF-8")
            return (
                decoded_str if decoded_str.replace("\n", "").replace("\t", "").replace("\r", "").isprintable() else None
            )
        except (OverflowError, UnicodeDecodeError, ValueError):
            return None

    def _extract_cmp(self, expr):
        if (
            isinstance(expr, BinaryOp)
            and expr.op == BinaryOpKind.CmpEQ
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].is_int
        ):
            expected_value = expr.operands[1].value_int
            expected_value_size = expr.operands[1].size
            expr = expr.operands[0]
            if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Xor and expected_value == 0:
                lhs, rhs = expr.operands
                expr = lhs
                if isinstance(rhs, Const):
                    if not rhs.is_int:
                        return None
                    expected_value = rhs.value_int
            if isinstance(expr, Convert):
                expected_value_size = expr.from_bits // 8
                expr = expr.operand
            decoded_str = self._try_decode_str(expected_value, expected_value_size)
            if decoded_str and isinstance(expr, Load):
                str_expr = expr.addr
                offset = 0
                if (
                    isinstance(str_expr, BinaryOp)
                    and str_expr.op == BinaryOpKind.Add
                    and isinstance(str_expr.operands[1], Const)
                    and str_expr.operands[1].value > 0
                ):
                    offset = str_expr.operands[1].value
                    str_expr = str_expr.operands[0]
                return str_expr, offset, decoded_str
        return None

    def _extract_cmps(self, expr):
        cmps = []
        if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.LogicalAnd:
            for operand in expr.operands:
                result = self._extract_cmps(operand)
                if result:
                    cmps += result
                else:
                    return None
        else:
            cmp = self._extract_cmp(expr)
            if cmp:
                cmps.append(cmp)
            else:
                return None
        return cmps if len(cmps) else None

    def _process_condition(self, stmt_idx, stmt, block):
        expr = stmt.condition
        if isinstance(expr, BinaryOp) and expr.op in (BinaryOpKind.CmpEQ, BinaryOpKind.LogicalAnd):
            cmps = self._extract_cmps(expr)
            if cmps:
                cmps = sorted(cmps, key=lambda t: t[1])
                str_var = cmps[0][0]
                expected_offset = 0
                combined_str = ""
                for expr, offset, decoded_str in cmps:
                    if offset != expected_offset:
                        return None
                    expected_offset += len(decoded_str)
                    if not expr.likes(str_var):
                        return None
                    combined_str += decoded_str
                str_literal = StringLiteral(self.manager.next_atom(), combined_str, str_var.bits)
                new_cond = BinaryOp(
                    self.manager.next_atom(), BinaryOpKind.CmpEQ, [str_var, str_literal], **stmt.condition.tags
                )
                # name = "<alloc::string::String as core::cmp::PartialEq>::eq"
                # call = Call(
                #     idx=None,
                #     target=name,
                #     prototype=self.kb.librust.get_prototype(name).with_arch(self.project.arch).normalize(),
                #     args=[str_var, StringLiteral(None, combined_str, self.project.arch.bits * 2)],
                #     ret_expr=None,
                #     **stmt.condition.tags,
                # )
                # call.bits = 1
                new_stmt = ConditionalJump(
                    stmt.idx,
                    new_cond,
                    stmt.true_target,
                    stmt.false_target,
                    true_target_idx=stmt.true_target_idx,
                    false_target_idx=stmt.false_target_idx,
                    **stmt.tags,
                )
                block.statements[stmt_idx] = new_stmt
                return new_stmt
        return stmt

    def _analyze(self, cache=None):
        walker = AILBlockRewriter(stmt_handlers={ConditionalJump: self._process_condition})
        for block in self._graph.nodes:
            walker.walk(block)

        self.out_graph = self._graph
