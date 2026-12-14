# pylint:disable=unused-argument,no-self-use,too-many-boolean-expressions
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from angr.ailment.block import Block
from angr.ailment.expression import (
    ITE,
    Atom,
    BinaryOp,
    Call,
    Convert,
    DirtyExpression,
    Expression,
    Extract,
    Insert,
    Load,
    Phi,
    Reinterpret,
    UnaryOp,
    VEXCCallExpression,
    VirtualVariable,
)
from angr.ailment.statement import (
    CAS,
    Assignment,
    ConditionalJump,
    DirtyStatement,
    Jump,
    Label,
    NoOp,
    Return,
    SideEffectStatement,
    Statement,
    Store,
    WeakAssignment,
)
from angr.engines.light import SimEngineNostmtAIL, ail_binop_handler, ail_unop_handler

if TYPE_CHECKING:
    from angr import KnowledgeBase
    from angr.analyses.decompiler.variable_map import VariableMap


_l = logging.getLogger(__name__)


class SimEngineDephiRewriting(SimEngineNostmtAIL[None, Expression | None, Statement | tuple[Statement, ...], None]):
    """
    This engine rewrites every block to insert phi variables and replaces every used variable with their versioned
    copies at each use location.
    """

    state: None
    _stmt_handler_names = {
        **SimEngineNostmtAIL._stmt_handler_names,
        "IncompleteSwitchCaseHeadStatement": "_handle_stmt_IncompleteSwitchCaseHeadStatement",
    }

    def __init__(
        self,
        project,
        vvar_to_vvar: dict[int, int],
        func_addr: int | None = None,
        kb: KnowledgeBase | None = None,
        variable_map: VariableMap | None = None,
    ):
        super().__init__(project)

        self.vvar_to_vvar = vvar_to_vvar
        self.out_block = None
        self.func_addr = func_addr
        self._dvars_kb = kb
        self.variable_map = variable_map

    def _top(self, bits):
        assert False, "Unreachable"

    def _is_top(self, expr):
        return False

    def append_statement(self, stmt: Statement) -> None:
        if self.out_block is None:
            self.out_block = Block(self.block.addr, self.block.original_size, statements=[], idx=self.block.idx)
        self.out_block.statements.append(stmt)

    #
    # Handlers
    #

    def _process_block_end(self, block, stmt_data, whitelist):
        assert whitelist is None
        stmts: list[Statement] = []
        for stmt_idx, new_stmt in enumerate(stmt_data):
            if new_stmt is not None:
                if isinstance(new_stmt, tuple):
                    stmts.extend(new_stmt)
                else:
                    stmts.append(new_stmt)
            else:
                stmts.append(block.statements[stmt_idx])
        for stmt in self._remove_redundant_copies(stmts):
            self.append_statement(stmt)

    def _storage_key(self, vvar: VirtualVariable) -> object:
        # the storage a (rewritten) vvar denotes: its unified variable when known, otherwise the vvar itself
        if self.func_addr is not None and self._dvars_kb is not None and self.variable_map is not None:
            var = self.variable_map.variable(vvar)
            if var is not None and self.func_addr in self._dvars_kb.dec_variables:
                unified = self._dvars_kb.dec_variables[self.func_addr].unified_variable(var)
                if unified is not None:
                    return unified
        return vvar.varid

    def _remove_redundant_copies(self, stmts: list[Statement]) -> list[Statement]:
        """
        Drop vvar-to-vvar copies that assign a storage the value it already holds, e.g. the second statement of
        `a = b; b = a`. SSA destruction emits such pairs when a phi destination and a later phi source both needed a
        copy on the same edge. Values are tracked per block; every definition the tracker does not model clears it.
        """
        if not any(
            isinstance(stmt, Assignment)
            and isinstance(stmt.dst, VirtualVariable)
            and isinstance(stmt.src, VirtualVariable)
            for stmt in stmts
        ):
            return stmts

        # a storage holds either its block-entry value (its own key) or the value of a definition seen in this block
        values: dict[object, object] = {}
        out: list[Statement] = []
        for stmt_idx, stmt in enumerate(stmts):
            if isinstance(stmt, (Label, Jump, NoOp)):
                out.append(stmt)
                continue
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and "extra_defs" not in stmt.tags:
                dst_key = self._storage_key(stmt.dst)
                if isinstance(stmt.src, VirtualVariable):
                    src_key = self._storage_key(stmt.src)
                    src_value = values.get(src_key, src_key)
                    if values.get(dst_key, dst_key) == src_value:
                        continue
                    values[dst_key] = src_value
                else:
                    values[dst_key] = ("def", stmt_idx)
                out.append(stmt)
                continue
            values.clear()
            out.append(stmt)
        return out

    def _handle_stmt_Assignment(self, stmt):
        new_src = self._expr(stmt.src)
        new_dst = None

        if isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid in self.vvar_to_vvar:
            new_varid = self.vvar_to_vvar[stmt.dst.varid]
            new_dst = VirtualVariable(
                stmt.dst.idx,
                new_varid,
                stmt.dst.bits,
                stmt.dst.category,
                oident=stmt.dst.oident,
                reg_vvars=stmt.dst.reg_vvars,
                **stmt.dst.tags,
            )

        # ensure we do not generate vvar_A = vvar_A or var_A = var_A (even if lhs and rhs are different vvars, they
        # can be mapped to the same variable)
        dst = stmt.dst if new_dst is None else new_dst
        src = stmt.src if new_src is None else new_src
        if isinstance(dst, VirtualVariable) and isinstance(src, VirtualVariable):
            if dst.varid == src.varid:
                # skip it
                return ()
            if (
                self.func_addr is not None
                and self._dvars_kb is not None
                and self.func_addr in self._dvars_kb.dec_variables
                and self.variable_map is not None
            ):
                dst_var = self.variable_map.variable(dst)
                src_var = self.variable_map.variable(src)
                var_manager = self._dvars_kb.dec_variables[self.func_addr]
                if (
                    dst_var is not None
                    and src_var is not None
                    and var_manager.unified_variable(dst_var) is var_manager.unified_variable(src_var)
                ):
                    # skip it
                    return ()

        if new_dst is not None or new_src is not None:
            return Assignment(stmt.idx, dst, src, **stmt.tags)
        return None

    def _handle_stmt_WeakAssignment(self, stmt) -> WeakAssignment | None:
        new_src = self._expr(stmt.src)
        new_dst = self._expr(stmt.dst)

        if new_dst is not None or new_src is not None:
            return WeakAssignment(
                stmt.idx,
                stmt.dst if new_dst is None else new_dst,  # type: ignore
                stmt.src if new_src is None else new_src,
                **stmt.tags,
            )
        return None

    def _handle_stmt_CAS(self, stmt: CAS) -> CAS | None:
        new_addr = self._expr(stmt.addr)
        new_data_lo = self._expr(stmt.data_lo)
        new_data_hi = self._expr(stmt.data_hi) if stmt.data_hi is not None else None
        new_expd_lo = self._expr(stmt.expd_lo)
        new_expd_hi = self._expr(stmt.expd_hi) if stmt.expd_hi is not None else None
        new_old_lo = self._expr(stmt.old_lo)
        new_old_hi = self._expr(stmt.old_hi) if stmt.old_hi is not None else None
        assert new_old_lo is None or isinstance(new_old_lo, Atom)
        assert new_old_hi is None or isinstance(new_old_hi, Atom)

        if (
            new_addr is not None
            or new_old_lo is not None
            or new_old_hi is not None
            or new_data_lo is not None
            or new_data_hi is not None
            or new_expd_lo is not None
            or new_expd_hi is not None
        ):
            return CAS(
                stmt.idx,
                stmt.addr if new_addr is None else new_addr,
                stmt.data_lo if new_data_lo is None else new_data_lo,
                stmt.data_hi if new_data_hi is None else new_data_hi,
                stmt.expd_lo if new_expd_lo is None else new_expd_lo,
                stmt.expd_hi if new_expd_hi is None else new_expd_hi,
                stmt.old_lo if new_old_lo is None else new_old_lo,
                stmt.old_hi if new_old_hi is None else new_old_hi,
                stmt.endness,
                **stmt.tags,
            )
        return None

    def _handle_stmt_Store(self, stmt):
        new_addr = self._expr(stmt.addr)
        new_data = self._expr(stmt.data)

        if new_addr is not None or new_data is not None:
            return Store(
                stmt.idx,
                stmt.addr if new_addr is None else new_addr,
                stmt.data if new_data is None else new_data,
                stmt.size,
                stmt.endness,
                guard=stmt.guard,
                **stmt.tags,
            )

        return None

    def _handle_stmt_ConditionalJump(self, stmt):
        new_cond = self._expr(stmt.condition)
        new_true_target = self._expr(stmt.true_target) if stmt.true_target is not None else None
        new_false_target = self._expr(stmt.false_target) if stmt.false_target is not None else None

        if new_cond is not None or new_true_target is not None or new_false_target is not None:
            return ConditionalJump(
                stmt.idx,
                stmt.condition if new_cond is None else new_cond,
                stmt.true_target if new_true_target is None else new_true_target,
                stmt.false_target if new_false_target is None else new_false_target,
                true_target_idx=stmt.true_target_idx,
                false_target_idx=stmt.false_target_idx,
                **stmt.tags,
            )
        return None

    def _handle_stmt_SideEffectStatement(self, stmt: SideEffectStatement):
        new_expr = self._expr(stmt.expr)
        new_ret_expr = self._expr(stmt.ret_expr) if stmt.ret_expr is not None else None
        new_fp_ret_expr = self._expr(stmt.fp_ret_expr) if stmt.fp_ret_expr is not None else None

        if new_expr is not None or new_ret_expr is not None or new_fp_ret_expr is not None:
            return SideEffectStatement(
                stmt.idx,
                new_expr if new_expr is not None else stmt.expr,
                ret_expr=stmt.ret_expr if new_ret_expr is None else new_ret_expr,
                fp_ret_expr=stmt.fp_ret_expr if new_fp_ret_expr is None else new_fp_ret_expr,
                **stmt.tags,
            )
        return None

    def _handle_stmt_DirtyStatement(self, stmt: DirtyStatement) -> DirtyStatement | None:
        dirty_in = stmt.dirty
        dirty = self._expr(dirty_in)
        if dirty is None or dirty == dirty_in:
            return None
        assert isinstance(dirty, DirtyExpression)
        return DirtyStatement(stmt.idx, dirty, **stmt.tags)

    def _handle_expr_Load(self, expr):
        new_addr = self._expr(expr.addr)
        if new_addr is not None:
            return Load(expr.idx, new_addr, expr.size, expr.endness, guard=expr.guard, alt=expr.alt, **expr.tags)
        return None

    def _handle_expr_Convert(self, expr: Convert) -> Convert | None:
        new_operand = self._expr(expr.operand)
        if new_operand is not None:
            return Convert(
                expr.idx,
                expr.from_bits,
                expr.to_bits,
                expr.is_signed,
                new_operand,
                from_type=expr.from_type,
                to_type=expr.to_type,
                rounding_mode=expr.rounding_mode,
                vector_count=expr.vector_count,
                **expr.tags,
            )
        return None

    def _handle_expr_Reinterpret(self, expr: Reinterpret) -> Reinterpret | None:
        new_operand = self._expr(expr.operand)
        if new_operand is not None:
            return Reinterpret(
                expr.idx,
                expr.from_bits,
                expr.from_type,
                expr.to_bits,
                expr.to_type,
                new_operand,
                **expr.tags,
            )
        return None

    def _handle_expr_Const(self, expr):
        return None

    def _handle_expr_Phi(self, expr: Phi) -> None:
        return None

    def _handle_expr_VirtualVariable(self, expr: VirtualVariable) -> VirtualVariable | None:
        if expr.varid in self.vvar_to_vvar:
            return VirtualVariable(
                expr.idx,
                self.vvar_to_vvar[expr.varid],
                expr.bits,
                expr.category,
                oident=expr.oident,
                reg_vvars=expr.reg_vvars,
                **expr.tags,
            )
        return None

    def _handle_stmt_Return(self, stmt):
        if stmt.ret_exprs is None:
            new_ret_exprs = None
        else:
            updated = False
            new_ret_exprs = []
            for r in stmt.ret_exprs:
                new_r = self._expr(r)
                if new_r is not None:
                    updated = True
                new_ret_exprs.append(new_r if new_r is not None else r)
            if not updated:
                new_ret_exprs = None

        if new_ret_exprs:
            return Return(stmt.idx, new_ret_exprs, **stmt.tags)
        return None

    def _handle_stmt_IncompleteSwitchCaseHeadStatement(self, stmt):
        return None

    def _handle_expr_String(self, expr):
        # TODO
        pass

    def _handle_expr_StringLiteral(self, expr):
        # TODO
        pass

    def _handle_expr_Struct(self, expr):
        # TODO
        pass

    def _handle_expr_Array(self, expr):
        # TODO
        pass

    def _handle_expr_RustEnum(self, expr):
        # TODO
        pass

    def _handle_expr_Let(self, expr):
        # TODO
        pass

    def _handle_expr_FunctionLikeMacro(self, expr):
        # TODO
        pass

    def _handle_expr_BinaryOp(self, expr):
        new_op0 = self._expr(expr.operands[0])
        new_op1 = self._expr(expr.operands[1])

        if new_op0 is not None or new_op1 is not None:
            return BinaryOp(
                expr.idx,
                expr.op,
                [
                    expr.operands[0] if new_op0 is None else new_op0,
                    expr.operands[1] if new_op1 is None else new_op1,
                ],
                expr.signed,
                bits=expr.bits,
                rounding_mode=expr.rounding_mode,
                vector_count=expr.vector_count,
                vector_size=expr.vector_size,
                **expr.tags,
            )
        return None

    def _handle_expr_UnaryOp(self, expr):
        new_op0 = self._expr(expr.operands[0])

        if new_op0 is not None:
            return UnaryOp(
                expr.idx,
                expr.op,
                expr.operands[0] if new_op0 is None else new_op0,
                bits=expr.bits,
                **expr.tags,
            )
        return None

    def _handle_expr_ITE(self, expr):
        new_cond = self._expr(expr.cond)
        new_iftrue = self._expr(expr.iftrue)
        new_iffalse = self._expr(expr.iffalse)

        if new_cond is not None or new_iftrue is not None or new_iffalse is not None:
            return ITE(
                expr.idx,
                expr.cond if new_cond is None else new_cond,
                expr.iftrue if new_iftrue is None else new_iftrue,
                expr.iffalse if new_iffalse is None else new_iffalse,
                **expr.tags,
            )
        return None

    def _handle_expr_Extract(self, expr):
        base_in = expr.base
        offset_in = expr.offset
        base = self._expr(base_in) or base_in
        offset = self._expr(offset_in) or offset_in

        if base != base_in or offset != offset_in:
            return Extract(expr.idx, expr.bits, base, offset, expr.endness, **expr.tags)
        return None

    def _handle_expr_Insert(self, expr):
        base_in = expr.base
        offset_in = expr.offset
        value_in = expr.value
        base = self._expr(base_in) or base_in
        offset = self._expr(offset_in) or offset_in
        value = self._expr(value_in) or value_in

        if base != base_in or offset != offset_in or value != value_in:
            return Insert(expr.idx, base, offset, value, expr.endness, **expr.tags)
        return None

    def _handle_VEXCCallExpression(self, expr: VEXCCallExpression) -> VEXCCallExpression | None:
        new_operands = []
        updated = False
        for o in expr.operands:
            new_o = self._expr(o)
            if new_o is not None:
                updated = True
                new_operands.append(new_o)
            else:
                new_operands.append(o)

        if updated:
            return VEXCCallExpression(
                expr.idx,
                expr.callee,
                tuple(new_operands),
                bits=expr.bits,
                **expr.tags,
            )
        return None

    def _handle_expr_DirtyExpression(self, expr: DirtyExpression) -> DirtyExpression | None:
        new_operands = []
        updated = False
        for o in expr.operands:
            new_o = self._expr(o)
            if new_o is not None:
                updated = True
                new_operands.append(new_o)
            else:
                new_operands.append(o)

        new_guard = expr.guard
        if expr.guard is not None:
            rewritten_guard = self._expr(expr.guard)
            if rewritten_guard is not None:
                updated = True
                new_guard = rewritten_guard

        new_maddr = expr.maddr
        if expr.maddr is not None:
            rewritten_maddr = self._expr(expr.maddr)
            if rewritten_maddr is not None:
                updated = True
                new_maddr = rewritten_maddr

        if updated:
            return DirtyExpression(
                expr.idx,
                expr.callee,
                new_operands,
                guard=new_guard,
                mfx=expr.mfx,
                maddr=new_maddr,
                msize=expr.msize,
                bits=expr.bits,
                **expr.tags,
            )
        return None

    def _handle_expr_BasePointerOffset(self, expr):
        return None

    def _handle_expr_StackBaseOffset(self, expr):
        return None

    def _handle_expr_Call(self, expr: Call):
        new_target = self._expr(expr.target) if expr.target is not None and not isinstance(expr.target, str) else None

        if new_target is not None:
            return Call(
                expr.idx,
                new_target,
                args=expr.args,
                bits=expr.bits,
                **expr.tags,
            )
        return None

    def _handle_expr_MultiStatementExpression(self, expr):
        return None

    def _handle_expr_Register(self, expr):
        return None

    def _handle_expr_Tmp(self, expr):
        return None

    def _handle_expr_VEXCCallExpression(self, expr):
        return None

    @ail_binop_handler
    @ail_unop_handler
    def _unreachable(self, *args, **kwargs):
        assert False

    _handle_binop_Add = _unreachable
    _handle_binop_AddF = _unreachable
    _handle_binop_AddV = _unreachable
    _handle_binop_And = _unreachable
    _handle_binop_Carry = _unreachable
    _handle_binop_CmpEQ = _unreachable
    _handle_binop_CmpF = _unreachable
    _handle_binop_CmpGE = _unreachable
    _handle_binop_CmpGT = _unreachable
    _handle_binop_CmpLE = _unreachable
    _handle_binop_CmpLT = _unreachable
    _handle_binop_CmpNE = _unreachable
    _handle_binop_CmpORD = _unreachable
    _handle_binop_Concat = _unreachable
    _handle_binop_Div = _unreachable
    _handle_binop_DivF = _unreachable
    _handle_binop_DivV = _unreachable
    _handle_binop_LogicalAnd = _unreachable
    _handle_binop_LogicalOr = _unreachable
    _handle_binop_Mod = _unreachable
    _handle_binop_Mul = _unreachable
    _handle_binop_Mull = _unreachable
    _handle_binop_MulF = _unreachable
    _handle_binop_MulV = _unreachable
    _handle_binop_MulHiV = _unreachable
    _handle_binop_Or = _unreachable
    _handle_binop_Rol = _unreachable
    _handle_binop_Ror = _unreachable
    _handle_binop_SBorrow = _unreachable
    _handle_binop_SCarry = _unreachable
    _handle_binop_Sar = _unreachable
    _handle_binop_Shl = _unreachable
    _handle_binop_Shr = _unreachable
    _handle_binop_Sub = _unreachable
    _handle_binop_SubF = _unreachable
    _handle_binop_SubV = _unreachable
    _handle_binop_Xor = _unreachable
    _handle_binop_InterleaveLOV = _unreachable
    _handle_binop_InterleaveHIV = _unreachable
    _handle_binop_CasCmpEQ = _unreachable
    _handle_binop_CasCmpNE = _unreachable
    _handle_binop_ExpCmpNE = _unreachable
    _handle_binop_SarNV = _unreachable
    _handle_binop_ShrNV = _unreachable
    _handle_binop_RolNV = _unreachable
    _handle_binop_RorNV = _unreachable
    _handle_binop_ShlNV = _unreachable
    _handle_binop_CmpEQV = _unreachable
    _handle_binop_CmpNEV = _unreachable
    _handle_binop_CmpGEV = _unreachable
    _handle_binop_CmpGTV = _unreachable
    _handle_binop_CmpLEV = _unreachable
    _handle_binop_CmpLTV = _unreachable
    _handle_binop_MinV = _unreachable
    _handle_binop_MaxV = _unreachable
    _handle_binop_HAddV = _unreachable
    _handle_binop_QAddV = _unreachable
    _handle_binop_QSubV = _unreachable
    _handle_binop_QNarrowBinV = _unreachable
    _handle_binop_PermV = _unreachable
    _handle_binop_Set = _unreachable
    _handle_unop_BitwiseNeg = _unreachable
    _handle_unop_Dereference = _unreachable
    _handle_unop_Neg = _unreachable
    _handle_unop_Not = _unreachable
    _handle_unop_Reference = _unreachable
    _handle_unop_Clz = _unreachable
    _handle_unop_Ctz = _unreachable
    _handle_unop_GetMSBs = _unreachable
    _handle_unop_Sqrt = _unreachable
    _handle_unop_RSqrtEst = _unreachable
