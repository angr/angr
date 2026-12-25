from __future__ import annotations

from angr.ailment import Expr
from angr.ailment.expression import BinaryOpKind
from angr.engines.vex.claripy.ccall import (
    ARM64G_CC_OP_ADC32,
    ARM64G_CC_OP_ADC64,
    ARM64G_CC_OP_ADD32,
    ARM64G_CC_OP_ADD64,
    ARM64G_CC_OP_COPY,
    ARM64G_CC_OP_LOGIC32,
    ARM64G_CC_OP_LOGIC64,
    ARM64G_CC_OP_SBC32,
    ARM64G_CC_OP_SBC64,
    ARM64G_CC_OP_SUB32,
    ARM64G_CC_OP_SUB64,
    ARM64G_CC_SHIFT_C,
    ARMG_CC_OP_ADC,
    ARMG_CC_OP_ADD,
    ARMG_CC_OP_COPY,
    ARMG_CC_OP_LOGIC,
    ARMG_CC_OP_SBB,
    ARMG_CC_OP_SUB,
    ARM64CondAL,
    ARM64CondCC,
    ARM64CondEQ,
    ARM64CondGE,
    ARM64CondGT,
    ARM64CondLE,
    ARM64CondLS,
    ARM64CondLT,
    ARM64CondMI,
    ARM64CondNE,
    ARM64CondNV,
    ARM64CondPL,
    ARM64CondVC,
)

from .arm_ccalls import ARMCCallRewriter

# AArch64 cc_op -> (the ARM cc_op that computes the same flags, operation width)
_OPS: dict[int, tuple[int, int]] = {
    ARM64G_CC_OP_COPY: (ARMG_CC_OP_COPY, 64),
    ARM64G_CC_OP_ADD32: (ARMG_CC_OP_ADD, 32),
    ARM64G_CC_OP_ADD64: (ARMG_CC_OP_ADD, 64),
    ARM64G_CC_OP_SUB32: (ARMG_CC_OP_SUB, 32),
    ARM64G_CC_OP_SUB64: (ARMG_CC_OP_SUB, 64),
    ARM64G_CC_OP_ADC32: (ARMG_CC_OP_ADC, 32),
    ARM64G_CC_OP_ADC64: (ARMG_CC_OP_ADC, 64),
    ARM64G_CC_OP_SBC32: (ARMG_CC_OP_SBB, 32),
    ARM64G_CC_OP_SBC64: (ARMG_CC_OP_SBB, 64),
    ARM64G_CC_OP_LOGIC32: (ARMG_CC_OP_LOGIC, 32),
    ARM64G_CC_OP_LOGIC64: (ARMG_CC_OP_LOGIC, 64),
}


class ARM64CCallRewriter(ARMCCallRewriter):
    """
    Rewrites ``arm64g_calculate_condition`` and ``arm64g_calculate_flag_c`` following libVEX's
    guest_arm64_helpers.c. AArch64 evaluates condition codes like AArch32 except that NV always holds and logical
    operations clear C and V, so each AArch64 cc_op is rewritten as the ARM cc_op that computes the same flags, at the
    operation's width. 32-bit operations use the low halves of their 64-bit operands.
    """

    __slots__ = ()

    def _rewrite(self, ccall: Expr.VEXCCallExpression) -> Expr.Expression | None:
        if len(ccall.operands) != 4:
            return None
        callee = self._original_callee(ccall)
        if callee == "arm64g_calculate_flag_c":
            return self._rewrite_flag_c(ccall)
        if callee != "arm64g_calculate_condition":
            return None
        cond_n_op = ccall.operands[0]
        if not isinstance(cond_n_op, Expr.Const):
            return None
        cond = (cond_n_op.value_int >> 4) & 0xF
        op = cond_n_op.value_int & 0xF
        if cond in {ARM64CondAL, ARM64CondNV}:
            return Expr.Const(ccall.idx, 1, ccall.bits, **ccall.tags)
        if op not in _OPS:
            return None
        arm_op, bits = _OPS[op]
        deps = [self._to_bits(dep, bits, ccall.tags) for dep in ccall.operands[1:]]
        r = self._condition(ccall, cond, arm_op, *deps)
        return None if r is None else self._wrap(ccall, r)

    def _rewrite_flag_c(self, ccall: Expr.VEXCCallExpression) -> Expr.Expression | None:
        """
        The carry flag, which libVEX computes this way when an instruction reads it (adc, sbc, cset cs and their
        relatives) rather than branching on a condition.
        """
        cc_op = ccall.operands[0]
        if not isinstance(cc_op, Expr.Const):
            return None
        op = cc_op.value_int
        if op in {ARM64G_CC_OP_LOGIC32, ARM64G_CC_OP_LOGIC64}:
            return Expr.Const(ccall.idx, 0, ccall.bits, **ccall.tags)
        if op not in _OPS:
            return None
        arm_op, bits = _OPS[op]
        dep_1, dep_2, dep_3 = (self._to_bits(dep, bits, ccall.tags) for dep in ccall.operands[1:])
        r = self._carry_flag(ccall, arm_op, dep_1, dep_2, dep_3)
        return None if r is None else self._wrap(ccall, r)

    def _carry_flag(
        self,
        ccall: Expr.VEXCCallExpression,
        op: int,
        dep_1: Expr.Expression,
        dep_2: Expr.Expression,
        dep_3: Expr.Expression,
    ) -> Expr.Expression | None:
        op = self._normalize_op(op, dep_3)
        if op == ARMG_CC_OP_COPY:
            shifted = self._shr(ccall, dep_1, ARM64G_CC_SHIFT_C)
            return self._binop(ccall, BinaryOpKind.And, shifted, self._const(ccall, 1, dep_1.bits))
        if op == ARMG_CC_OP_SUB:
            return self._cmp(ccall, BinaryOpKind.CmpGE, dep_1, dep_2)
        if op == ARMG_CC_OP_ADD:
            return self._cmp(ccall, BinaryOpKind.CmpLT, self._binop(ccall, BinaryOpKind.Add, dep_1, dep_2), dep_1)
        if op == ARMG_CC_OP_SBB:
            # C = dep_1 >=u dep_2 when the carry in, dep_3, is set and dep_1 >u dep_2 when it is clear
            if self._is_const(dep_3, 0):
                return self._cmp(ccall, BinaryOpKind.CmpGT, dep_1, dep_2)
            return self._logical(
                ccall,
                BinaryOpKind.LogicalOr,
                self._cmp(ccall, BinaryOpKind.CmpGT, dep_1, dep_2),
                self._logical(
                    ccall,
                    BinaryOpKind.LogicalAnd,
                    self._is_nonzero(ccall, dep_3, True),
                    self._cmp(ccall, BinaryOpKind.CmpEQ, dep_1, dep_2),
                ),
            )
        if op == ARMG_CC_OP_ADC:
            # res = dep_1 + dep_2 + dep_3; C = res <=u dep_1 when the carry in, dep_3, is set and res <u dep_1 when not
            res = self._carry_result(ccall, op, dep_1, dep_2, dep_3)
            if self._is_const(dep_3, 1):
                return self._cmp(ccall, BinaryOpKind.CmpLE, res, dep_1)
            return self._logical(
                ccall,
                BinaryOpKind.LogicalOr,
                self._cmp(ccall, BinaryOpKind.CmpLT, res, dep_1),
                self._logical(
                    ccall,
                    BinaryOpKind.LogicalAnd,
                    self._is_nonzero(ccall, dep_3, True),
                    self._cmp(ccall, BinaryOpKind.CmpEQ, res, dep_1),
                ),
            )
        return None

    def _cond_logic(
        self, ccall: Expr.VEXCCallExpression, cond: int, op: int, res: Expr.Expression, shco: Expr.Expression
    ) -> Expr.Expression | None:
        # C and V are clear, so N == V is res >= 0
        zero = self._const(ccall, 0, res.bits)
        if cond in {ARM64CondEQ, ARM64CondNE}:
            return self._cmp(ccall, BinaryOpKind.CmpEQ if cond == ARM64CondEQ else BinaryOpKind.CmpNE, res, zero)
        if cond in {ARM64CondMI, ARM64CondLT}:
            return self._cmp(ccall, BinaryOpKind.CmpLT, res, zero, True)
        if cond in {ARM64CondPL, ARM64CondGE}:
            return self._cmp(ccall, BinaryOpKind.CmpGE, res, zero, True)
        if cond == ARM64CondGT:
            return self._cmp(ccall, BinaryOpKind.CmpGT, res, zero, True)
        if cond == ARM64CondLE:
            return self._cmp(ccall, BinaryOpKind.CmpLE, res, zero, True)
        # CS, VS and HI never hold; CC, VC and LS always do
        holds = cond in {ARM64CondCC, ARM64CondVC, ARM64CondLS}
        return Expr.Const(self.ail_manager.next_atom(), int(holds), ccall.bits, **ccall.tags)
