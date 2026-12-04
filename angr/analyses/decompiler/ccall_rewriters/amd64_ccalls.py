from __future__ import annotations

from angr.ailment import Expr
from angr.ailment.expression import BinaryOpKind
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.calling_conventions import SimCCUsercall
from angr.engines.vex.claripy.ccall import data

from .flags_word import FlagsWordBuilder
from .rewriter_base import CCallRewriterBase

AMD64_CondTypes = data["AMD64"]["CondTypes"]
AMD64_OpTypes = data["AMD64"]["OpTypes"]
AMD64_CondBitMasks = data["AMD64"]["CondBitMasks"]
AMD64_CondBitOffsets = data["AMD64"]["CondBitOffsets"]

# conditions on flags stored verbatim (G_CC_OP_COPY), e.g. a jcc in a later block than its ucomisd/comisd:
# the flag mask tested and whether the condition holds when a masked flag is set
_COPY_FLAG_TESTS = {
    AMD64_CondTypes["CondZ"]: ("G_CC_MASK_Z", True),
    AMD64_CondTypes["CondNZ"]: ("G_CC_MASK_Z", False),
    AMD64_CondTypes["CondP"]: ("G_CC_MASK_P", True),
    AMD64_CondTypes["CondNP"]: ("G_CC_MASK_P", False),
    AMD64_CondTypes["CondB"]: ("G_CC_MASK_C", True),
    AMD64_CondTypes["CondNB"]: ("G_CC_MASK_C", False),
    AMD64_CondTypes["CondBE"]: ("G_CC_MASK_C|G_CC_MASK_Z", True),
    AMD64_CondTypes["CondNBE"]: ("G_CC_MASK_C|G_CC_MASK_Z", False),
    AMD64_CondTypes["CondS"]: ("G_CC_MASK_S", True),
    AMD64_CondTypes["CondNS"]: ("G_CC_MASK_S", False),
}
# signed conditions on flags stored verbatim: whether ZF also satisfies the condition and whether the condition
# holds when SF != OF
_COPY_SIGNED_TESTS = {
    AMD64_CondTypes["CondL"]: (False, True),
    AMD64_CondTypes["CondNL"]: (False, False),
    AMD64_CondTypes["CondLE"]: (True, True),
    AMD64_CondTypes["CondNLE"]: (True, False),
}


# cc_op -> (is_adc, operation width)
AMD64_ADC_SBB_OPS: dict[int | None, tuple[bool, int]] = {
    AMD64_OpTypes["G_CC_OP_ADCB"]: (True, 8),
    AMD64_OpTypes["G_CC_OP_ADCW"]: (True, 16),
    AMD64_OpTypes["G_CC_OP_ADCL"]: (True, 32),
    AMD64_OpTypes["G_CC_OP_ADCQ"]: (True, 64),
    AMD64_OpTypes["G_CC_OP_SBBB"]: (False, 8),
    AMD64_OpTypes["G_CC_OP_SBBW"]: (False, 16),
    AMD64_OpTypes["G_CC_OP_SBBL"]: (False, 32),
    AMD64_OpTypes["G_CC_OP_SBBQ"]: (False, 64),
}


def _flag_mask(masks, names: str) -> int:
    mask = 0
    for name in names.split("|"):
        bit = masks[name]
        assert isinstance(bit, int)
        mask |= bit
    return mask


class AMD64CCallRewriter(CCallRewriterBase):
    """
    Implements VEX ccall rewriter for AMD64.
    """

    __slots__ = ()

    def _rewrite(self, ccall: Expr.VEXCCallExpression) -> Expr.Expression | None:
        if ccall.callee == "amd64g_calculate_FXAM":
            return self._rewrite_fxam(ccall)
        callee = self._original_callee(ccall)
        if callee in {"amd64g_create_mxcsr", "amd64g_create_fpucw"}:
            return self._rewrite_control_word_read(ccall, callee[len("amd64g_") :])
        r = self._rewrite_livein_flags(
            ccall, callee, "amd64g_", "amd64g_calculate_rflags_all", "amd64g_calculate_rflags_c"
        )
        if r is not None:
            return r
        if callee == "amd64g_calculate_condition":
            cond = ccall.operands[0]
            op = ccall.operands[1]
            dep_1 = ccall.operands[2]
            dep_2 = ccall.operands[3]
            if isinstance(cond, Expr.Const) and isinstance(op, Expr.Const):
                cond_v = cond.value_int
                op_v = op.value_int
                if op_v == AMD64_OpTypes["G_CC_OP_COPY"] and cond_v in _COPY_FLAG_TESTS:
                    mask_names, flag_set = _COPY_FLAG_TESTS[cond_v]
                    return self._copied_flag_test(ccall, dep_1, _flag_mask(AMD64_CondBitMasks, mask_names), flag_set)
                if op_v == AMD64_OpTypes["G_CC_OP_COPY"] and cond_v in _COPY_SIGNED_TESTS:
                    with_zf, holds_when_set = _COPY_SIGNED_TESTS[cond_v]
                    return self._copied_signed_flag_test(
                        ccall, dep_1, AMD64_CondBitOffsets, with_zf=with_zf, holds_when_set=holds_when_set
                    )
                if op_v in AMD64_ADC_SBB_OPS:
                    is_adc, nbits = AMD64_ADC_SBB_OPS[op_v]
                    return self._adc_sbb_condition(ccall, cond_v, nbits, is_adc, dep_1, dep_2, ccall.operands[4])
                if cond_v == AMD64_CondTypes["CondLE"]:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # dep_1 <=s dep_2
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpLE, (dep_1, dep_2), True, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if (
                        op_v
                        in {
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            AMD64_OpTypes["G_CC_OP_LOGICQ"],
                        }
                        and isinstance(dep_2, Expr.Const)
                        and dep_2.value == 0
                    ):
                        # dep_1 >=s 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(
                            ccall.idx,
                            Expr.BinaryOpKind.CmpLE,
                            (dep_1, dep_2),
                            True,
                            **ccall.tags,
                        )
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                elif cond_v == AMD64_CondTypes["CondNLE"]:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # dep_1 >s dep_2
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpGT, (dep_1, dep_2), True, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if (
                        op_v
                        in {
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            AMD64_OpTypes["G_CC_OP_LOGICQ"],
                        }
                        and isinstance(dep_2, Expr.Const)
                        and dep_2.value == 0
                    ):
                        # dep_1 >s 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(
                            ccall.idx,
                            Expr.BinaryOpKind.CmpGT,
                            (dep_1, dep_2),
                            True,
                            **ccall.tags,
                        )
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                elif cond_v in {AMD64_CondTypes["CondZ"], AMD64_CondTypes["CondNZ"]}:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # dep_1 - dep_2 == 0 or dep_1 - dep_2 != 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        expr_op = BinaryOpKind.CmpEQ if cond_v == AMD64_CondTypes["CondZ"] else BinaryOpKind.CmpNE

                        r = Expr.BinaryOp(ccall.idx, expr_op, (dep_1, dep_2), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }:
                        # dep_1 == 0 or dep_1 != 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )
                        expr_op = BinaryOpKind.CmpEQ if cond_v == AMD64_CondTypes["CondZ"] else BinaryOpKind.CmpNE

                        r = Expr.BinaryOp(
                            ccall.idx,
                            expr_op,
                            (dep_1, Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)),
                            False,
                            **ccall.tags,
                        )
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SHRB"],
                        AMD64_OpTypes["G_CC_OP_SHRW"],
                        AMD64_OpTypes["G_CC_OP_SHRL"],
                        AMD64_OpTypes["G_CC_OP_SHRQ"],
                    }:
                        # dep_1 == 0 or dep_1 != 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SHRB"],
                            AMD64_OpTypes["G_CC_OP_SHRW"],
                            AMD64_OpTypes["G_CC_OP_SHRL"],
                            ccall.tags,
                        )
                        expr_op = BinaryOpKind.CmpEQ if cond_v == AMD64_CondTypes["CondZ"] else BinaryOpKind.CmpNE

                        zero = Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)
                        r = Expr.BinaryOp(ccall.idx, expr_op, (dep_1, zero), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_DECB"],
                        AMD64_OpTypes["G_CC_OP_DECW"],
                        AMD64_OpTypes["G_CC_OP_DECL"],
                        AMD64_OpTypes["G_CC_OP_DECQ"],
                    }:
                        # dep_1 == 0 or dep_1 != 0
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SHRB"],
                            AMD64_OpTypes["G_CC_OP_SHRW"],
                            AMD64_OpTypes["G_CC_OP_SHRL"],
                            ccall.tags,
                        )
                        expr_op = BinaryOpKind.CmpEQ if cond_v == AMD64_CondTypes["CondZ"] else BinaryOpKind.CmpNE

                        zero = Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)
                        r = Expr.BinaryOp(ccall.idx, expr_op, (dep_1, zero), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                elif cond_v == AMD64_CondTypes["CondL"]:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # dep_1 - dep_2 <s 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpLT, (dep_1, dep_2), True, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }:
                        # dep_1 is the result, dep_2 is always zero
                        # dep_1 <s 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )
                        zero = Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)
                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpLT, (dep_1, zero), True, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                elif cond_v == AMD64_CondTypes["CondNL"]:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # CondNL (jge) is SF == OF, i.e. dep_1 >=s dep_2

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpGE, (dep_1, dep_2), True, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }:
                        # and/or/xor clear OF, so CondNL = SF == 0, i.e. the result dep_1 >=s 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )
                        zero = Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)
                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpGE, (dep_1, zero), True, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                elif cond_v == AMD64_CondTypes["CondNBE"]:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # dep_1 - dep_2 > 0

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpGT, (dep_1, dep_2), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                elif cond_v in {AMD64_CondTypes["CondB"], AMD64_CondTypes["CondBE"]}:
                    # CondB tests CF; CondBE tests CF | ZF
                    is_be = cond_v == AMD64_CondTypes["CondBE"]
                    if not is_be and op_v in {
                        AMD64_OpTypes["G_CC_OP_ADDB"],
                        AMD64_OpTypes["G_CC_OP_ADDW"],
                        AMD64_OpTypes["G_CC_OP_ADDL"],
                        AMD64_OpTypes["G_CC_OP_ADDQ"],
                    }:
                        # __CFADD__(dep_1, dep_2)

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_ADDB"],
                            AMD64_OpTypes["G_CC_OP_ADDW"],
                            AMD64_OpTypes["G_CC_OP_ADDL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_ADDB"],
                            AMD64_OpTypes["G_CC_OP_ADDW"],
                            AMD64_OpTypes["G_CC_OP_ADDL"],
                            ccall.tags,
                        )

                        cfadd_call = Expr.Call(
                            ccall.idx,
                            "__CFADD__",
                            args=[dep_1, dep_2],
                            bits=ccall.bits,
                            **ccall.tags,
                        )
                        variable_map_of(self.ail_manager).set_calling_convention(
                            cfadd_call, SimCCUsercall(self.project.arch, [], None)
                        )
                        return cfadd_call
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # CF is dep_1 <u dep_2 and ZF is dep_1 == dep_2, so
                        # dep_1 <u dep_2 for CondB, dep_1 <=u dep_2 for CondBE

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(
                            ccall.idx,
                            Expr.BinaryOpKind.CmpLE if is_be else Expr.BinaryOpKind.CmpLT,
                            (dep_1, dep_2),
                            False,
                            **ccall.tags,
                        )
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }:
                        # and/or/xor always clear CF, so CondB is never true and CondBE degenerates to ZF
                        if not is_be:
                            return Expr.Const(self.ail_manager.next_atom(), 0, ccall.bits, **ccall.tags)

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_LOGICB"],
                            AMD64_OpTypes["G_CC_OP_LOGICW"],
                            AMD64_OpTypes["G_CC_OP_LOGICL"],
                            ccall.tags,
                        )
                        zero = Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)
                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpEQ, (dep_1, zero), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                elif cond_v == AMD64_CondTypes["CondNB"]:
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_ADDB"],
                        AMD64_OpTypes["G_CC_OP_ADDW"],
                        AMD64_OpTypes["G_CC_OP_ADDL"],
                        AMD64_OpTypes["G_CC_OP_ADDQ"],
                    }:
                        # CondNB is !CF, i.e. the negation of the __CFADD__ carry test that CondB
                        # emits. An inline (a + b) >=u a comparison would be wrong here: C integer
                        # promotion keeps sub-int additions from wrapping, making it a tautology at
                        # 8/16-bit widths.

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_ADDB"],
                            AMD64_OpTypes["G_CC_OP_ADDW"],
                            AMD64_OpTypes["G_CC_OP_ADDL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_ADDB"],
                            AMD64_OpTypes["G_CC_OP_ADDW"],
                            AMD64_OpTypes["G_CC_OP_ADDL"],
                            ccall.tags,
                        )

                        cfadd_call = Expr.Call(
                            self.ail_manager.next_atom(),
                            "__CFADD__",
                            args=[dep_1, dep_2],
                            bits=ccall.bits,
                            **ccall.tags,
                        )
                        variable_map_of(self.ail_manager).set_calling_convention(
                            cfadd_call, SimCCUsercall(self.project.arch, [], None)
                        )
                        zero = Expr.Const(self.ail_manager.next_atom(), 0, cfadd_call.bits)
                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpEQ, (cfadd_call, zero), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # dep_1 >=u dep_2

                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )

                        r = Expr.BinaryOp(ccall.idx, Expr.BinaryOpKind.CmpGE, (dep_1, dep_2), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)
                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }:
                        # and/or/xor always clear CF, so CondNB is always true
                        return Expr.Const(self.ail_manager.next_atom(), 1, ccall.bits, **ccall.tags)
                elif (
                    cond_v == AMD64_CondTypes["CondS"]
                    and op_v
                    in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }
                    and isinstance(dep_2, Expr.Const)
                    and dep_2.value == 0
                ):
                    # dep_1 < 0

                    dep_1 = self._fix_size(
                        dep_1,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        ccall.tags,
                    )
                    dep_2 = self._fix_size(
                        dep_2,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        ccall.tags,
                    )

                    r = Expr.BinaryOp(
                        ccall.idx,
                        Expr.BinaryOpKind.CmpLT,
                        (dep_1, dep_2),
                        True,
                        **ccall.tags,
                    )
                    return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                elif (
                    cond_v == AMD64_CondTypes["CondNS"]
                    and op_v
                    in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }
                    and isinstance(dep_2, Expr.Const)
                    and dep_2.value == 0
                ):
                    # dep_1 >= 0
                    dep_1 = self._fix_size(
                        dep_1,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        ccall.tags,
                    )
                    dep_2 = self._fix_size(
                        dep_2,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        ccall.tags,
                    )

                    r = Expr.BinaryOp(
                        ccall.idx,
                        Expr.BinaryOpKind.CmpGE,
                        (dep_1, dep_2),
                        True,
                        **ccall.tags,
                    )
                    return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                elif cond_v in {AMD64_CondTypes["CondO"], AMD64_CondTypes["CondNO"]}:
                    # overflow flag (jo / jno)
                    is_no = cond_v == AMD64_CondTypes["CondNO"]

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_LOGICB"],
                        AMD64_OpTypes["G_CC_OP_LOGICW"],
                        AMD64_OpTypes["G_CC_OP_LOGICL"],
                        AMD64_OpTypes["G_CC_OP_LOGICQ"],
                    }:
                        # and/or/xor always clear OF: CondO -> 0, CondNO -> 1
                        return Expr.Const(self.ail_manager.next_atom(), 1 if is_no else 0, ccall.bits, **ccall.tags)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_ADDB"],
                        AMD64_OpTypes["G_CC_OP_ADDW"],
                        AMD64_OpTypes["G_CC_OP_ADDL"],
                        AMD64_OpTypes["G_CC_OP_ADDQ"],
                    }:
                        # signed overflow of dep_1 + dep_2
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_ADDB"],
                            AMD64_OpTypes["G_CC_OP_ADDW"],
                            AMD64_OpTypes["G_CC_OP_ADDL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_ADDB"],
                            AMD64_OpTypes["G_CC_OP_ADDW"],
                            AMD64_OpTypes["G_CC_OP_ADDL"],
                            ccall.tags,
                        )
                        return self._overflow_helper(ccall, "__OFADD__", dep_1, dep_2, is_no)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        AMD64_OpTypes["G_CC_OP_SUBQ"],
                    }:
                        # signed overflow of dep_1 - dep_2
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SUBB"],
                            AMD64_OpTypes["G_CC_OP_SUBW"],
                            AMD64_OpTypes["G_CC_OP_SUBL"],
                            ccall.tags,
                        )
                        return self._overflow_helper(ccall, "__OFSUB__", dep_1, dep_2, is_no)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_UMULB"],
                        AMD64_OpTypes["G_CC_OP_UMULW"],
                        AMD64_OpTypes["G_CC_OP_UMULL"],
                        AMD64_OpTypes["G_CC_OP_UMULQ"],
                    }:
                        # unsigned multiply overflow: high half of the full product is nonzero
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_UMULB"],
                            AMD64_OpTypes["G_CC_OP_UMULW"],
                            AMD64_OpTypes["G_CC_OP_UMULL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_UMULB"],
                            AMD64_OpTypes["G_CC_OP_UMULW"],
                            AMD64_OpTypes["G_CC_OP_UMULL"],
                            ccall.tags,
                        )
                        return self._overflow_helper(ccall, "__OFUMUL__", dep_1, dep_2, is_no)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_SMULB"],
                        AMD64_OpTypes["G_CC_OP_SMULW"],
                        AMD64_OpTypes["G_CC_OP_SMULL"],
                        AMD64_OpTypes["G_CC_OP_SMULQ"],
                    }:
                        # signed multiply overflow
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SMULB"],
                            AMD64_OpTypes["G_CC_OP_SMULW"],
                            AMD64_OpTypes["G_CC_OP_SMULL"],
                            ccall.tags,
                        )
                        dep_2 = self._fix_size(
                            dep_2,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_SMULB"],
                            AMD64_OpTypes["G_CC_OP_SMULW"],
                            AMD64_OpTypes["G_CC_OP_SMULL"],
                            ccall.tags,
                        )
                        return self._overflow_helper(ccall, "__OFSMUL__", dep_1, dep_2, is_no)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_INCB"],
                        AMD64_OpTypes["G_CC_OP_INCW"],
                        AMD64_OpTypes["G_CC_OP_INCL"],
                        AMD64_OpTypes["G_CC_OP_INCQ"],
                    }:
                        # inc overflows only when the result is the signed minimum
                        nbits = self._op_nbits(
                            op_v,
                            AMD64_OpTypes["G_CC_OP_INCB"],
                            AMD64_OpTypes["G_CC_OP_INCW"],
                            AMD64_OpTypes["G_CC_OP_INCL"],
                        )
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_INCB"],
                            AMD64_OpTypes["G_CC_OP_INCW"],
                            AMD64_OpTypes["G_CC_OP_INCL"],
                            ccall.tags,
                        )
                        signmin = Expr.Const(self.ail_manager.next_atom(), 1 << (nbits - 1), dep_1.bits)
                        expr_op = BinaryOpKind.CmpNE if is_no else BinaryOpKind.CmpEQ
                        r = Expr.BinaryOp(ccall.idx, expr_op, (dep_1, signmin), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                    if op_v in {
                        AMD64_OpTypes["G_CC_OP_DECB"],
                        AMD64_OpTypes["G_CC_OP_DECW"],
                        AMD64_OpTypes["G_CC_OP_DECL"],
                        AMD64_OpTypes["G_CC_OP_DECQ"],
                    }:
                        # dec overflows only when the result is the signed maximum
                        nbits = self._op_nbits(
                            op_v,
                            AMD64_OpTypes["G_CC_OP_DECB"],
                            AMD64_OpTypes["G_CC_OP_DECW"],
                            AMD64_OpTypes["G_CC_OP_DECL"],
                        )
                        dep_1 = self._fix_size(
                            dep_1,
                            op_v,
                            AMD64_OpTypes["G_CC_OP_DECB"],
                            AMD64_OpTypes["G_CC_OP_DECW"],
                            AMD64_OpTypes["G_CC_OP_DECL"],
                            ccall.tags,
                        )
                        signmax = Expr.Const(self.ail_manager.next_atom(), (1 << (nbits - 1)) - 1, dep_1.bits)
                        expr_op = BinaryOpKind.CmpNE if is_no else BinaryOpKind.CmpEQ
                        r = Expr.BinaryOp(ccall.idx, expr_op, (dep_1, signmax), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

                    if op_v == AMD64_OpTypes["G_CC_OP_COPY"]:
                        # dep_1 holds the packed flags; test the stored OF bit
                        bitmask = AMD64_CondBitMasks["G_CC_MASK_O"]
                        assert isinstance(bitmask, int)
                        flag = Expr.Const(self.ail_manager.next_atom(), bitmask, dep_1.bits)
                        masked_dep = Expr.BinaryOp(
                            self.ail_manager.next_atom(), Expr.BinaryOpKind.And, [dep_1, flag], False, **ccall.tags
                        )
                        zero = Expr.Const(self.ail_manager.next_atom(), 0, dep_1.bits)
                        expr_op = BinaryOpKind.CmpEQ if is_no else BinaryOpKind.CmpNE
                        r = Expr.BinaryOp(ccall.idx, expr_op, (masked_dep, zero), False, **ccall.tags)
                        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

        elif callee == "amd64g_calculate_rflags_c":
            # calculate the carry flag
            op = ccall.operands[0]
            dep_1 = ccall.operands[1]
            dep_2 = ccall.operands[2]
            ndep = ccall.operands[3]
            if isinstance(op, Expr.Const):
                op_v = op.value_int
                if op_v == AMD64_OpTypes["G_CC_OP_COPY"]:
                    # stored flags (e.g. ucomisd; sbb): CF is bit 0
                    return self._copied_carry_flag(ccall, dep_1)
                if op_v in AMD64_ADC_SBB_OPS:
                    is_adc, nbits = AMD64_ADC_SBB_OPS[op_v]
                    return self._adc_sbb_carry_flag(ccall, nbits, is_adc, dep_1, dep_2, ndep)
                if op_v in {
                    AMD64_OpTypes["G_CC_OP_ADDB"],
                    AMD64_OpTypes["G_CC_OP_ADDW"],
                    AMD64_OpTypes["G_CC_OP_ADDL"],
                    AMD64_OpTypes["G_CC_OP_ADDQ"],
                }:
                    # pc_actions_ADD

                    dep_1 = self._fix_size(
                        dep_1,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_ADDB"],
                        AMD64_OpTypes["G_CC_OP_ADDW"],
                        AMD64_OpTypes["G_CC_OP_ADDL"],
                        ccall.tags,
                    )
                    dep_2 = self._fix_size(
                        dep_2,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_ADDB"],
                        AMD64_OpTypes["G_CC_OP_ADDW"],
                        AMD64_OpTypes["G_CC_OP_ADDL"],
                        ccall.tags,
                    )

                    return Expr.ITE(
                        self.ail_manager.next_atom(),
                        Expr.BinaryOp(
                            self.ail_manager.next_atom(),
                            Expr.BinaryOpKind.CmpLE,
                            [
                                Expr.BinaryOp(
                                    self.ail_manager.next_atom(), Expr.BinaryOpKind.Add, [dep_1, dep_2], False
                                ),
                                dep_1,
                            ],
                            False,
                        ),
                        Expr.Const(self.ail_manager.next_atom(), 1, ccall.bits),
                        Expr.Const(self.ail_manager.next_atom(), 0, ccall.bits),
                        **ccall.tags,
                    )

                if op_v in {
                    AMD64_OpTypes["G_CC_OP_SUBB"],
                    AMD64_OpTypes["G_CC_OP_SUBW"],
                    AMD64_OpTypes["G_CC_OP_SUBL"],
                    AMD64_OpTypes["G_CC_OP_SUBQ"],
                }:
                    # pc_actions_SUB

                    dep_1 = self._fix_size(
                        dep_1,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        ccall.tags,
                    )
                    dep_2 = self._fix_size(
                        dep_2,
                        op_v,
                        AMD64_OpTypes["G_CC_OP_SUBB"],
                        AMD64_OpTypes["G_CC_OP_SUBW"],
                        AMD64_OpTypes["G_CC_OP_SUBL"],
                        ccall.tags,
                    )

                    cf = Expr.BinaryOp(
                        self.ail_manager.next_atom(),
                        Expr.BinaryOpKind.CmpLT,
                        [
                            dep_1,
                            dep_2,
                        ],
                        False,
                    )
                    if cf.bits == ccall.bits:
                        return cf
                    return Expr.Convert(self.ail_manager.next_atom(), cf.bits, ccall.bits, False, cf, **ccall.tags)

                if op_v in {
                    AMD64_OpTypes["G_CC_OP_DECB"],
                    AMD64_OpTypes["G_CC_OP_DECW"],
                    AMD64_OpTypes["G_CC_OP_DECL"],
                    AMD64_OpTypes["G_CC_OP_DECQ"],
                }:
                    # pc_actions_DEC
                    bitmask = AMD64_CondBitMasks["G_CC_MASK_C"]
                    bitmask_1 = AMD64_CondBitOffsets["G_CC_SHIFT_C"]
                    assert isinstance(bitmask, int) and isinstance(bitmask_1, int)
                    return Expr.BinaryOp(
                        self.ail_manager.next_atom(),
                        Expr.BinaryOpKind.Shr,
                        [
                            Expr.BinaryOp(
                                self.ail_manager.next_atom(),
                                Expr.BinaryOpKind.And,
                                [ndep, Expr.Const(self.ail_manager.next_atom(), bitmask, 64)],
                                False,
                            ),
                            Expr.Const(self.ail_manager.next_atom(), bitmask_1, 64),
                        ],
                        False,
                        **ccall.tags,
                    )

        elif self.rewrite_flags_all and callee == "amd64g_calculate_rflags_all":
            op = ccall.operands[0]
            if isinstance(op, Expr.Const):
                return self._rewrite_rflags_all(
                    ccall, op.value_int, ccall.operands[1], ccall.operands[2], ccall.operands[3]
                )

        return None

    def _rewrite_rflags_all(
        self,
        ccall: Expr.VEXCCallExpression,
        op_v: int,
        dep_1: Expr.Expression,
        dep_2: Expr.Expression,
        ndep: Expr.Expression,
    ) -> Expr.Expression | None:
        if ccall.bits != 64:
            return None
        return FlagsWordBuilder(self.ail_manager, "AMD64", ccall.tags).build(op_v, dep_1, dep_2, ndep, ccall.idx)

    @staticmethod
    def _op_nbits(op_v: int, type_8bit, type_16bit, type_32bit) -> int:
        if op_v == type_8bit:
            return 8
        if op_v == type_16bit:
            return 16
        if op_v == type_32bit:
            return 32
        return 64

    def _overflow_helper(self, ccall, name: str, dep_1, dep_2, is_no: bool):
        # Emit a named overflow-helper call (mirrors the __CFADD__ arm). The helper
        # returns a 0/1 flag; for the negated condition (CondNO) compare it to 0.
        call = Expr.Call(
            ccall.idx,
            name,
            args=[dep_1, dep_2],
            bits=ccall.bits,
            **ccall.tags,
        )
        variable_map_of(self.ail_manager).set_calling_convention(call, SimCCUsercall(self.project.arch, [], None))
        if not is_no:
            return call
        zero = Expr.Const(self.ail_manager.next_atom(), 0, ccall.bits)
        r = Expr.BinaryOp(self.ail_manager.next_atom(), Expr.BinaryOpKind.CmpEQ, (call, zero), False, **ccall.tags)
        return Expr.Convert(self.ail_manager.next_atom(), r.bits, ccall.bits, False, r, **ccall.tags)

    def _fix_size(self, expr, op_v: int, type_8bit, type_16bit, type_32bit, tags):
        if op_v == type_8bit:
            bits = 8
        elif op_v == type_16bit:
            bits = 16
        elif op_v == type_32bit:
            bits = 32
        else:
            bits = 64
        if bits < 64:
            if isinstance(expr, Expr.Const):
                return Expr.Const(expr.idx, expr.value_int & ((1 << bits) - 1), bits, **tags)
            return Expr.Convert(self.ail_manager.next_atom(), 64, bits, False, expr, **tags)
        return expr
