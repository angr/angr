#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

from typing import Any, cast

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import os
import random
import re
import unittest

import angr
from angr import claripy
from angr.ailment import BinaryOpKind, Expr, Manager, UnaryOpKind
from angr.analyses.decompiler.ccall_rewriters.amd64_ccalls import AMD64CCallRewriter
from angr.engines.vex.claripy.ccall import (
    Platform,
    data,
    pc_calculate_condition,
    pc_calculate_rdata_all,
    pc_calculate_rdata_c,
)
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

AMD64_CondTypes = cast("dict[str, int]", data["AMD64"]["CondTypes"])
AMD64_OpTypes = cast("dict[str, int]", data["AMD64"]["OpTypes"])
AMD64_CondBitMasks = data["AMD64"]["CondBitMasks"]


def _rewrite_amd64_cond(cond_v, op_v, dep_1=None, dep_2=None, bits=64) -> Any:
    """Build an amd64g_calculate_condition ccall and run the AMD64 rewriter on it."""
    if dep_1 is None:
        dep_1 = Expr.Register(1, 16, 64)
    if dep_2 is None:
        dep_2 = Expr.Register(2, 24, 64)
    ccall = Expr.VEXCCallExpression(
        idx=0,
        callee="amd64g_calculate_condition",
        operands=(
            Expr.Const(0, cond_v, 64),
            Expr.Const(0, op_v, 64),
            dep_1,
            dep_2,
            Expr.Const(0, 0, 64),
        ),
        bits=bits,
    )
    proj = angr.load_shellcode(b"\x90", arch="AMD64")
    return AMD64CCallRewriter(ccall, proj, Manager()).result


def _unwrap_convert(expr):
    """Strip an outer Convert wrapper if present."""
    if isinstance(expr, Expr.Convert):
        return expr.operand
    return expr


class TestCCallRewriting(unittest.TestCase):
    def test_NtGetCurrentPeb(self):
        bin_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98"
        )
        proj = angr.Project(bin_path)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True)
        func = cfg.functions[0x401030]
        assert func is not None

        dec = proj.analyses.Decompiler(func, cfg=cfg, options=[("semvar_naming", False)])
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert "PEB * sub_401030(void)" in dec.codegen.text
        assert "PEB *v0;" in dec.codegen.text
        assert "v0 = NtGetCurrentPeb();" in dec.codegen.text

    def test_x86_seh_fs0(self):
        # MSVC SEH prologue: mov eax, fs:[0] / mov fs:[0], esp
        bin_path = os.path.join(
            test_location, "i386", "windows", "4a00ae5dacc4d7ab43d1da71db43c7df837053a4ed86846fd2d7fcf02a3f861c"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x402F12, project_kwargs={"auto_load_libs": False})
        dec = proj.analyses.Decompiler(0x402F12, cfg=cfg.model, options=[("semvar_naming", False)], fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert "_ccall(" not in dec.codegen.text
        m = re.search(r"(v\d+) = NtGetCurrentTeb\(\)->Reserved1\[0\];", dec.codegen.text)
        assert m is not None
        assert f"NtGetCurrentTeb()->Reserved1[0] = &{m.group(1)};" in dec.codegen.text


class TestAMD64CondOverflowRewriting(unittest.TestCase):
    """Rewriting of the CondO / CondNO (jo / jno) family for amd64g_calculate_condition."""

    # ---- LOGIC: and/or/xor always clear OF ----

    def test_logic_o_is_false(self):
        for op in ("G_CC_OP_LOGICB", "G_CC_OP_LOGICW", "G_CC_OP_LOGICL", "G_CC_OP_LOGICQ"):
            result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op])
            assert isinstance(result, Expr.Const), op
            assert result.value_int == 0, op
            assert result.bits == 64, op

    def test_logic_no_is_true(self):
        for op in ("G_CC_OP_LOGICB", "G_CC_OP_LOGICW", "G_CC_OP_LOGICL", "G_CC_OP_LOGICQ"):
            result = _rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes[op])
            assert isinstance(result, Expr.Const), op
            assert result.value_int == 1, op

    # ---- ADD / SUB: signed overflow helpers ----

    def test_add_o_emits_ofadd(self):
        for op in ("G_CC_OP_ADDB", "G_CC_OP_ADDW", "G_CC_OP_ADDL", "G_CC_OP_ADDQ"):
            result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op])
            assert isinstance(result, Expr.Call), op
            assert result.target == "__OFADD__", op
            assert len(result.args) == 2, op
            assert result.bits == 64, op

    def test_sub_o_emits_ofsub(self):
        for op in ("G_CC_OP_SUBB", "G_CC_OP_SUBW", "G_CC_OP_SUBL", "G_CC_OP_SUBQ"):
            result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op])
            assert isinstance(result, Expr.Call), op
            assert result.target == "__OFSUB__", op

    def test_add_no_negates_ofadd(self):
        result = _rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes["G_CC_OP_ADDQ"])
        inner = _unwrap_convert(result)
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpEQ
        assert isinstance(inner.operands[0], Expr.Call) and inner.operands[0].target == "__OFADD__"
        assert isinstance(inner.operands[1], Expr.Const) and inner.operands[1].value_int == 0
        assert result.bits == 64

    def test_sub_no_negates_ofsub(self):
        result = _rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes["G_CC_OP_SUBQ"])
        inner = _unwrap_convert(result)
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpEQ
        assert isinstance(inner.operands[0], Expr.Call) and inner.operands[0].target == "__OFSUB__"

    def test_add_operands_narrowed_to_op_width(self):
        # the byte form must narrow both operands to 8 bits
        result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes["G_CC_OP_ADDB"])
        assert all(arg.bits == 8 for arg in result.args)

    # ---- UMUL / SMUL: multiply overflow helpers ----

    def test_umul_o_emits_ofumul(self):
        for op in ("G_CC_OP_UMULB", "G_CC_OP_UMULW", "G_CC_OP_UMULL", "G_CC_OP_UMULQ"):
            result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op])
            assert isinstance(result, Expr.Call), op
            assert result.target == "__OFUMUL__", op

    def test_smul_o_emits_ofsmul(self):
        for op in ("G_CC_OP_SMULB", "G_CC_OP_SMULW", "G_CC_OP_SMULL", "G_CC_OP_SMULQ"):
            result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op])
            assert isinstance(result, Expr.Call), op
            assert result.target == "__OFSMUL__", op

    def test_umul_no_negates_ofumul(self):
        result = _rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes["G_CC_OP_UMULQ"])
        inner = _unwrap_convert(result)
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpEQ
        assert isinstance(inner.operands[0], Expr.Call) and inner.operands[0].target == "__OFUMUL__"

    def test_umul_operands_narrowed_to_op_width(self):
        result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes["G_CC_OP_UMULW"])
        assert all(arg.bits == 16 for arg in result.args)

    # ---- INC / DEC: overflow only at the signed extremes ----

    def test_inc_o_compares_against_signed_min(self):
        for op, nbits in (
            ("G_CC_OP_INCB", 8),
            ("G_CC_OP_INCW", 16),
            ("G_CC_OP_INCL", 32),
            ("G_CC_OP_INCQ", 64),
        ):
            inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op]))
            assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpEQ, op
            assert inner.operands[1].value_int == 1 << (nbits - 1), op

    def test_inc_no_is_inverted(self):
        inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes["G_CC_OP_INCQ"]))
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpNE

    def test_dec_o_compares_against_signed_max(self):
        for op, nbits in (
            ("G_CC_OP_DECB", 8),
            ("G_CC_OP_DECW", 16),
            ("G_CC_OP_DECL", 32),
            ("G_CC_OP_DECQ", 64),
        ):
            inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes[op]))
            assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpEQ, op
            assert inner.operands[1].value_int == (1 << (nbits - 1)) - 1, op

    def test_dec_no_is_inverted(self):
        inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes["G_CC_OP_DECB"]))
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpNE

    # ---- COPY: test the stored OF bit ----

    def test_copy_o_masks_of_bit(self):
        inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes["G_CC_OP_COPY"]))
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpNE
        masked = inner.operands[0]
        assert isinstance(masked, Expr.BinaryOp) and masked.op == BinaryOpKind.And
        assert masked.operands[1].value_int == AMD64_CondBitMasks["G_CC_MASK_O"]

    def test_copy_no_masks_of_bit(self):
        inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes["CondNO"], AMD64_OpTypes["G_CC_OP_COPY"]))
        assert isinstance(inner, Expr.BinaryOp) and inner.op == BinaryOpKind.CmpEQ

    def test_copy_b_be_mask_cf_zf_bits(self):
        # jb / jbe / ja on flags copied from an earlier ucomisd
        cf = AMD64_CondBitMasks["G_CC_MASK_C"]
        zf = AMD64_CondBitMasks["G_CC_MASK_Z"]
        assert isinstance(cf, int) and isinstance(zf, int)
        for cond, op, mask in (
            ("CondB", Expr.BinaryOpKind.CmpNE, cf),
            ("CondNB", Expr.BinaryOpKind.CmpEQ, cf),
            ("CondBE", Expr.BinaryOpKind.CmpNE, cf | zf),
            ("CondNBE", Expr.BinaryOpKind.CmpEQ, cf | zf),
        ):
            inner = _unwrap_convert(_rewrite_amd64_cond(AMD64_CondTypes[cond], AMD64_OpTypes["G_CC_OP_COPY"]))
            assert isinstance(inner, Expr.BinaryOp) and inner.op == op, cond
            masked = inner.operands[0]
            assert isinstance(masked, Expr.BinaryOp) and masked.op == BinaryOpKind.And
            assert masked.operands[1].value_int == mask
            assert inner.operands[1].value_int == 0

    def test_copy_s_l_le_match_oracle(self):
        # js / jl / jle on a flags word restored with popfq, e.g. by a devirtualized VM
        def ev(expr, flags):
            if isinstance(expr, Expr.Const):
                return expr.value_int
            if isinstance(expr, Expr.Register):
                return flags
            if isinstance(expr, Expr.Convert):
                return ev(expr.operand, flags) & ((1 << expr.to_bits) - 1)
            a, b = (ev(o, flags) for o in expr.operands)
            return {
                BinaryOpKind.And: lambda: a & b,
                BinaryOpKind.Or: lambda: a | b,
                BinaryOpKind.Xor: lambda: a ^ b,
                BinaryOpKind.Shr: lambda: a >> b,
                BinaryOpKind.CmpEQ: lambda: int(a == b),
                BinaryOpKind.CmpNE: lambda: int(a != b),
            }[expr.op]()

        copy = AMD64_OpTypes["G_CC_OP_COPY"]
        for cond in ("CondS", "CondNS", "CondL", "CondNL", "CondLE", "CondNLE"):
            rewritten = _rewrite_amd64_cond(AMD64_CondTypes[cond], copy)
            assert rewritten is not None, cond
            for combo in range(64):
                flags = sum(bit for i, bit in enumerate((0x1, 0x4, 0x10, 0x40, 0x80, 0x800)) if combo >> i & 1)
                want = _oracle(AMD64_CondTypes[cond], copy, flags, 0)
                # junk outside the six condition flags must not matter
                assert ev(rewritten, flags | 0x202) == want, (cond, hex(flags))

    def test_x86_copy_flag_tests(self):
        from angr.analyses.decompiler.ccall_rewriters.x86_ccalls import X86CCallRewriter

        cond_types = cast("dict[str, int]", data["X86"]["CondTypes"])
        op_types = cast("dict[str, int]", data["X86"]["OpTypes"])
        masks = data["X86"]["CondBitMasks"]
        proj = angr.load_shellcode(b"\x90", arch="X86")
        for cond, op, mask_name in (
            ("CondP", Expr.BinaryOpKind.CmpNE, "G_CC_MASK_P"),
            ("CondNZ", Expr.BinaryOpKind.CmpEQ, "G_CC_MASK_Z"),
        ):
            ccall = Expr.VEXCCallExpression(
                idx=0,
                callee="x86g_calculate_condition",
                operands=(
                    Expr.Const(0, cond_types[cond], 32),
                    Expr.Const(0, op_types["G_CC_OP_COPY"], 32),
                    Expr.Register(1, 8, 32),
                    Expr.Const(0, 0, 32),
                    Expr.Const(0, 0, 32),
                ),
                bits=32,
            )
            inner = _unwrap_convert(X86CCallRewriter(ccall, proj, Manager()).result)
            assert isinstance(inner, Expr.BinaryOp) and inner.op == op, cond
            assert inner.operands[0].operands[1].value_int == masks[mask_name]

    # ---- guards ----

    def test_symbolic_cond_returns_none(self):
        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="amd64g_calculate_condition",
            operands=(
                Expr.Register(0, 0, 64),  # non-constant cond
                Expr.Const(0, AMD64_OpTypes["G_CC_OP_UMULQ"], 64),
                Expr.Register(1, 16, 64),
                Expr.Register(2, 24, 64),
                Expr.Const(0, 0, 64),
            ),
            bits=64,
        )
        proj = angr.load_shellcode(b"\x90", arch="AMD64")
        assert AMD64CCallRewriter(ccall, proj, Manager()).result is None

    def test_symbolic_op_returns_none(self):
        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="amd64g_calculate_condition",
            operands=(
                Expr.Const(0, AMD64_CondTypes["CondO"], 64),
                Expr.Register(0, 0, 64),  # non-constant cc_op
                Expr.Register(1, 16, 64),
                Expr.Register(2, 24, 64),
                Expr.Const(0, 0, 64),
            ),
            bits=64,
        )
        proj = angr.load_shellcode(b"\x90", arch="AMD64")
        assert AMD64CCallRewriter(ccall, proj, Manager()).result is None

    def test_unhandled_op_returns_none(self):
        # shifts do not have a CondO arm
        result = _rewrite_amd64_cond(AMD64_CondTypes["CondO"], AMD64_OpTypes["G_CC_OP_SHLQ"])
        assert result is None


class TestAMD64CondOverflowBinary(unittest.TestCase):
    """Real-binary regression: no OF ccall may leak into the decompilation."""

    def test_gzip_overflow_checks_have_no_ccall(self):
        # gzip has a size-computation helper guarded by jo on ADDQ and SMULQ
        bin_path = os.path.join(test_location, "x86_64", "gzip_gcc13.3.0_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True)
        dec = proj.analyses.Decompiler(cfg.functions[0x40F1B0], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "_ccall" not in dec.codegen.text
        assert "__OFADD__" in dec.codegen.text
        assert "__OFSMUL__" in dec.codegen.text

    def test_file_overflow_checks_have_no_ccall(self):
        # file has several allocation helpers guarded by jo on UMULQ
        bin_path = os.path.join(test_location, "x86_64", "file_gcc13.3.0_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True)
        for addr in (0x41E520, 0x41E5A0, 0x41EED0):
            dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg)
            assert dec.codegen is not None and dec.codegen.text is not None
            assert "_ccall" not in dec.codegen.text, f"{addr:#x} still leaks a ccall"
            assert "__OFUMUL__" in dec.codegen.text, f"{addr:#x} lost its overflow check"

    def test_tar_umul_overflow_check_is_rewritten(self):
        # tar guards a multiply with `mul %rbp` @ 0x53f77e / `jno` @ 0x53f784.
        # The jno is canonicalized into CondO with an inverted branch, so the ccall
        # reaching the rewriter is CondO x UMULQ (48), constant cc_op.
        # This function also keeps ccalls from cc_op families outside this rewrite,
        # so only the OF conditions are asserted -- the rewrite must be surgical.
        bin_path = os.path.join(test_location, "x86_64", "tar_gcc17_O2")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x53F6C0, run_ccc=False)
        dec = proj.analyses.Decompiler(cfg.functions[0x53F6C0], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "__OFUMUL__" in dec.codegen.text
        assert "_ccall(0, " not in dec.codegen.text
        assert "_ccall(1, " not in dec.codegen.text

    def test_coreutils_cat_overflow_checks_have_no_ccall(self):
        # coreutils' xalloc idiom. Verified cc_op values, all constant:
        #   main    @ 0x4023c0 -- CondO x SMULQ (52) and CondO x ADDQ (4)
        #   xpalloc @ 0x41f470 -- CondO x ADDQ (4) and CondO x SMULQ (52)
        bin_path = os.path.join(test_location, "x86_64", "cat_gcc17.0.0_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True)
        for addr in (0x4023C0, 0x41F470):
            dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg)
            assert dec.codegen is not None and dec.codegen.text is not None
            assert "_ccall" not in dec.codegen.text, f"{addr:#x} still leaks a ccall"
            assert "__OFSMUL__" in dec.codegen.text, f"{addr:#x} lost its overflow check"
            assert "__OFADD__" in dec.codegen.text, f"{addr:#x} lost its overflow check"

    def test_grep_overflow_checks_have_no_ccall(self):
        # Verified cc_op values, all constant:
        #   fillbuf    @ 0x40cc10 -- CondO x ADDQ (4), 2 sites
        #   xstrtoimax @ 0x4888a0 -- CondO x SMULQ (52), 14 sites
        bin_path = os.path.join(test_location, "x86_64", "grep_gcc17.0.0_O2")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x40CC10, extra_func_addrs=[0x4888A0], run_ccc=False)

        dec = proj.analyses.Decompiler(cfg.functions[0x40CC10], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "_ccall" not in dec.codegen.text
        assert "__OFADD__" in dec.codegen.text

        dec = proj.analyses.Decompiler(cfg.functions[0x4888A0], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "_ccall" not in dec.codegen.text
        assert "__OFSMUL__" in dec.codegen.text

    def test_zlib_minigzip_umul_overflow_has_no_ccall(self):
        # zlib guards its gz buffer sizing with an unsigned multiply. Verified
        # cc_op values, all constant:
        #   gzfread  @ 0x40ea40 -- CondO x UMULQ (48)
        #   gzfwrite @ 0x413d50 -- CondO x UMULQ (48)
        bin_path = os.path.join(test_location, "x86_64", "minigzip_gcc17.0.0_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True)
        for addr in (0x40EA40, 0x413D50):
            dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg)
            assert dec.codegen is not None and dec.codegen.text is not None
            assert "_ccall" not in dec.codegen.text, f"{addr:#x} still leaks a ccall"
            assert "__OFUMUL__" in dec.codegen.text, f"{addr:#x} lost its overflow check"


#
# AMD64 rewriter unit tests: build amd64g_calculate_condition ccalls in memory, rewrite them,
# and differential-test the rewritten expressions against ccall.py's executable semantics.
#


def _make_ccall(cond, op, dep1=None, dep2=None, ndep=None, bits=64):
    """Build a VEXCCallExpression for amd64g_calculate_condition."""
    if dep1 is None:
        dep1 = Expr.Register(1, 16, 64)  # rax
    if dep2 is None:
        dep2 = Expr.Register(2, 24, 64)  # rcx
    if ndep is None:
        ndep = Expr.Const(3, 0, 64)
    return Expr.VEXCCallExpression(
        idx=0,
        callee="amd64g_calculate_condition",
        operands=(Expr.Const(0, cond, 64), Expr.Const(0, op, 64), dep1, dep2, ndep),
        bits=bits,
    )


_PROJECT = angr.load_shellcode(b"\x90", arch="AMD64")


def _rewrite(ccall):
    return AMD64CCallRewriter(ccall, _PROJECT, Manager()).result


def _rewrite_vm(ccall):
    return AMD64CCallRewriter(ccall, _PROJECT, Manager(), rewrite_flags_all=True).result


def _mask(v, bits):
    return v & ((1 << bits) - 1)


def _sext(v, bits):
    v = _mask(v, bits)
    return v - (1 << bits) if v >> (bits - 1) else v


def _eval(expr):
    """Concretely evaluate a rewritten (constant-folded) AIL expression. Returns (value, bits)."""
    if isinstance(expr, Expr.Const):
        return _mask(expr.value_int, expr.bits), expr.bits
    if isinstance(expr, Expr.Convert):
        v, _ = _eval(expr.operand)
        v = _mask(_sext(v, expr.from_bits) if expr.is_signed else v, expr.to_bits)
        return v, expr.to_bits
    if isinstance(expr, Expr.Call) and expr.target == "__CFADD__":
        # carry-out of the addition at the operands' width
        left, lbits = _eval(expr.args[0])
        right, rbits = _eval(expr.args[1])
        bits = max(lbits, rbits)
        return int(_mask(left + right, bits) < left), expr.bits
    if isinstance(expr, Expr.BinaryOp):
        left, lbits = _eval(expr.operands[0])
        right, rbits = _eval(expr.operands[1])
        bits = max(lbits, rbits)
        if expr.signed:
            left, right = _sext(left, lbits), _sext(right, rbits)
        cmps = {
            BinaryOpKind.CmpEQ: lambda: (int(left == right), 1),
            BinaryOpKind.CmpNE: lambda: (int(left != right), 1),
            BinaryOpKind.CmpLT: lambda: (int(left < right), 1),
            BinaryOpKind.CmpLE: lambda: (int(left <= right), 1),
            BinaryOpKind.CmpGT: lambda: (int(left > right), 1),
            BinaryOpKind.CmpGE: lambda: (int(left >= right), 1),
            BinaryOpKind.And: lambda: (_mask(left & right, bits), bits),
            BinaryOpKind.Xor: lambda: (_mask(left ^ right, bits), bits),
            BinaryOpKind.Add: lambda: (_mask(left + right, bits), bits),
            BinaryOpKind.Sub: lambda: (_mask(left - right, bits), bits),
            BinaryOpKind.LogicalOr: lambda: (int(bool(left) or bool(right)), 1),
            BinaryOpKind.LogicalAnd: lambda: (int(bool(left) and bool(right)), 1),
        }
        if expr.op not in cmps:
            raise NotImplementedError(expr.op)
        return cmps[expr.op]()
    if isinstance(expr, Expr.UnaryOp) and expr.op == UnaryOpKind.Not:
        v, bits = _eval(expr.operand)
        return int(v == 0), bits
    raise NotImplementedError(type(expr))


def _oracle(cond, op, dep1, dep2, ndep=0):
    """Ground truth: ccall.py's executable amd64g_calculate_condition."""
    r = pc_calculate_condition(
        None,
        claripy.BVV(cond, 64),
        claripy.BVV(op, 64),
        claripy.BVV(dep1, 64),
        claripy.BVV(dep2, 64),
        claripy.BVV(ndep, 64),
        platform="AMD64",
    )
    return r.concrete_value


def _rewritten_value(cond, op, dep1, dep2, ndep=0):
    ccall = _make_ccall(cond, op, Expr.Const(1, dep1, 64), Expr.Const(2, dep2, 64), Expr.Const(3, ndep, 64))
    result = _rewrite(ccall)
    assert result is not None
    return bool(_eval(result)[0])


class TestAMD64CCallRewriterCondNL(unittest.TestCase):
    """CondNL (jge, SF == OF). Signed >= over SUB; sign-of-result >= 0 over LOGIC."""

    def test_condnl_sub_is_signed_ge(self):
        for op in ("G_CC_OP_SUBB", "G_CC_OP_SUBW", "G_CC_OP_SUBL", "G_CC_OP_SUBQ"):
            cmp = _unwrap_convert(_rewrite(_make_ccall(AMD64_CondTypes["CondNL"], AMD64_OpTypes[op])))
            assert isinstance(cmp, Expr.BinaryOp), f"{op}: not rewritten"
            assert cmp.op == BinaryOpKind.CmpGE, f"{op}: got {cmp.op}"
            assert cmp.signed is True, f"{op}: expected signed"

    def test_condnl_logic_is_signed_ge_zero(self):
        for op in ("G_CC_OP_LOGICB", "G_CC_OP_LOGICW", "G_CC_OP_LOGICL", "G_CC_OP_LOGICQ"):
            cmp = _unwrap_convert(_rewrite(_make_ccall(AMD64_CondTypes["CondNL"], AMD64_OpTypes[op])))
            assert isinstance(cmp, Expr.BinaryOp), f"{op}: not rewritten"
            assert cmp.op == BinaryOpKind.CmpGE, f"{op}: got {cmp.op}"
            assert cmp.signed is True, f"{op}: expected signed"
            assert cmp.operands[1].value_int == 0, f"{op}: expected comparison against 0"


class TestAMD64CCallRewriterCondBE(unittest.TestCase):
    """CondBE (jbe / unsigned <=) recovery. Previously unhandled, leaving a generic `_ccall`."""

    def test_condbe_sub_is_unsigned_le(self):
        for op in ("G_CC_OP_SUBB", "G_CC_OP_SUBW", "G_CC_OP_SUBL", "G_CC_OP_SUBQ"):
            ccall = _make_ccall(AMD64_CondTypes["CondBE"], AMD64_OpTypes[op])
            result = _unwrap_convert(_rewrite(ccall))
            assert isinstance(result, Expr.BinaryOp), f"{op}: not rewritten"
            assert result.op == BinaryOpKind.CmpLE, f"{op}: got {result.op}"
            assert result.signed is False, f"{op}: expected unsigned"

    def test_condb_sub_still_unsigned_lt(self):
        # control: CondB must be unchanged by the CondBE addition
        for op in ("G_CC_OP_SUBB", "G_CC_OP_SUBW", "G_CC_OP_SUBL", "G_CC_OP_SUBQ"):
            ccall = _make_ccall(AMD64_CondTypes["CondB"], AMD64_OpTypes[op])
            result = _unwrap_convert(_rewrite(ccall))
            assert isinstance(result, Expr.BinaryOp), f"{op}: not rewritten"
            assert result.op == BinaryOpKind.CmpLT, f"{op}: got {result.op}"
            assert result.signed is False, f"{op}: expected unsigned"

    def test_condb_add_still_uses_cfadd(self):
        # control: CondB x ADD must keep emitting __CFADD__, not a comparison
        ccall = _make_ccall(AMD64_CondTypes["CondB"], AMD64_OpTypes["G_CC_OP_ADDL"])
        result = _rewrite(ccall)
        assert isinstance(result, Expr.Call) and result.target == "__CFADD__"

    def test_condbe_add_is_not_rewritten(self):
        # CondBE x ADD needs CF|ZF, which the CondB __CFADD__ form does not express: leave it alone
        ccall = _make_ccall(AMD64_CondTypes["CondBE"], AMD64_OpTypes["G_CC_OP_ADDL"])
        assert _rewrite(ccall) is None

    def test_condbe_logic_is_zero_test(self):
        # and/or/xor clear CF, so BE == CF|ZF degenerates to ZF
        ccall = _make_ccall(AMD64_CondTypes["CondBE"], AMD64_OpTypes["G_CC_OP_LOGICL"])
        result = _unwrap_convert(_rewrite(ccall))
        assert isinstance(result, Expr.BinaryOp) and result.op == BinaryOpKind.CmpEQ

    def test_condb_logic_is_always_false(self):
        ccall = _make_ccall(AMD64_CondTypes["CondB"], AMD64_OpTypes["G_CC_OP_LOGICL"])
        result = _rewrite(ccall)
        assert isinstance(result, Expr.Const) and result.value_int == 0
        assert result.bits == ccall.bits

    def test_condnb_sub_is_unsigned_ge(self):
        for op in ("G_CC_OP_SUBB", "G_CC_OP_SUBW", "G_CC_OP_SUBL", "G_CC_OP_SUBQ"):
            ccall = _make_ccall(AMD64_CondTypes["CondNB"], AMD64_OpTypes[op])
            result = _unwrap_convert(_rewrite(ccall))
            assert isinstance(result, Expr.BinaryOp), f"{op}: not rewritten"
            assert result.op == BinaryOpKind.CmpGE, f"{op}: got {result.op}"
            assert result.signed is False, f"{op}: expected unsigned"

    def test_condnb_add_is_negated_cfadd(self):
        # CondNB (jae) is !CF, the negation of the __CFADD__ carry test CondB emits.
        # An inline (a + b) >= a comparison would be a C-promotion tautology at 8/16-bit widths.
        for op in ("G_CC_OP_ADDB", "G_CC_OP_ADDW", "G_CC_OP_ADDL", "G_CC_OP_ADDQ"):
            ccall = _make_ccall(AMD64_CondTypes["CondNB"], AMD64_OpTypes[op])
            result = _unwrap_convert(_rewrite(ccall))
            assert isinstance(result, Expr.BinaryOp), f"{op}: not rewritten"
            assert result.op == BinaryOpKind.CmpEQ, f"{op}: got {result.op}"
            lhs, rhs = result.operands
            assert isinstance(lhs, Expr.Call) and lhs.target == "__CFADD__", f"{op}: expected a __CFADD__ call"
            assert isinstance(rhs, Expr.Const) and rhs.value_int == 0, f"{op}: expected comparison against 0"

    def test_condnb_logic_is_always_true(self):
        ccall = _make_ccall(AMD64_CondTypes["CondNB"], AMD64_OpTypes["G_CC_OP_LOGICL"])
        result = _rewrite(ccall)
        assert isinstance(result, Expr.Const) and result.value_int == 1
        assert result.bits == ccall.bits


class TestAMD64CCallRewriterCondZCopy(unittest.TestCase):
    """CondZ/CondNZ over G_CC_OP_COPY read ZF straight out of the saved flags."""

    def test_condz_copy_is_true_when_zf_set(self):
        zf = AMD64_CondBitMasks["G_CC_MASK_Z"]
        copy = AMD64_OpTypes["G_CC_OP_COPY"]
        assert _rewritten_value(AMD64_CondTypes["CondZ"], copy, zf, 0) is True
        assert _rewritten_value(AMD64_CondTypes["CondZ"], copy, 0, 0) is False
        assert _rewritten_value(AMD64_CondTypes["CondNZ"], copy, zf, 0) is False
        assert _rewritten_value(AMD64_CondTypes["CondNZ"], copy, 0, 0) is True

    def test_condz_copy_matches_oracle(self):
        copy = AMD64_OpTypes["G_CC_OP_COPY"]
        for cond in ("CondZ", "CondNZ"):
            for flags in range(256):
                assert _rewritten_value(AMD64_CondTypes[cond], copy, flags, 0) == _oracle(
                    AMD64_CondTypes[cond], copy, flags, 0
                ), f"{cond} flags={flags:#x}"


#  Boundary sweep: all 256 values of dep_1 against a fixed spread of dep_2 (zero, small values, the
#  signed/unsigned transitions, the top of the range, and a bit pattern). These are ordering
#  comparisons, so the boundary values cover every transition of the relation under test.
#  A FULL 256x256 sweep (65,536 pairs) was run out-of-tree for every 8-bit cell below -- 0
#  mismatches against ccall.py's executable amd64g_calculate_condition, and independently against a
#  native cmpb/setcc oracle on hardware (CondB x SUBB included as a control; ~200k further control
#  cases on pre-existing rules also clean). The 16/32/64-bit widths are covered by ccall.py and the
#  width-logic tests, not by the hardware oracle. ccall.py alone would be circular -- the rewriter
#  and the oracle share a model. Hardware-harness note: for LOGIC* ops, VEX's cc_dep1 is the
#  RESULT of the operation, not an operand.
_DEP2_SAMPLE = (0, 1, 2, 3, 0x7E, 0x7F, 0x80, 0x81, 0xFD, 0xFE, 0xFF, 0x55)


class TestAMD64CCallRewriterDifferential(unittest.TestCase):
    """Differential-test 8-bit cells against ccall.py's executable semantics."""

    # VEX only guarantees the low nbits of the deps; the rewriter must ignore anything above them
    _DIRTY = 0xDEADBEEF_00000100

    def _sweep(self, cond_name, op_name):
        cond, op = AMD64_CondTypes[cond_name], AMD64_OpTypes[op_name]
        for dep1, dep2 in itertools.product(range(256), _DEP2_SAMPLE):
            got = _rewritten_value(cond, op, dep1, dep2)
            want = _oracle(cond, op, dep1, dep2)
            assert got == want, f"{cond_name} x {op_name} dep1={dep1:#x} dep2={dep2:#x}: {got} != {want}"
            if dep1 % 8 == 0:
                d1, d2 = dep1 | self._DIRTY, dep2 | self._DIRTY
                got = _rewritten_value(cond, op, d1, d2)
                want = _oracle(cond, op, d1, d2)
                assert got == want, f"{cond_name} x {op_name} dep1={d1:#x} dep2={d2:#x}: {got} != {want}"

    def test_condnl_subb_differential(self):
        self._sweep("CondNL", "G_CC_OP_SUBB")

    def test_condnl_logicb_differential(self):
        self._sweep("CondNL", "G_CC_OP_LOGICB")

    def test_condbe_subb_differential(self):
        self._sweep("CondBE", "G_CC_OP_SUBB")

    def test_condb_subb_differential(self):
        self._sweep("CondB", "G_CC_OP_SUBB")

    def test_condnb_subb_differential(self):
        self._sweep("CondNB", "G_CC_OP_SUBB")

    def test_condbe_logicb_differential(self):
        self._sweep("CondBE", "G_CC_OP_LOGICB")

    def test_condb_logicb_differential(self):
        self._sweep("CondB", "G_CC_OP_LOGICB")

    def test_condnb_logicb_differential(self):
        self._sweep("CondNB", "G_CC_OP_LOGICB")

    def test_condnb_addb_differential(self):
        self._sweep("CondNB", "G_CC_OP_ADDB")


class TestAMD64CCallRewriterRealBinaries(unittest.TestCase):
    """Binary-driven regressions for the amd64 ccall rewriter.

    The synthetic tests above feed hand-built ccalls straight to the rewriter. They cannot
    exercise the part of the pipeline that actually needed fixing: the propagator folding
    cc_op/cc_dep across basic blocks so the ccall is even recognizable at rewrite time. When a
    cell is unhandled the rewriter returns None, the callee survives as an undeclared `_ccall`,
    and it reaches the C output. Each function below decompiled to a stray `_ccall(...)` before
    these commits and is clean after; the assertion is simply that no `_ccall(` remains.

    The binaries are real gcc-13.3.0 -O2 objects (stripped) copied into the angr binaries repo.
    A whole-binary CFGFast is required -- region/scoped CFGs do not reproduce these cross-block
    ccall folds. Every target was confirmed stable across 3 repeated decompiles.
    """

    def _assert_no_ccall(self, bin_name, addrs):
        bin_path = os.path.join(test_location, "x86_64", bin_name)
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        for addr in addrs:
            func = cfg.functions.get_by_addr(addr)
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None, f"no codegen for {addr:#x}"
            assert "_ccall(" not in dec.codegen.text, f"{addr:#x}: stray _ccall in decompilation"

    def test_file_ccalls_cleared(self):
        # gcc-13.3.0 -O2 `file`. These carry CondBE/CondNB over SUB (unsigned <= / >=) folds;
        # sub_409150 recovers the `v <= 0x200` selector of file_pstring_length_size.
        self._assert_no_ccall(
            "file_gcc13.3.0_O2",
            [0x409150, 0x40C360, 0x4134D0, 0x413630, 0x418BD0, 0x41DD00],
        )

    def test_gzip_ccall_cleared(self):
        # gcc-13.3.0 -O2 `gzip`. sub_409b60 had two ccalls; clearing them flips the function to
        # fully compilable C.
        self._assert_no_ccall("gzip_gcc13.3.0_O2", [0x409B60])


class TestLiveInFlagsRewriting(unittest.TestCase):
    """A flags thunk whose cc_op/cc_dep1/cc_dep2/cc_ndep are all live-in vvars becomes a __readeflags() test."""

    _THUNK = ("cc_op", "cc_dep1", "cc_dep2", "cc_ndep")

    @staticmethod
    def _eval(expr, flags: int) -> int:
        if isinstance(expr, Expr.Const):
            return expr.value_int
        if isinstance(expr, Expr.Call):
            assert expr.target == "__readeflags" and not expr.args
            return _mask(flags, expr.bits)
        if isinstance(expr, Expr.Convert):
            return _mask(TestLiveInFlagsRewriting._eval(expr.operand, flags), expr.to_bits)
        assert isinstance(expr, Expr.BinaryOp), expr
        a, b = (TestLiveInFlagsRewriting._eval(op, flags) for op in expr.operands)
        return {
            BinaryOpKind.And: lambda: a & b,
            BinaryOpKind.Xor: lambda: a ^ b,
            BinaryOpKind.Shr: lambda: a >> b,
            BinaryOpKind.CmpEQ: lambda: int(a == b),
            BinaryOpKind.CmpNE: lambda: int(a != b),
            BinaryOpKind.LogicalAnd: lambda: int(bool(a) and bool(b)),
            BinaryOpKind.LogicalOr: lambda: int(bool(a) or bool(b)),
        }[expr.op]()

    def _rewrite(self, arch: str, callee: str, leading: tuple, livein: set[int]):
        from angr.analyses.decompiler.ccall_rewriters import CCALL_REWRITERS

        proj = angr.load_shellcode(b"\x90", arch=arch)
        bits = proj.arch.bits
        thunk = tuple(
            Expr.VirtualVariable(
                10 + i, 100 + i, bits, Expr.VirtualVariableCategory.REGISTER, oident=proj.arch.registers[name][0]
            )
            for i, name in enumerate(self._THUNK)
        )
        ccall = Expr.VEXCCallExpression(0, callee, (*leading, *thunk), bits)
        return CCALL_REWRITERS[arch](ccall, proj, Manager(), livein_vvar_ids=livein).result

    def test_conditions_match_oracle(self):
        all_flags = [
            sum(bit for i, bit in enumerate((0x1, 0x4, 0x10, 0x40, 0x80, 0x800)) if combo >> i & 1)
            for combo in range(64)
        ]
        arches: tuple[tuple[Platform, str], ...] = (("AMD64", "amd64g_"), ("X86", "x86g_"))
        for arch, prefix in arches:
            bits = 64 if arch == "AMD64" else 32
            copy = cast("dict[str, int]", data[arch]["OpTypes"])["G_CC_OP_COPY"]
            for cond in range(16):
                r = self._rewrite(
                    arch, f"{prefix}calculate_condition", (Expr.Const(0, cond, bits),), {100, 101, 102, 103}
                )
                assert r is not None and r.bits == bits, (arch, cond)
                for flags in all_flags:
                    want = pc_calculate_condition(
                        None,
                        claripy.BVV(cond, bits),
                        claripy.BVV(copy, bits),
                        claripy.BVV(flags, bits),
                        claripy.BVV(0, bits),
                        claripy.BVV(0, bits),
                        platform=arch,
                    ).concrete_value
                    # junk outside the six condition flags must not matter
                    assert self._eval(r, flags | 0x202) == want, (arch, cond, hex(flags))

    def test_flags_all_and_c(self):
        for arch, all_name, c_name in (
            ("AMD64", "amd64g_calculate_rflags_all", "amd64g_calculate_rflags_c"),
            ("X86", "x86g_calculate_eflags_all", "x86g_calculate_eflags_c"),
        ):
            r_all = self._rewrite(arch, all_name, (), {100, 101, 102, 103})
            r_c = self._rewrite(arch, c_name, (), {100, 101, 102, 103})
            assert r_all is not None and r_c is not None
            assert self._eval(r_all, 0xFFF) == 0x8D5 and self._eval(r_c, 0x41) == 1 and self._eval(r_c, 0x40) == 0

    def test_partially_defined_thunk_is_kept(self):
        # cc_ndep has a definition in the function
        r = self._rewrite("AMD64", "amd64g_calculate_condition", (Expr.Const(0, 4, 64),), {100, 101, 102})
        assert r is None


#
# adc / sbb thunks: the carry-out (calculate_eflags_c / calculate_rflags_c) and the B/Z/S conditions.
#

_ADC_SBB_ARCHES: dict[Platform, tuple[str, int, dict[str, int]]] = {
    # arch: (rewriter, ccall prefix, thunk word width, (op name -> width))
    "X86": ("x86g_", 32, {"ADCB": 8, "ADCW": 16, "ADCL": 32, "SBBB": 8, "SBBW": 16, "SBBL": 32}),
    "AMD64": (
        "amd64g_",
        64,
        {f"{k}{w}": b for k in ("ADC", "SBB") for w, b in (("B", 8), ("W", 16), ("L", 32), ("Q", 64))},
    ),
}


def _adc_sbb_rewriter(arch: str):
    from angr.analyses.decompiler.ccall_rewriters.x86_ccalls import X86CCallRewriter

    return X86CCallRewriter if arch == "X86" else AMD64CCallRewriter


def _vex_adc_sbb_carry(is_adc: bool, nbits: int, arg_l: int, arg_r: int, old_c: int) -> int:
    """libVEX ACTIONS_ADC / ACTIONS_SBB carry."""
    arg_l, arg_r = _mask(arg_l, nbits), _mask(arg_r, nbits)
    if is_adc:
        res = _mask(arg_l + arg_r + old_c, nbits)
        return int(res <= arg_l) if old_c else int(res < arg_l)
    return int(arg_l <= arg_r) if old_c else int(arg_l < arg_r)


def _adc_sbb_cases(nbits: int):
    rng = random.Random(nbits)
    top = (1 << nbits) - 1
    edge = [0, 1, top, top - 1, 1 << (nbits - 1), (1 << (nbits - 1)) - 1]
    triples = [(a, b, c) for a in edge for b in edge for c in (0, 1)]
    triples += [(rng.getrandbits(nbits), rng.getrandbits(nbits), rng.getrandbits(1)) for _ in range(200)]
    # adc x, 0 / sbb x, 0 chains
    triples += [(a, 0, c) for a in edge for c in (0, 1)]
    return triples


def _adc_sbb_thunk(arch: Platform, op_name: str, arg_l: int, arg_r: int, old_c: int, word: int):
    """The thunk the lifter stores: DEP1 = argL, DEP2 = argR ^ oldC, NDEP = oldC."""
    ops = cast("dict[str, int]", data[arch]["OpTypes"])
    return (
        Expr.Const(0, ops[f"G_CC_OP_{op_name}"], word),
        Expr.Const(1, arg_l, word),
        Expr.Const(2, arg_r ^ old_c, word),
        Expr.Const(3, old_c, word),
    )


class TestAdcSbbCarryRewriting(unittest.TestCase):
    """calculate_eflags_c / calculate_rflags_c over ADC/SBB thunks, differential-tested against libVEX's formula and
    ccall.py."""

    def test_carry_matches_libvex(self):
        for arch, (prefix, word, ops) in _ADC_SBB_ARCHES.items():
            proj = angr.load_shellcode(b"\x90", arch=arch)
            rewriter = _adc_sbb_rewriter(arch)
            callee = f"{prefix}calculate_{'e' if arch == 'X86' else 'r'}flags_c"
            for op_name, nbits in ops.items():
                is_adc = op_name.startswith("ADC")
                for arg_l, arg_r, old_c in _adc_sbb_cases(nbits):
                    thunk = _adc_sbb_thunk(arch, op_name, arg_l, arg_r, old_c, word)
                    ccall = Expr.VEXCCallExpression(idx=0, callee=callee, operands=thunk, bits=word)
                    result = rewriter(ccall, proj, Manager()).result
                    assert result is not None, (arch, op_name)
                    assert result.bits == word
                    got, _ = _eval(result)
                    want = _vex_adc_sbb_carry(is_adc, nbits, arg_l, arg_r, old_c)
                    assert got == want, (arch, op_name, hex(arg_l), hex(arg_r), old_c, got, want)
                    oracle = pc_calculate_rdata_c(
                        None, *(claripy.BVV(o.value_int, word) for o in thunk), platform=arch
                    ).concrete_value
                    assert got == oracle, (arch, op_name, hex(arg_l), hex(arg_r), old_c, got, oracle)

    def test_adc_with_zero_is_a_single_compare(self):
        # adc x, 0: DEP2 == NDEP (0 ^ oldC) -> (x + oldC) <u x
        ops = cast("dict[str, int]", data["X86"]["OpTypes"])
        old_c = Expr.Convert(
            5,
            1,
            32,
            False,
            Expr.BinaryOp(4, Expr.BinaryOpKind.CmpLT, (Expr.Register(1, 8, 32), Expr.Const(6, 7, 32)), False, bits=1),
        )
        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="x86g_calculate_eflags_c",
            operands=(Expr.Const(0, ops["G_CC_OP_ADCL"], 32), Expr.Register(1, 16, 32), old_c, old_c),
            bits=32,
        )
        proj = angr.load_shellcode(b"\x90", arch="X86")
        r = _unwrap_convert(_adc_sbb_rewriter("X86")(ccall, proj, Manager()).result)
        assert isinstance(r, Expr.BinaryOp) and r.op == BinaryOpKind.CmpLT and r.signed is False
        add, x = r.operands
        assert isinstance(add, Expr.BinaryOp) and add.op == BinaryOpKind.Add and add.operands[0].likes(x)
        assert add.operands[1].likes(old_c)

    def test_sbb_with_zero_is_oldc_and_zero_test(self):
        # sbb x, 0: borrow iff oldC && x == 0; the 1-bit carry is unwrapped from its zero extension
        ops = cast("dict[str, int]", data["AMD64"]["OpTypes"])
        cmp = Expr.BinaryOp(4, Expr.BinaryOpKind.CmpLT, (Expr.Register(1, 8, 64), Expr.Const(6, 7, 64)), False, bits=1)
        old_c = Expr.Convert(5, 1, 64, False, cmp)
        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="amd64g_calculate_rflags_c",
            operands=(Expr.Const(0, ops["G_CC_OP_SBBQ"], 64), Expr.Register(1, 16, 64), old_c, old_c),
            bits=64,
        )
        r = _unwrap_convert(_rewrite(ccall))
        assert isinstance(r, Expr.BinaryOp) and r.op == BinaryOpKind.LogicalAnd
        assert r.operands[0].likes(cmp)
        eq = r.operands[1]
        assert isinstance(eq, Expr.BinaryOp) and eq.op == BinaryOpKind.CmpEQ and eq.operands[1].value_int == 0

    def test_argr_recovered_from_xor(self):
        # 16-bit adc r, m: DEP2 = widen(argR ^ narrow(oldC)); argR must be peeled out of the xor
        ops = cast("dict[str, int]", data["X86"]["OpTypes"])
        old_c = Expr.Convert(
            5,
            1,
            32,
            False,
            Expr.BinaryOp(4, Expr.BinaryOpKind.CmpLT, (Expr.Register(1, 8, 32), Expr.Const(6, 7, 32)), False, bits=1),
        )
        arg_r = Expr.Register(7, 24, 16)
        dep_2 = Expr.Convert(
            9,
            16,
            32,
            False,
            Expr.BinaryOp(8, Expr.BinaryOpKind.Xor, (arg_r, Expr.Convert(10, 32, 16, False, old_c)), False, bits=16),
        )
        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="x86g_calculate_eflags_c",
            operands=(Expr.Const(0, ops["G_CC_OP_ADCW"], 32), Expr.Register(1, 16, 32), dep_2, old_c),
            bits=32,
        )
        proj = angr.load_shellcode(b"\x90", arch="X86")
        r = _unwrap_convert(_adc_sbb_rewriter("X86")(ccall, proj, Manager()).result)
        assert isinstance(r, Expr.BinaryOp) and r.op == BinaryOpKind.LogicalOr
        first = r.operands[0]
        assert isinstance(first, Expr.BinaryOp) and first.op == BinaryOpKind.CmpLT
        partial = first.operands[0]
        assert isinstance(partial, Expr.BinaryOp) and partial.op == BinaryOpKind.Add and partial.bits == 16
        assert partial.operands[1].likes(arg_r)

    def test_conditions_match_oracle(self):
        conds = ("CondB", "CondNB", "CondZ", "CondNZ", "CondS", "CondNS")
        for arch, (prefix, word, ops) in _ADC_SBB_ARCHES.items():
            proj = angr.load_shellcode(b"\x90", arch=arch)
            rewriter = _adc_sbb_rewriter(arch)
            cond_types = cast("dict[str, int]", data[arch]["CondTypes"])
            for op_name, nbits in ops.items():
                for cond in conds:
                    for arg_l, arg_r, old_c in _adc_sbb_cases(nbits)[::3]:
                        thunk = _adc_sbb_thunk(arch, op_name, arg_l, arg_r, old_c, word)
                        ccall = Expr.VEXCCallExpression(
                            idx=0,
                            callee=f"{prefix}calculate_condition",
                            operands=(Expr.Const(0, cond_types[cond], word), *thunk),
                            bits=word,
                        )
                        result = rewriter(ccall, proj, Manager()).result
                        assert result is not None, (arch, op_name, cond)
                        assert result.bits == word
                        got, _ = _eval(result)
                        want = pc_calculate_condition(
                            None,
                            claripy.BVV(cond_types[cond], word),
                            *(claripy.BVV(o.value_int, word) for o in thunk),
                            platform=arch,
                        ).concrete_value
                        assert got == want, (arch, op_name, cond, hex(arg_l), hex(arg_r), old_c, got, want)

    def test_other_conditions_are_not_rewritten(self):
        ops = cast("dict[str, int]", data["AMD64"]["OpTypes"])
        for cond in ("CondO", "CondL", "CondLE", "CondBE", "CondP"):
            ccall = _make_ccall(AMD64_CondTypes[cond], ops["G_CC_OP_ADCQ"])
            assert _rewrite(ccall) is None, cond


#
# The rewriter of `amd64g_calculate_rflags_all` rebuilds the whole packed flags word. The tests below use an SMT
# query over symbolic cc_dep1, cc_dep2 and cc_ndep to prove that the rewritten expression equals ccall.py.
#

_RFLAGS_ALL_SUPPORTED = ["G_CC_OP_COPY"] + [
    f"G_CC_OP_{family}{suffix}" for family in ("ADD", "SUB", "LOGIC", "INC", "DEC") for suffix in ("B", "W", "L", "Q")
]


def _make_rflags_all_ccall(op, dep1=None, dep2=None, ndep=None):
    return Expr.VEXCCallExpression(
        idx=0,
        callee="amd64g_calculate_rflags_all",
        operands=(
            Expr.Const(0, op, 64),
            dep1 if dep1 is not None else Expr.Register(1, 16, 64),
            dep2 if dep2 is not None else Expr.Register(2, 24, 64),
            ndep if ndep is not None else Expr.Register(3, 32, 64),
        ),
        bits=64,
    )


def _to_claripy(expr):
    """Translate a rewritten AIL expression into claripy. Registers 16, 24 and 32 become dep1, dep2 and ndep."""
    if isinstance(expr, Expr.Const):
        return claripy.BVV(expr.value_int, expr.bits)
    if isinstance(expr, Expr.Register):
        return claripy.BVS({16: "dep1", 24: "dep2", 32: "ndep"}[expr.reg_offset], expr.bits, explicit_name=True)
    if isinstance(expr, Expr.Convert):
        v = _to_claripy(expr.operand)
        if expr.to_bits == expr.from_bits:
            return v
        if expr.to_bits < expr.from_bits:
            return v[expr.to_bits - 1 : 0]
        extend = v.sign_extend if expr.is_signed else v.zero_extend
        return extend(expr.to_bits - expr.from_bits)
    if isinstance(expr, Expr.UnaryOp):
        v = _to_claripy(expr.operand)
        return {UnaryOpKind.BitwiseNeg: lambda: ~v, UnaryOpKind.Neg: lambda: -v}[expr.op]()
    if isinstance(expr, Expr.BinaryOp):
        a, b = _to_claripy(expr.operands[0]), _to_claripy(expr.operands[1])
        if expr.op in (BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar):
            b = b.zero_extend(a.size() - b.size()) if b.size() < a.size() else b[a.size() - 1 : 0]
            return {
                BinaryOpKind.Shl: lambda: a << b,
                BinaryOpKind.Shr: lambda: claripy.LShR(a, b),
                BinaryOpKind.Sar: lambda: a >> b,
            }[expr.op]()
        assert a.size() == b.size(), f"{expr.op}: {a.size()} != {b.size()}"
        arith = {
            BinaryOpKind.Add: lambda: a + b,
            BinaryOpKind.Sub: lambda: a - b,
            BinaryOpKind.And: lambda: a & b,
            BinaryOpKind.Or: lambda: a | b,
            BinaryOpKind.Xor: lambda: a ^ b,
        }
        if expr.op in arith:
            return arith[expr.op]()
        # claripy comparison operators are unsigned, so we use the S* helpers for signed ones
        cmps = {
            BinaryOpKind.CmpEQ: lambda: a == b,
            BinaryOpKind.CmpNE: lambda: a != b,
            BinaryOpKind.CmpLT: lambda: claripy.SLT(a, b) if expr.signed else claripy.ULT(a, b),
            BinaryOpKind.CmpLE: lambda: claripy.SLE(a, b) if expr.signed else claripy.ULE(a, b),
            BinaryOpKind.CmpGT: lambda: claripy.SGT(a, b) if expr.signed else claripy.UGT(a, b),
            BinaryOpKind.CmpGE: lambda: claripy.SGE(a, b) if expr.signed else claripy.UGE(a, b),
        }
        return claripy.If(cmps[expr.op](), claripy.BVV(1, 1), claripy.BVV(0, 1))
    raise NotImplementedError(type(expr))


class TestAMD64RFlagsAll(unittest.TestCase):
    """
    `amd64g_calculate_rflags_all` returns the packed rflags word. The bits of C, P, A, Z, S, O are 0, 2, 4, 6, 7, 11.
    The rewriter only rebuilds the packed rflags word under VM deobfuscation.
    """

    def test_every_supported_op_is_provably_equivalent(self):
        for name in _RFLAGS_ALL_SUPPORTED:
            op = AMD64_OpTypes[name]
            result = _rewrite_vm(_make_rflags_all_ccall(op))
            assert result is not None, f"{name}: not rewritten"
            assert result.bits == 64, name

            got = _to_claripy(result)
            want = pc_calculate_rdata_all(
                None,
                claripy.BVV(op, 64),
                claripy.BVS("dep1", 64, explicit_name=True),
                claripy.BVS("dep2", 64, explicit_name=True),
                claripy.BVS("ndep", 64, explicit_name=True),
                platform="AMD64",
            )
            solver = claripy.Solver()
            solver.add(got != want)
            assert not solver.satisfiable(), f"{name}: rewritten flags word differs from ccall.py"

    def test_copy_masks_the_modelled_flag_bits(self):
        result = _rewrite_vm(_make_rflags_all_ccall(AMD64_OpTypes["G_CC_OP_COPY"]))
        assert isinstance(result, Expr.BinaryOp) and result.op == BinaryOpKind.And
        assert result.operands[1].value_int == 0x8D5  # O | S | Z | A | P | C

    def test_logic_clears_carry_adjust_and_overflow(self):
        # and, or and xor only leave PF, ZF and SF, so the flags word is a disjunction of 3 terms
        result = _rewrite_vm(_make_rflags_all_ccall(AMD64_OpTypes["G_CC_OP_LOGICQ"]))
        terms = []
        stack = [result]
        while stack:
            item = stack.pop()
            if isinstance(item, Expr.BinaryOp) and item.op == BinaryOpKind.Or:
                stack.extend(item.operands)
            else:
                terms.append(item)
        assert len(terms) == 3

    def test_rewrite_stays_pure(self):
        # the rewritten flags word must not contain a call, so that dead flag computations can be removed
        for name in _RFLAGS_ALL_SUPPORTED:
            result = _rewrite_vm(_make_rflags_all_ccall(AMD64_OpTypes[name]))
            stack = [result]
            while stack:
                item = stack.pop()
                assert not isinstance(item, (Expr.Call, Expr.DirtyExpression)), name
                stack.extend(getattr(item, "operands", None) or ())

    def test_unsupported_ops_are_left_alone(self):
        # The rewriter does not model rotates, ADC, SBB, the multiplies and the BMI ops.
        # Shifts are modelled, and test_ccall_flags_word.py tests them.
        for name in (
            "G_CC_OP_ROLQ",
            "G_CC_OP_RORQ",
            "G_CC_OP_ADCQ",
            "G_CC_OP_SBBQ",
            "G_CC_OP_UMULQ",
            "G_CC_OP_SMULQ",
        ):
            assert _rewrite_vm(_make_rflags_all_ccall(AMD64_OpTypes[name])) is None, name

    def test_symbolic_cc_op_is_left_alone(self):
        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="amd64g_calculate_rflags_all",
            operands=(
                Expr.Register(0, 0, 64),
                Expr.Register(1, 16, 64),
                Expr.Register(2, 24, 64),
                Expr.Register(3, 32, 64),
            ),
            bits=64,
        )
        assert _rewrite_vm(ccall) is None

    def test_stock_runs_keep_the_ccall(self):
        for name in _RFLAGS_ALL_SUPPORTED:
            assert _rewrite(_make_rflags_all_ccall(AMD64_OpTypes[name])) is None, name


X86_CondTypes = cast("dict[str, int]", data["X86"]["CondTypes"])
X86_OpTypes = cast("dict[str, int]", data["X86"]["OpTypes"])
_X86_PROJECT = angr.load_shellcode(b"\x90", arch="X86")


class TestX86CCallRewriterCondZShr(unittest.TestCase):
    """Tests of CondZ after SHR. ZF reflects the shifted result, which VEX stores in dep_1."""

    @staticmethod
    def _rewrite_x86(op, dep1, dep2, cond="CondZ"):
        from angr.analyses.decompiler.ccall_rewriters.x86_ccalls import X86CCallRewriter

        ccall = Expr.VEXCCallExpression(
            idx=0,
            callee="x86g_calculate_condition",
            operands=(Expr.Const(0, X86_CondTypes[cond], 32), op, dep1, dep2, Expr.Const(0, 0, 32)),
            bits=32,
        )
        return X86CCallRewriter(ccall, _X86_PROJECT, Manager()).result

    def test_condz_shr_matches_oracle(self):
        for op_name, nbits in (("G_CC_OP_SHRB", 8), ("G_CC_OP_SHRW", 16), ("G_CC_OP_SHRL", 32)):
            op = X86_OpTypes[op_name]
            values = list(range(256)) if nbits == 8 else [0, 1, 2, 0x80, 0xFF, 1 << (nbits - 1), (1 << nbits) - 1]
            # the rewriter must ignore bits above the op width like x86g_calculate_condition
            values += [v | (0x100 << (nbits - 8)) for v in (0, 1)] if nbits < 32 else []
            for dep1 in values:
                result = self._rewrite_x86(Expr.Const(0, op, 32), Expr.Const(1, dep1, 32), Expr.Const(2, 0x1234, 32))
                assert result is not None, op_name
                want = pc_calculate_condition(
                    None,
                    claripy.BVV(X86_CondTypes["CondZ"], 32),
                    claripy.BVV(op, 32),
                    claripy.BVV(dep1, 32),
                    claripy.BVV(0x1234, 32),
                    claripy.BVV(0, 32),
                    platform="X86",
                ).concrete_value
                assert _eval(result)[0] == want, f"{op_name} dep1={dep1:#x}"

    def test_condz_shr_compares_the_result_against_zero(self):
        op = Expr.Const(0, X86_OpTypes["G_CC_OP_SHRL"], 32)
        result = self._rewrite_x86(op, Expr.Register(1, 8, 32), Expr.Register(4, 12, 32))
        cmp = _unwrap_convert(result)
        assert isinstance(cmp, Expr.BinaryOp) and cmp.op == BinaryOpKind.CmpEQ
        assert cmp.operands[0].likes(Expr.Register(1, 8, 32))
        assert cmp.operands[1].value_int == 0
        assert result.bits == 32

    def test_shift_by_maybe_zero_is_not_rewritten(self):
        # a shift by a variable amount keeps the old cc_op when the amount is 0, so VEX selects cc_op with an ITE
        amount = Expr.Register(2, 4, 8)
        guard = Expr.BinaryOp(None, BinaryOpKind.CmpNE, [amount, Expr.Const(None, 0, 8)], False, bits=1)
        op = Expr.ITE(None, guard, Expr.Const(None, X86_OpTypes["G_CC_OP_SHRL"], 32), Expr.Register(3, 40, 32))
        assert self._rewrite_x86(op, Expr.Register(1, 8, 32), Expr.Register(4, 12, 32)) is None

    def test_shift_by_zero_keeps_old_thunk(self):
        # VEX leaves the thunk alone for `shr eax, 0; jz`, so no SHR op reaches the rewriter
        irsb = angr.load_shellcode(b"\xc1\xe8\x00\x74\x00", arch="X86").factory.block(0).vex
        ccalls = [e for e in irsb.expressions if e.tag == "Iex_CCall"]
        assert len(ccalls) == 1
        assert ccalls[0].args[1].tag != "Iex_Const"

    def test_decompile_shr_jz(self):
        # mov eax, [esp+4]; shr al, 1; jz L; mov eax, 1; ret; L: xor eax, eax; ret
        code = bytes.fromhex("8b442404d0e87406b801000000c331c0c3")
        proj = angr.load_shellcode(code, arch="X86", load_address=0x1000)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(proj.kb.functions[0x1000], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "_ccall" not in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
