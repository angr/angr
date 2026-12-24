#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import os
import re
import time
import unittest
from types import SimpleNamespace

import archinfo

import angr
from angr.ailment import BinaryOpKind, Expr, Stmt, UnaryOpKind
from angr.analyses.decompiler.optimization_passes import LoopConditionMSERewriter
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpression,
    CGoto,
    CIfBreak,
    CIfElse,
    CIndexedVariable,
    CReturn,
    CStatements,
    CStructField,
    CStructuredCodeGenerator,
    CSwitchCase,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
    MakeTypecastsImplicit,
    PointerArithmeticFixer,
    c_return_type,
    extract_terms,
    int_operand_signedness,
    qualifies_for_simple_cast,
    type_layout_key,
    type_to_c_repr_chunks,
)
from angr.calling_conventions import SimComboArg
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import (
    SimCppClass,
    SimStruct,
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeFixedSizeArray,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeShort,
    SimUnion,
    TypeRef,
    parse_cpp_file,
)
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from tests.analyses.decompiler.c_eval import c_eval, c_value
from tests.common import WORKER, bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class _RenderedExpression(CExpression):
    def __init__(self, text, ty=None, *, codegen):
        super().__init__(codegen=codegen)
        self.text = text
        self._type = ty

    @property
    def type(self):
        return self._type

    def c_repr_chunks(self, indent=0, asexpr=False):
        yield self.text, self


class TestConvertRendering(unittest.TestCase):
    """How CStructuredCodeGenerator renders Convert expressions of assorted widths."""

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        cls.codegen = proj.analyses.Decompiler(cfg.functions["main"], cfg=cfg).codegen

    def _render(self, from_bits: int, to_bits: int, value: int = 0x1234) -> str:
        conv = Expr.Convert(0, from_bits, to_bits, False, Expr.Const(0, value, from_bits))
        return self.codegen._handle(conv).c_repr()

    def test_division_reads_its_operands_with_its_own_signedness(self):
        # A register reads as an int. An unsigned division of the register needs a cast, and a signed division of the
        # register does not.
        def render(div_signed: bool, op: BinaryOpKind) -> str:
            div = Expr.BinaryOp(2, op, [Expr.Register(1, 16, 32), Expr.Const(3, 10, 32)], div_signed, bits=32)
            return MakeTypecastsImplicit().handle(self.codegen._handle(div)).c_repr()

        for op, c_op in ((BinaryOpKind.Div, "/"), (BinaryOpKind.Mod, "%")):
            assert render(True, op) == f"eax {c_op} 10"
            assert render(False, op) == f"(unsigned int)eax {c_op} 10"
        # a negative divisor is printed as a negative value at every width
        for bits, reg in ((8, "al"), (16, "ax"), (32, "eax")):
            operands = [Expr.Register(1, 16, bits), Expr.Const(3, (1 << bits) - 3, bits)]
            div = Expr.BinaryOp(2, BinaryOpKind.Div, operands, True, bits=bits)
            assert MakeTypecastsImplicit().handle(self.codegen._handle(div)).c_repr().endswith(f"{reg} / -3")

    def test_widening_multiplication_does_not_widen_its_operand(self):
        # mov rax, rdi; movabs rdx, 0x2492492492492493; mul rdx; mov rax, rdx; ret
        # This code takes the high half of a 64 x 64 product, so the argument stays 64 bits wide.
        code = bytes.fromhex("4889f848ba932449922449922448f7e24889d0c3")
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        dec = proj.analyses.Decompiler(proj.kb.functions[0x400000], cfg=cfg.model)
        text = dec.codegen.text
        assert "uint128_t a0" not in text and "__int128 a0" not in text, text
        assert dec.codegen.cfunc.functy.args[0].size == 64, text
        assert "(uint128_t)a0 * 2635249153387078803 >> 64" in text, text

    def test_division_on_the_right_of_a_multiplication_is_parenthesised(self):
        # `100 * (x / 100)` is not `100 * x / 100`
        x = Expr.Register(1, 16, 32)
        for op, c_op in ((BinaryOpKind.Div, "/"), (BinaryOpKind.Mod, "%")):
            div = Expr.BinaryOp(3, op, [x, Expr.Const(2, 100, 32)], True, bits=32)
            mul = Expr.BinaryOp(5, BinaryOpKind.Mul, [Expr.Const(4, 100, 32), div], False, bits=32)
            assert self.codegen._handle(mul).c_repr() == f"100 * (eax {c_op} 100)"
            mul = Expr.BinaryOp(5, BinaryOpKind.Mul, [div, Expr.Const(4, 100, 32)], False, bits=32)
            assert self.codegen._handle(mul).c_repr() == f"eax {c_op} 100 * 100"
        # a remainder has the same precedence as a division
        mod = Expr.BinaryOp(3, BinaryOpKind.Mod, [x, Expr.Const(2, 7, 32)], True, bits=32)
        div = Expr.BinaryOp(5, BinaryOpKind.Div, [x, mod], True, bits=32)
        assert self.codegen._handle(div).c_repr() == "eax / (eax % 7)"
        mod2 = Expr.BinaryOp(5, BinaryOpKind.Mod, [mod, x], True, bits=32)
        assert self.codegen._handle(mod2).c_repr() == "eax % 7 % eax"
        add = Expr.BinaryOp(3, BinaryOpKind.Add, [x, Expr.Const(2, 7, 32)], False, bits=32)
        mod2 = Expr.BinaryOp(5, BinaryOpKind.Mod, [add, x], True, bits=32)
        assert self.codegen._handle(mod2).c_repr() == "(eax + 7) % eax"

    def test_high_bits_of_a_product_are_computed_at_its_width(self):
        # C multiplies two ints at 32 bits, so we keep the widening cast of the multiplicand, and we widen one
        # operand of a widening multiplication.
        def render(e) -> str:
            return MakeTypecastsImplicit().handle(self.codegen._handle(e)).c_repr()

        x = Expr.Register(1, 16, 32)
        wide = Expr.Convert(2, 32, 64, True, x)
        mul = Expr.BinaryOp(4, BinaryOpKind.Mul, [wide, Expr.Const(3, 1431655766, 64)], False, bits=64)
        text = render(Expr.BinaryOp(6, BinaryOpKind.Sar, [mul, Expr.Const(5, 32, 8)], False, bits=64))
        assert text == "(long long)eax * 1431655766 >> 32", text
        # a 64-bit literal makes the multiplication 64 bits wide
        wide = Expr.Convert(2, 32, 64, False, x)
        mul = Expr.BinaryOp(4, BinaryOpKind.Mul, [wide, Expr.Const(3, 2863311531, 64)], False, bits=64)
        text = render(Expr.BinaryOp(6, BinaryOpKind.Shr, [mul, Expr.Const(5, 33, 8)], False, bits=64))
        assert text.endswith("eax * 2863311531 >> 33"), text
        # `mul ecx` computes the unsigned 32 x 32 -> 64 product
        mull = Expr.BinaryOp(4, BinaryOpKind.Mull, [x, Expr.Const(3, 613566757, 32)], False, bits=64)
        text = render(Expr.BinaryOp(6, BinaryOpKind.Shr, [mull, Expr.Const(5, 32, 8)], False, bits=64))
        assert text == "(unsigned long long)(unsigned int)eax * 613566757 >> 32", text
        mull = Expr.BinaryOp(4, BinaryOpKind.Mull, [x, Expr.Const(3, 1431655766, 32)], True, bits=64)
        text = render(Expr.BinaryOp(6, BinaryOpKind.Sar, [mull, Expr.Const(5, 32, 8)], True, bits=64))
        assert text == "(long long)eax * 1431655766 >> 32", text
        # the low half of a widening product needs no widening cast
        mull = Expr.BinaryOp(4, BinaryOpKind.Mull, [x, Expr.Const(3, 24, 32)], True, bits=64)
        text = render(Expr.Convert(5, 64, 32, False, mull))
        assert "long long" not in text and "eax * 24" in text, text
        # a logical shift of a signed product shifts the product as an unsigned value
        wide = Expr.Convert(2, 32, 64, True, x)
        mul = Expr.BinaryOp(4, BinaryOpKind.Mul, [wide, Expr.Const(3, 1431655766, 64)], False, bits=64)
        text = render(Expr.BinaryOp(6, BinaryOpKind.Shr, [mul, Expr.Const(5, 63, 8)], False, bits=64))
        assert text == "(unsigned long long)((long long)eax * 1431655766) >> 63", text

    def test_truncation_to_unrepresentable_width_is_masked(self):
        # No C type is 5, 3 or 1 bits wide. A cast would round up to the next real type and keep
        # bits the conversion discards, so these have to be spelled as a mask instead.
        assert self._render(32, 5) == "0x1234 & 31"
        assert self._render(32, 3) == "0x1234 & 7"
        assert self._render(32, 1) == "0x1234 & 1"

    def test_truncation_to_representable_width_is_a_cast(self):
        assert self._render(32, 8) == "(unsigned char)4660"
        assert self._render(32, 16) == "(unsigned short)4660"

    def test_widening_is_always_a_cast(self):
        # Rounding up only loses information when truncating, so widening keeps casting even to a
        # width no C type has.
        assert self._render(1, 5, value=1) == "(unsigned char)1"
        assert self._render(8, 12, value=3) == "(unsigned short)3"
        assert self._render(32, 64, value=3) == "(unsigned long long)3"

    def test_sign_fixing_cast_under_a_widening_stays(self):
        # `(long long)(char)x` sign-extends an unsigned char `x`, and dropping `(char)` would zero-extend `x`
        arch = self.codegen.project.arch
        x = CVariable(
            SimRegisterVariable(16, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        inner = CTypeCast(None, SimTypeChar(signed=True).with_arch(arch), x, codegen=self.codegen)
        outer = CTypeCast(None, SimTypeLongLong(signed=True).with_arch(arch), inner, codegen=self.codegen)
        out = MakeTypecastsImplicit().handle(outer)
        # the widening cast may be implicit, but we keep the `(char)` cast that makes the widening sign-extend
        sign_cast = out.expr if isinstance(out, CTypeCast) and isinstance(out.expr, CTypeCast) else out
        assert isinstance(sign_cast, CTypeCast) and sign_cast.dst_type.signed and sign_cast.expr is x

    def test_sign_fixing_cast_under_an_implicit_widening_stays(self):
        # `x` is an unsigned char in `int v = (int)(char)x`, so we keep `(char)` when the assignment widens implicitly
        arch = self.codegen.project.arch
        x = CVariable(
            SimRegisterVariable(16, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        v = CVariable(
            SimRegisterVariable(24, 4), variable_type=SimTypeInt(signed=True).with_arch(arch), codegen=self.codegen
        )

        def widened():
            inner = CTypeCast(None, SimTypeChar(signed=True).with_arch(arch), x, codegen=self.codegen)
            return CTypeCast(None, SimTypeInt(signed=True).with_arch(arch), inner, codegen=self.codegen)

        assign = MakeTypecastsImplicit().handle(CAssignment(v, widened(), codegen=self.codegen))
        assert isinstance(assign.rhs, CTypeCast) and assign.rhs.dst_type.signed and assign.rhs.expr is x
        # a returned value is converted in the same way
        saved = self.codegen._func.prototype
        try:
            self.codegen._func.prototype = SimTypeFunction([], SimTypeInt(signed=True)).with_arch(arch)
            ret = MakeTypecastsImplicit().handle(CReturn(widened(), codegen=self.codegen))
        finally:
            self.codegen._func.prototype = saved
        assert isinstance(ret.retval, CTypeCast) and ret.retval.dst_type.signed and ret.retval.expr is x

    def test_sign_fixing_cast_on_a_promoted_operand_stays(self):
        # `g` is an unsigned char in `(char)g + 100`, and the int addition extends `g` with the signedness of the cast
        arch = self.codegen.project.arch
        g = CVariable(
            SimRegisterVariable(40, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        schar = SimTypeChar(signed=True).with_arch(arch)
        hundred = CConstant(100, SimTypeInt().with_arch(arch), codegen=self.codegen)
        add = CBinaryOp("Add", CTypeCast(g.type, schar, g, codegen=self.codegen), hundred, codegen=self.codegen)
        add = MakeTypecastsImplicit().handle(add)
        assert isinstance(add.lhs, CTypeCast) and add.lhs.dst_type.signed and add.lhs.expr is g
        # an equality with a constant that both signednesses can hold does not depend on the signedness
        eq = CBinaryOp("CmpEQ", CTypeCast(g.type, schar, g, codegen=self.codegen), hundred, codegen=self.codegen)
        assert MakeTypecastsImplicit().handle(eq).lhs is g
        # an index and a negation also promote their operands
        arr = CVariable(
            SimRegisterVariable(16, 8), variable_type=SimTypePointer(SimTypeInt()).with_arch(arch), codegen=self.codegen
        )
        elem = CIndexedVariable(arr, CTypeCast(g.type, schar, g, codegen=self.codegen), codegen=self.codegen)
        assert isinstance(MakeTypecastsImplicit().handle(elem).index, CTypeCast)
        neg = CUnaryOp("Neg", CTypeCast(g.type, schar, g, codegen=self.codegen), codegen=self.codegen)
        neg = MakeTypecastsImplicit().handle(neg)
        # we cast the 8-bit negation to 8 bits because nothing says that only its low bits are used
        assert isinstance(neg, CTypeCast) and isinstance(neg.expr.operand, CTypeCast)

    def test_widening_cast_stays_where_c_would_compute_narrower(self):
        arch = self.codegen.project.arch
        int_ty, ll_ty = SimTypeInt().with_arch(arch), SimTypeLongLong().with_arch(arch)

        def var(reg, ty):
            return CVariable(SimRegisterVariable(reg, ty.size // 8), variable_type=ty, codegen=self.codegen)

        def wide(e):
            return CTypeCast(e.type, ll_ty, e, codegen=self.codegen)

        a, b, c64 = var(16, int_ty), var(24, int_ty), var(32, ll_ty)
        eight = CConstant(8, ll_ty, codegen=self.codegen)
        # `a * b` is an int multiplication, so one operand keeps the cast that makes the multiplication 64-bit
        mul = MakeTypecastsImplicit().handle(CBinaryOp("Mul", wide(a), wide(b), codegen=self.codegen))
        assert [isinstance(o, CTypeCast) for o in (mul.lhs, mul.rhs)].count(True) == 1
        # the literal 8 is an int in C, regardless of the type that the code generator gives the literal
        mul = MakeTypecastsImplicit().handle(CBinaryOp("Mul", wide(a), eight, codegen=self.codegen))
        assert isinstance(mul.lhs, CTypeCast) and mul.lhs.expr is a
        # a 64-bit operand makes the operation 64-bit, so the cast is implicit
        add = MakeTypecastsImplicit().handle(CBinaryOp("Add", wide(a), c64, codegen=self.codegen))
        assert add.lhs is a
        # the result is truncated to 32 bits, and its low bits do not depend on the width of the multiplication
        cut = CTypeCast(ll_ty, int_ty, CBinaryOp("Mul", wide(a), wide(b), codegen=self.codegen), codegen=self.codegen)
        stmt = MakeTypecastsImplicit().handle(CAssignment(var(40, int_ty), cut, codegen=self.codegen))
        assert stmt.rhs.lhs is a and stmt.rhs.rhs is b
        # `-(long long)a` is not `-a`, unless the result is truncated to 32 bits
        neg = CUnaryOp("Neg", wide(a), codegen=self.codegen)
        stmt = MakeTypecastsImplicit().handle(CAssignment(c64, neg, codegen=self.codegen))
        assert isinstance(stmt.rhs.operand, CTypeCast)
        neg = CTypeCast(ll_ty, int_ty, CUnaryOp("Neg", wide(a), codegen=self.codegen), codegen=self.codegen)
        stmt = MakeTypecastsImplicit().handle(CAssignment(var(40, int_ty), neg, codegen=self.codegen))
        assert stmt.rhs.operand is a
        # Two ints that are extended in the same way compare and divide the same at either width.
        # An unsigned 64-bit division of a sign-extended int is not an int division.
        cmp = MakeTypecastsImplicit().handle(CBinaryOp("CmpLT", wide(a), wide(b), codegen=self.codegen))
        assert cmp.lhs is a and cmp.rhs is b
        zero = CConstant(0, ll_ty, codegen=self.codegen)
        assert MakeTypecastsImplicit().handle(CBinaryOp("CmpEQ", wide(a), zero, codegen=self.codegen)).lhs is a
        three = CConstant(3, ll_ty, codegen=self.codegen)
        div = MakeTypecastsImplicit().handle(CBinaryOp("Div", wide(a), three, codegen=self.codegen))
        assert div.lhs is a
        ull_ty = SimTypeLongLong(signed=False).with_arch(arch)
        udiv = CBinaryOp("Div", CTypeCast(int_ty, ull_ty, a, codegen=self.codegen), three, codegen=self.codegen)
        udiv = MakeTypecastsImplicit().handle(udiv)
        assert isinstance(udiv.lhs, CTypeCast) and udiv.lhs.expr is a

    def test_declaration_covers_every_occurrence(self):
        # A 1-byte variable and a 4-byte variable are unified at one stack slot. The declaration uses the 4-byte
        # type, and the 1-byte occurrence uses the low part.
        arch = self.codegen.project.arch
        cfunc = self.codegen.cfunc
        char_ty, uint_ty = SimTypeChar(signed=False).with_arch(arch), SimTypeInt(signed=False).with_arch(arch)
        var = SimRegisterVariable(80, 4)
        narrow = CVariable(
            SimRegisterVariable(80, 1), unified_variable=var, variable_type=char_ty, codegen=self.codegen
        )
        wide = CVariable(var, unified_variable=var, variable_type=uint_ty, codegen=self.codegen)
        x = CVariable(SimRegisterVariable(88, 4), variable_type=uint_ty, codegen=self.codegen)
        cfunc.unified_local_vars[var] = [(narrow, char_ty), (wide, uint_ty)]
        try:
            assert cfunc.sorted_local_types(var)[0] is uint_ty
            read = MakeTypecastsImplicit().handle(CAssignment(x, narrow, codegen=self.codegen)).rhs
            assert isinstance(read, CTypeCast) and read.dst_type.size == 8 and read.expr is narrow
            # several statements can share an occurrence, and the occurrence reads the low part every time
            read = MakeTypecastsImplicit().handle(CAssignment(x, narrow, codegen=self.codegen)).rhs
            assert isinstance(read, CTypeCast) and read.dst_type.size == 8 and read.expr is narrow
            ten = CConstant(10, char_ty, codegen=self.codegen)
            walker = MakeTypecastsImplicit()
            cmp = walker.handle(CBinaryOp("CmpNE", narrow, ten, codegen=self.codegen))
            assert isinstance(cmp.lhs, CTypeCast) and cmp.lhs.dst_type.size == 8
            # several statements can share an expression, and the expression still reads the low part the second time
            cmp = walker.handle(cmp)
            assert isinstance(cmp.lhs, CTypeCast) and cmp.lhs.dst_type.size == 8
            store = MakeTypecastsImplicit().handle(CAssignment(narrow, x, codegen=self.codegen)).lhs
            assert isinstance(store, CUnaryOp) and store.op == "Dereference" and store.type.size == 8
            # indexing from the address of the occurrence steps by the width of the accessed element
            one = CConstant(1, SimTypeInt().with_arch(arch), codegen=self.codegen)
            short_ty = SimTypeShort(signed=False).with_arch(arch)
            elem = CIndexedVariable(
                CUnaryOp("Reference", narrow, codegen=self.codegen), one, variable_type=short_ty, codegen=self.codegen
            )
            base = MakeTypecastsImplicit().handle(elem).variable
            assert isinstance(base, CTypeCast) and base.dst_type.pts_to.size == 16
            elem = CIndexedVariable(
                CUnaryOp("Reference", wide, codegen=self.codegen), one, variable_type=uint_ty, codegen=self.codegen
            )
            assert isinstance(MakeTypecastsImplicit().handle(elem).variable, CUnaryOp)
            # a 4-byte variable that type inference types as a char is not a low part
            mistyped = CVariable(var, unified_variable=var, variable_type=char_ty, codegen=self.codegen)
            assert MakeTypecastsImplicit().handle(CAssignment(x, mistyped, codegen=self.codegen)).rhs is mistyped
            # the 4-byte occurrence is the declaration, so we print the occurrence without a cast
            assert MakeTypecastsImplicit().handle(CAssignment(x, wide, codegen=self.codegen)).rhs is wide
        finally:
            del cfunc.unified_local_vars[var]

    def test_narrow_wrapping_arithmetic_is_cut_where_its_high_bits_are_read(self):
        # C computes `~v` as an int, so the shift in the 8-bit `~v >> 1` would bring bit 8 in
        arch = self.codegen.project.arch
        uchar = SimTypeChar(signed=False).with_arch(arch)
        v = CVariable(SimRegisterVariable(16, 1), variable_type=uchar, codegen=self.codegen)
        w = CVariable(SimRegisterVariable(24, 1), variable_type=uchar, codegen=self.codegen)
        one = CConstant(1, uchar, codegen=self.codegen)

        def inv():
            return CUnaryOp("BitwiseNeg", v, codegen=self.codegen)

        shr = MakeTypecastsImplicit().handle(CBinaryOp("Shr", inv(), one, codegen=self.codegen))
        assert isinstance(shr.lhs, CTypeCast) and shr.lhs.dst_type.size == 8 and shr.lhs.expr.op == "BitwiseNeg"
        # A store into a char only uses the low 8 bits, so we add no cast. This also holds when the operand is
        # under `+`, `-`, `*`, `<<` or `^`.
        stmt = MakeTypecastsImplicit().handle(CAssignment(w, inv(), codegen=self.codegen))
        assert isinstance(stmt.rhs, CUnaryOp)
        add = CBinaryOp("Add", inv(), one, codegen=self.codegen)
        stmt = MakeTypecastsImplicit().handle(CAssignment(w, add, codegen=self.codegen))
        assert isinstance(stmt.rhs, CBinaryOp) and isinstance(stmt.rhs.lhs, CUnaryOp)
        # when the sum is widened into an int, we cast the sum once and do not cast its operands
        x = CVariable(SimRegisterVariable(32, 4), variable_type=SimTypeInt().with_arch(arch), codegen=self.codegen)
        add = CBinaryOp("Add", inv(), one, codegen=self.codegen)
        stmt = MakeTypecastsImplicit().handle(CAssignment(x, add, codegen=self.codegen))
        assert isinstance(stmt.rhs, CTypeCast) and stmt.rhs.dst_type.size == 8
        assert isinstance(stmt.rhs.expr.lhs, CUnaryOp)
        # We check by value. The 8-bit sum wraps at 8 bits, and a sum of the terms of an address does not wrap.
        for value in (0, 1, 0x7F, 0x80, 0xFE, 0xFF):
            env = {v.c_repr(): value, x.c_repr(): 0}
            assert c_value(stmt.rhs, env, 32) == ((~value & 0xFF) + 1) & 0xFF
        ull = SimTypeLongLong(signed=False).with_arch(arch)
        for value, other in ((200, 100), (0xFF, 0xFF), (3, 4)):
            env = {v.c_repr(): value, w.c_repr(): other}
            narrow = CBinaryOp("Add", v, w, codegen=self.codegen)
            cut = MakeTypecastsImplicit().handle(CTypeCast(None, ull, narrow, codegen=self.codegen))
            assert c_value(cut, env) == (value + other) & 0xFF
            wide = self.codegen._address_binop("Add", v, w)
            kept = MakeTypecastsImplicit().handle(CTypeCast(None, ull, wide, codegen=self.codegen))
            assert c_value(kept, env) == value + other
            scaled = self.codegen._address_binop("Mul", CConstant(4, uchar, codegen=self.codegen), v)
            kept = MakeTypecastsImplicit().handle(CTypeCast(None, ull, scaled, codegen=self.codegen))
            assert c_value(kept, env) == 4 * value
        # converting an 8-bit product to 32 bits extends its low 8 bits, regardless of the type of the product
        reg = Expr.Register(0, 16, 8)
        mul = Expr.BinaryOp(1, BinaryOpKind.Mul, [reg, Expr.Const(2, 2, 8)], False)
        conv = self.codegen._handle(Expr.Convert(3, 8, 32, False, mul))
        stmt = CAssignment(x, CBinaryOp("Xor", x, conv, codegen=self.codegen), codegen=self.codegen)
        xor = MakeTypecastsImplicit().handle(stmt).rhs
        assert isinstance(xor.rhs, CTypeCast) and xor.rhs.dst_type.size == 8 and not xor.rhs.dst_type.signed
        conv = self.codegen._handle(Expr.Convert(3, 8, 32, False, mul))
        rhs = MakeTypecastsImplicit().handle(CAssignment(x, conv, codegen=self.codegen)).rhs
        assert isinstance(rhs, CTypeCast) and rhs.dst_type.size == 8

    def test_full_width_read_of_a_narrow_occurrence_takes_no_low_part(self):
        # The variable is declared long long, and this occurrence was recovered as a 1-byte variable typed char.
        # We cast the low part where the code reads only the byte, and add no cast where the code reads all 8 bytes.
        arch = self.codegen.project.arch
        cfunc = self.codegen.cfunc
        wide_var = SimStackVariable(-0x28, 8, ident="t_wide")
        ll = SimTypeLongLong(signed=True).with_arch(arch)
        decl = CVariable(wide_var, unified_variable=wide_var, variable_type=ll, codegen=self.codegen)
        cfunc.unified_local_vars[wide_var] = [(decl, decl.type)]
        schar = SimTypeChar(signed=True).with_arch(arch)
        value = 0x1122334455667788
        try:
            for read_bits, want in ((64, value), (8, 0xFFFFFFFFFFFFFF88)):
                narrow = SimStackVariable(-0x28, 1, ident="t_narrow")
                occ = CVariable(narrow, unified_variable=wide_var, variable_type=schar, codegen=self.codegen)
                self.codegen.occurrence_bits[id(occ)] = (occ, read_bits)
                out = MakeTypecastsImplicit().handle(occ)
                assert c_value(out, {occ.c_repr(): value}, 64, {occ.c_repr(): ll}) == want, out.c_repr()
        finally:
            del cfunc.unified_local_vars[wide_var]

    def test_signed_widening_multiplier_prints_as_its_value(self):
        # `imul dil` with the multiplier 0x93 computes the 8 x 8 -> 16 signed product, which multiplies by -109 and
        # not by 147. The register reads as an int that holds the sign-extended byte.
        reg = Expr.Register(1, 16, 8)
        name = self.codegen._handle(reg).c_repr()
        for signed, mult in ((True, -109), (False, 0x93)):
            mull = Expr.BinaryOp(3, BinaryOpKind.Mull, [reg, Expr.Const(2, 0x93, 8)], signed, bits=16)
            out = MakeTypecastsImplicit().handle(self.codegen._handle(mull))
            for value in (0, 1, 0x7F, -128, -2, -1) if signed else (0, 1, 0x7F, 0x80, 0xFE, 0xFF):
                assert c_value(out, {name: value}, 16) == (value * mult) & 0xFFFF, out.c_repr()

    def test_negative_offset_of_an_indexed_access_goes_into_the_index(self):
        # movzx eax, byte i; sub eax, 1; cdqe; mov al, [p + rax]
        # The access is `p[i - 1]`, also when `i` is 0.
        cg = self.codegen
        arch = cg.project.arch
        char = SimTypeChar().with_arch(arch)
        uchar = SimTypeChar(signed=False).with_arch(arch)
        uint = SimTypeInt(signed=False).with_arch(arch)
        p = CVariable(SimRegisterVariable(16, 8), variable_type=SimTypePointer(char).with_arch(arch), codegen=cg)
        i = CVariable(SimRegisterVariable(24, 1), variable_type=uchar, codegen=cg)
        diff = CBinaryOp("Sub", CTypeCast(None, uint, i, codegen=cg), CConstant(1, uint, codegen=cg), codegen=cg)
        narrow = CTypeCast(None, SimTypeInt().with_arch(arch), diff, codegen=cg)
        wide = CTypeCast(None, SimTypeLongLong().with_arch(arch), narrow, codegen=cg)
        access = cg._access(CBinaryOp("Add", p, wide, codegen=cg), char, False)
        access = MakeTypecastsImplicit().handle(access)
        assert isinstance(access, CIndexedVariable), access.c_repr()
        for value in (0, 1, 2, 0x80, 0xFF):
            assert c_value(access.index, {i.c_repr(): value}, 64) == (value - 1) & 0xFFFFFFFFFFFFFFFF, access.c_repr()
        # With a 32-bit unsigned index on a 64-bit target, `i - 1` would wrap at 32 bits when `i` is 0. The machine
        # computes `zext(i) * 4 - 4` at 64 bits.
        ints = CVariable(SimRegisterVariable(16, 8), variable_type=SimTypePointer(uint).with_arch(arch), codegen=cg)
        j = CVariable(SimRegisterVariable(24, 4), variable_type=uint, codegen=cg)
        four = CConstant(4, SimTypeLongLong().with_arch(arch), codegen=cg)
        scaled = CBinaryOp(
            "Mul", CTypeCast(None, SimTypeLongLong(signed=False).with_arch(arch), j, codegen=cg), four, codegen=cg
        )
        addr = CBinaryOp("Sub", CBinaryOp("Add", ints, scaled, codegen=cg), four, codegen=cg)
        access = MakeTypecastsImplicit().handle(cg._access(addr, uint, False))
        assert isinstance(access, CIndexedVariable), access.c_repr()
        for value in (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            assert c_value(access.index, {j.c_repr(): value}, 64) == (value - 1) & 0xFFFFFFFFFFFFFFFF, access.c_repr()
        # the array holds unsigned ints but `movsxd` reads an int, so we cast the element by value
        access = cg._access(addr, SimTypeInt().with_arch(arch), False)
        assert isinstance(access, CTypeCast) and isinstance(access.expr, CIndexedVariable), access.c_repr()
        access = MakeTypecastsImplicit().handle(access)
        wide = CTypeCast(None, SimTypeLongLong().with_arch(arch), access, codegen=cg)
        env = {j.c_repr(): 5, access.expr.c_repr() if isinstance(access, CTypeCast) else access.c_repr(): 0xFFFFFE74}
        assert c_value(wide, env, 64) == (-396) & 0xFFFFFFFFFFFFFFFF, wide.c_repr()
        # we do not fold an element of another width
        access = cg._access(addr, SimTypeShort().with_arch(arch), False)
        assert "(short *)" in access.c_repr(), access.c_repr()

    def test_sign_extension_reads_the_width_the_conversion_says(self):
        # `idiv cx` computes `sext64(dx:ax)`, where `dx:ax` is a 32-bit concatenation that the code generator types
        # as a short. The sign-fixing cast under the widening must not truncate `dx:ax = 0x00010000` to 16 bits.
        hi, lo = Expr.Register(1, 16, 16), Expr.Register(2, 24, 16)
        concat = Expr.BinaryOp(3, BinaryOpKind.Concat, [hi, lo], False, bits=32)
        out = MakeTypecastsImplicit().handle(self.codegen._handle(Expr.Convert(4, 32, 64, True, concat)))
        leaf = out
        while isinstance(leaf, CTypeCast):
            assert leaf.dst_type.size >= 32, out.c_repr()
            leaf = leaf.expr
        int32 = SimTypeInt(signed=False).with_arch(self.codegen.project.arch)
        for value in (0x00010000, 0x7FFFFFFF, 0x80000000, 0xFFFF0001):
            want = (value - (1 << 32) if value >> 31 else value) & 0xFFFFFFFFFFFFFFFF
            assert c_value(out, {leaf.c_repr(): value}, 64, {leaf.c_repr(): int32}) == want, out.c_repr()

    def test_compare_constant_prints_as_the_value_the_compare_reads(self):
        # `cmp dil, -34; jge` is a signed 8-bit comparison with the constant 0xde, also when the constant is a char
        cg = self.codegen
        arch = cg.project.arch
        schar = SimTypeChar(signed=True).with_arch(arch)
        v = CVariable(SimRegisterVariable(16, 1), variable_type=schar, codegen=cg)
        for const_ty in (schar, SimTypeChar(signed=False).with_arch(arch)):
            const = cg._compare_operand(CConstant(222, const_ty, codegen=cg), 8, True)
            cmp = CBinaryOp("CmpGE", v, const, signed=True, codegen=cg)
            for value in (-128, -35, -34, -33, 0, 127):
                assert c_value(cmp, {v.c_repr(): value}, 32) == int(value >= -34), cmp.c_repr()
            # the unsigned comparison of the same bits reads 222
            const = cg._compare_operand(CConstant(222, const_ty, codegen=cg), 8, False)
            assert c_eval(const, {})[0] == 222, const.c_repr()

    def test_case_labels_are_values_of_the_printed_switch_expression(self):
        # `add edi, 8; cmp dil, 13; ja` is a switch on an 8-bit value with the labels -8..5. The expression is
        # declared unsigned char and is never -8, so the label is 248.
        cg = self.codegen
        arch = cg.project.arch
        for signed, want in ((False, (248, 255, 0, 5)), (True, (-8, -1, 0, 5))):
            ty = SimTypeChar(signed=signed).with_arch(arch)
            v = CVariable(SimRegisterVariable(16, 1), variable_type=ty, codegen=cg)
            body = CStatements([], codegen=cg)
            cases = [(-8, body), (255, body), (0, body), ((5, 248), body)]
            # labels recovered at 32 bits by `movzbl; add 3; cmp 11` stay, because -3 is not a value of the byte
            sw = CSwitchCase(v, [(-3, body), (0, body)], None, switch_bits=32, codegen=cg)
            assert [c for c, _ in MakeTypecastsImplicit().handle(sw).cases] == [-3, 0]
            sw = CSwitchCase(v, cases, None, switch_bits=8, codegen=cg)
            sw = MakeTypecastsImplicit().handle(sw)
            labels = [c if isinstance(c, int) else c[0] for c, _ in sw.cases]
            assert tuple(labels) == want, labels
            for machine in (0xF8, 0xFF, 0, 5):
                # the value that C reads from the variable selects the same label as the machine value
                read = c_eval(v, {v.c_repr(): machine})[0]
                assert read in labels and labels.index(read) == (0xF8, 0xFF, 0, 5).index(machine)

    def test_logical_shift_of_a_signed_product_stays_logical(self):
        # `movslq; imul; shr 33; add` shifts the high bits of a signed product logically as an operand of a sum
        x = Expr.Register(1, 16, 32)
        prod = Expr.BinaryOp(
            2, BinaryOpKind.Mul, [Expr.Convert(3, 32, 64, True, x), Expr.Const(4, 0x66666667, 64)], True, bits=64
        )
        shr = Expr.BinaryOp(5, BinaryOpKind.Shr, [prod, Expr.Const(6, 33, 8)], False, bits=64)
        total = Expr.BinaryOp(7, BinaryOpKind.Add, [shr, Expr.Const(8, 1, 64)], False, bits=64)
        out = MakeTypecastsImplicit().handle(self.codegen._handle(total))
        int32 = SimTypeInt(signed=True).with_arch(self.codegen.project.arch)
        name = self.codegen._handle(x).c_repr()
        for value in (0x80000000, 0xFFFFFFFF, 0x7FFFFFFF, 5, 0xFFFFFFFB):
            signed = value - (1 << 32) if value >> 31 else value
            want = ((((signed * 0x66666667) & 0xFFFFFFFFFFFFFFFF) >> 33) + 1) & 0xFFFFFFFFFFFFFFFF
            assert c_value(out, {name: value}, 64, {name: int32}) == want, out.c_repr()

    def test_32_bit_constant_is_a_32_bit_literal(self):
        # The code is `imul edi, 0x9e3779b1; shr 20` on an unsigned int. If the constant is printed in decimal, the
        # constant is a long in C and the product has 64 bits.
        cg = self.codegen
        uint = SimTypeInt(signed=False).with_arch(cg.project.arch)
        v = CVariable(SimRegisterVariable(16, 4), variable_type=uint, codegen=cg)
        for const in (2654435761, 3067833783, 0x80000000, 0xFFFFFFFF):
            mul = CBinaryOp("Mul", v, CConstant(const, uint, codegen=cg), codegen=cg)
            out = CBinaryOp("Shr", mul, CConstant(20, uint, codegen=cg), codegen=cg)
            for value in (1, 2, 0x12345678, 0xFFFFFFFF):
                want = ((value * const) & 0xFFFFFFFF) >> 20
                assert c_value(out, {v.c_repr(): value}, 32) == want, out.c_repr()

    def test_negative_constant_is_read_by_c_as_its_value(self):
        # mov rax, 0x8000000000000000; cqto; idiv
        # Both -0x8000000000000000 and -0x80000000 are unsigned values in C.
        cg = self.codegen
        arch = cg.project.arch
        llong = SimTypeLongLong(signed=True).with_arch(arch)
        v = CVariable(SimRegisterVariable(16, 8), variable_type=llong, codegen=cg)
        for value in (-(1 << 63), -(1 << 31), -0x90000000, -0xFFFFFFFF, -(1 << 32), -5):
            for fmt_hex in (True, False):
                const = CConstant(value, llong, codegen=cg)
                const.fmt_hex = fmt_hex
                assert c_eval(const, {}) == (value, 64, True) or c_eval(const, {})[0] == value, const.c_repr()
                div = CBinaryOp("Div", const, v, signed=True, codegen=cg)
                for d in (3, -3, 1 << 40):
                    q = abs(value) // abs(d) * (1 if (value < 0) == (d < 0) else -1)
                    assert c_value(div, {v.c_repr(): d}, 64) == q & 0xFFFFFFFFFFFFFFFF, div.c_repr()

    def test_narrow_shifts_and_rotations_read_their_operand_at_its_width(self):
        # The 8-bit VM arithmetic is `rol8(ror8(205 ^ x) - 1)`, `(~x) >> 4`, `((x | y) + 1) >> 4` and `sar8(x - 3, 2)`.
        # C computes the operands as ints. The rotation macros rotate at the width of the type of their operand.
        x = Expr.Register(1, 16, 8)
        y = Expr.Register(2, 24, 8)

        ids = iter(range(9000, 9999))  # the code generator caches by expression, so each expression is new

        def c(v, bits=8):
            return Expr.Const(next(ids), v, bits)

        def op(name, a, b, signed=False):
            return Expr.BinaryOp(next(ids), BinaryOpKind.from_name(name), [a, b], signed, bits=a.bits)

        def rol(v, k):
            return ((v << k) | (v >> (8 - k))) & 0xFF

        cases = [
            (
                op("Rol", op("Sub", op("Ror", op("Xor", c(205), x), c(1)), c(1)), c(1)),
                lambda a, b: rol((rol(205 ^ a, 7) - 1) & 0xFF, 1),
            ),
            (
                op("Shr", Expr.UnaryOp(next(ids), UnaryOpKind.BitwiseNeg, x, bits=8), c(4)),
                lambda a, b: (~a & 0xFF) >> 4,
            ),
            (op("Shr", op("Add", op("Or", x, y), c(1)), c(4)), lambda a, b: (((a | b) + 1) & 0xFF) >> 4),
            (
                op("Sar", op("Sub", x, c(3)), c(2)),
                lambda a, b: (((a - 3) & 0xFF) - (256 if (a - 3) & 0x80 else 0)) >> 2 & 0xFF,
            ),
            (op("Ror", op("Add", x, y), c(3)), lambda a, b: rol((a + b) & 0xFF, 5)),
        ]
        uchar = SimTypeChar(signed=False).with_arch(self.codegen.project.arch)
        nx, ny = self.codegen._handle(x).c_repr(), self.codegen._handle(y).c_repr()
        for expr, want in cases:
            out = MakeTypecastsImplicit().handle(self.codegen._handle(expr))
            for a in (0, 1, 2, 3, 4, 0x7F, 0x80, 0x84, 0xCC, 0xCD, 0xFE, 0xFF):
                for b in (0, 1, 0x80, 0xFF):
                    got = c_value(out, {nx: a, ny: b}, 8, {nx: uchar, ny: uchar})
                    assert got == want(a, b), (out.c_repr(), a, b, got, want(a, b))

    def test_read_of_a_constant_address_keeps_its_type(self):
        # `movzx eax, byte [0x6f856d6b]; cmp` compares the bytes as unsigned. The constant is guessed to be an unsigned
        # char pointer, but the guessed type is not printed, and `*0x6f856d6b` would show neither width nor signedness.
        cg = self.codegen
        arch = cg.project.arch
        schar, uchar = SimTypeChar(signed=True).with_arch(arch), SimTypeChar(signed=False).with_arch(arch)
        uint = SimTypeInt(signed=False).with_arch(arch)

        def read(pointer):
            ptr = CTypeCast(pointer.type, SimTypePointer(schar).with_arch(arch), pointer, codegen=cg)
            deref = CUnaryOp("Dereference", ptr, codegen=cg)
            return CTypeCast(uchar, uint, CTypeCast(schar, uchar, deref, codegen=cg), codegen=cg)

        const = CConstant(0x6F856D6B, SimTypePointer(uchar).with_arch(arch), codegen=cg)
        var = CVariable(SimRegisterVariable(16, 8), variable_type=SimTypePointer(schar).with_arch(arch), codegen=cg)
        cmp = CBinaryOp("CmpLT", read(var), read(const), signed=False, codegen=cg)
        out = MakeTypecastsImplicit().handle(cmp)
        assert out.rhs.c_repr() == "(unsigned char)*(char *)0x6f856d6b", out.c_repr()
        assert out.lhs.c_repr().startswith("(unsigned char)*"), out.c_repr()

    def test_sign_blind_mark_holds_for_one_use_only(self):
        # A truth test and a widening assignment share an occurrence. The signedness of the occurrence only matters
        # in the widening assignment, and the cast of the widening assignment must not be lost.
        arch = self.codegen.project.arch
        cfunc = self.codegen.cfunc
        var = SimRegisterVariable(64, 1)
        uchar = SimTypeChar(signed=False).with_arch(arch)
        schar = SimTypeChar(signed=True).with_arch(arch)
        int_ty = SimTypeInt().with_arch(arch)
        decl = CVariable(var, unified_variable=var, variable_type=uchar, codegen=self.codegen)
        x = CVariable(SimRegisterVariable(72, 4), variable_type=int_ty, codegen=self.codegen)
        cfunc.unified_local_vars[var] = [(decl, decl.type)]
        try:
            for first in ("not", "eq", "none", "if"):
                v = CVariable(var, unified_variable=var, variable_type=schar, codegen=self.codegen)
                walker = MakeTypecastsImplicit()
                if first == "if":
                    # `if (v) x = v;` where the second use is inside the construct whose condition is the first use
                    stmt = CAssignment(x, v, codegen=self.codegen)
                    body = CStatements([stmt], codegen=self.codegen)
                    walker.handle(CIfElse([(v, body)], codegen=self.codegen))
                    for byte in (0x7F, 0x80, 0xFF):
                        want = (byte - 256 if byte >> 7 else byte) & 0xFFFFFFFF
                        got = c_value(body.statements[0].rhs, {v.c_repr(): byte}, 32, {v.c_repr(): uchar})
                        assert got == want, body.statements[0].c_repr()
                    continue
                if first == "not":
                    walker.handle(CUnaryOp("Not", v, codegen=self.codegen))
                elif first == "eq":
                    one = CConstant(1, int_ty, codegen=self.codegen)
                    walker.handle(CBinaryOp("CmpEQ", v, one, codegen=self.codegen))
                stmt = walker.handle(CAssignment(x, v, codegen=self.codegen))
                declared = {v.c_repr(): uchar}
                for byte in (0x7F, 0x80, 0xFF):
                    # the AIL sign-extends the occurrence, and C reads the variable as it is declared
                    want = (byte - 256 if byte >> 7 else byte) & 0xFFFFFFFF
                    assert c_value(stmt.rhs, {v.c_repr(): byte}, 32, declared) == want, (first, stmt.c_repr())
        finally:
            del cfunc.unified_local_vars[var]

    def test_address_arithmetic_on_a_variable_that_is_declared_as_an_array(self):
        arch = self.codegen.project.arch
        cfunc = self.codegen.cfunc
        uint_ty, char_ty = SimTypeInt(signed=False).with_arch(arch), SimTypeChar(signed=False).with_arch(arch)
        struct_ty = SimStruct({"a": uint_ty, "b": uint_ty}, name="pair").with_arch(arch)
        for declared in (SimTypeArray(uint_ty, 40).with_arch(arch), struct_ty):
            var = SimStackVariable(-0xA8, declared.size // 8, name="buf")
            occurrence = CVariable(var, unified_variable=var, variable_type=char_ty, codegen=self.codegen)
            cfunc.unified_local_vars[var] = [(occurrence, declared)]
            try:
                offset = CConstant(68, uint_ty, codegen=self.codegen)
                ref = CUnaryOp("Reference", occurrence, codegen=self.codegen)
                add = CBinaryOp("Add", ref, offset, codegen=self.codegen)
                # `&buf + 68` steps by the size of the array or the struct
                assert MakeTypecastsImplicit().handle(add).c_repr() == "(unsigned char *)&buf + 0x44"
            finally:
                del cfunc.unified_local_vars[var]

    def test_an_index_from_the_address_of_an_array_counts_its_elements(self):
        arch = self.codegen.project.arch
        cfunc = self.codegen.cfunc
        uint_ty, char_ty = SimTypeInt(signed=False).with_arch(arch), SimTypeChar(signed=False).with_arch(arch)
        for elem, accessed, cast in ((char_ty, char_ty, False), (uint_ty, uint_ty, False), (uint_ty, char_ty, True)):
            array_ty = SimTypeArray(elem, 40).with_arch(arch)
            var = SimStackVariable(-0xA8, array_ty.size // 8, name="buf")
            buf = CVariable(var, unified_variable=var, variable_type=array_ty, codegen=self.codegen)
            cfunc.unified_local_vars[var] = [(buf, array_ty)]
            try:
                index = CConstant(5, uint_ty, codegen=self.codegen)
                ref = CUnaryOp("Reference", buf, codegen=self.codegen)
                access = CIndexedVariable(ref, index, variable_type=accessed, codegen=self.codegen)
                assert ("(unsigned char *)buf" in MakeTypecastsImplicit().handle(access).c_repr()) is cast
            finally:
                del cfunc.unified_local_vars[var]

    def test_the_end_of_an_array_is_counted_in_elements(self):
        arch = self.codegen.project.arch
        array_ty = SimTypeArray(SimTypeInt(signed=False).with_arch(arch), 40).with_arch(arch)
        buf = CVariable(SimStackVariable(-0xA8, 160, name="buf"), variable_type=array_ty, codegen=self.codegen)
        for offset, text in (160, "&buf[40]"), (320, "&buf[80]"):
            ref = CUnaryOp("Reference", buf, codegen=self.codegen)
            size = CConstant(offset, SimTypeLongLong(signed=False).with_arch(arch), codegen=self.codegen)
            add = CBinaryOp("Add", ref, size, codegen=self.codegen)
            # `buf` is a pointer to its first element here, so `buf + 1` is not the end of the array
            assert PointerArithmeticFixer().handle(add).c_repr() == text

    def test_sign_fixing_cast_on_an_address_term_stays(self):
        # `g` is an unsigned char in `p - (char)g`, so the offset is sign-extended
        arch = self.codegen.project.arch
        g = CVariable(
            SimRegisterVariable(40, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        p = CVariable(
            SimRegisterVariable(16, 8),
            variable_type=SimTypePointer(SimTypeChar()).with_arch(arch),
            codegen=self.codegen,
        )
        signed_g = CTypeCast(g.type, SimTypeChar(signed=True).with_arch(arch), g, codegen=self.codegen)
        const, terms = extract_terms(CBinaryOp("Sub", p, signed_g, codegen=self.codegen))
        assert const == 0 and terms == [(1, p), (-1, signed_g)]
        # `u` is unsigned in `(long long)(int)u` from `movzbl; movzbl; sub; movslq`. The term is the sign-fixing cast.
        u = CVariable(
            SimRegisterVariable(48, 4), variable_type=SimTypeInt(signed=False).with_arch(arch), codegen=self.codegen
        )
        fixed = CTypeCast(u.type, SimTypeInt(signed=True).with_arch(arch), u, codegen=self.codegen)
        wide = CTypeCast(fixed.type, SimTypeLongLong(signed=True).with_arch(arch), fixed, codegen=self.codegen)
        const, terms = extract_terms(CBinaryOp("Add", p, wide, codegen=self.codegen))
        assert const == 0 and terms == [(1, p), (1, fixed)]
        # `p + zext((b | 1) + 49)` has an 8-bit sum that is a VM handler index. The sum wraps at 8 bits and is one term.
        uchar = SimTypeChar(signed=False).with_arch(arch)
        b8 = CVariable(SimRegisterVariable(56, 1), variable_type=uchar, codegen=self.codegen)
        for opname, const, want in (
            ("Add", 49, lambda v: ((v | 1) + 49) & 0xFF),
            ("Sub", 94, lambda v: ((v | 1) - 94) & 0xFF),
            ("Mul", 2, lambda v: ((v | 1) * 2) & 0xFF),
        ):
            inner = CBinaryOp(
                opname,
                CBinaryOp("Or", b8, CConstant(1, uchar, codegen=self.codegen), codegen=self.codegen),
                CConstant(const, uchar, codegen=self.codegen),
                codegen=self.codegen,
            )
            wide = CTypeCast(inner.type, SimTypeLongLong(signed=False).with_arch(arch), inner, codegen=self.codegen)
            const_part, terms = extract_terms(CBinaryOp("Add", p, wide, codegen=self.codegen))
            assert const_part == 0 and len(terms) == 2 and terms[0] == (1, p) and terms[1][0] == 1, (opname, terms)
            for v in (0, 1, 0x7F, 0xCE, 0xCF, 0xFE, 0xFF):
                assert c_value(terms[1][1], {b8.c_repr(): v}, 64) == want(v), (opname, terms[1][1].c_repr(), v)
        # we drop a cast that does not change how the term is extended
        same_g = CTypeCast(g.type, SimTypeChar(signed=False).with_arch(arch), g, codegen=self.codegen)
        assert extract_terms(CBinaryOp("Sub", p, same_g, codegen=self.codegen))[1] == [(1, p), (-1, g)]

    def test_sign_fixing_cast_on_an_index_narrower_than_a_pointer_stays(self):
        # `i` is an int in `p[(unsigned int)i]` from a zero-extension, and `p[i]` would sign-extend `i`
        arch = self.codegen.project.arch
        p = CVariable(
            SimRegisterVariable(16, 8),
            variable_type=SimTypePointer(SimTypeChar()).with_arch(arch),
            codegen=self.codegen,
        )
        for signed in (True, False):
            int_ty = SimTypeInt(signed=signed).with_arch(arch)
            i = CVariable(SimRegisterVariable(48, 4), variable_type=int_ty, codegen=self.codegen)
            fixed = CTypeCast(i.type, SimTypeInt(signed=not signed).with_arch(arch), i, codegen=self.codegen)
            elem = MakeTypecastsImplicit().handle(CIndexedVariable(p, fixed, codegen=self.codegen))
            assert isinstance(elem.index, CTypeCast) and elem.index.dst_type.signed is not signed
            assert elem.index.expr is i
            # we drop a cast that does not change how the index is extended
            same = CTypeCast(i.type, SimTypeInt(signed=signed).with_arch(arch), i, codegen=self.codegen)
            assert MakeTypecastsImplicit().handle(CIndexedVariable(p, same, codegen=self.codegen)).index is i
        # a 64-bit index is not extended
        q = CVariable(
            SimRegisterVariable(56, 8), variable_type=SimTypeLongLong(signed=True).with_arch(arch), codegen=self.codegen
        )
        wide = CTypeCast(q.type, SimTypeLongLong(signed=False).with_arch(arch), q, codegen=self.codegen)
        assert MakeTypecastsImplicit().handle(CIndexedVariable(p, wide, codegen=self.codegen)).index is q

    def test_divided_parameter_declared_with_the_other_signedness_is_cast(self):
        # The header declares a parameter with the type in the prototype. A signed division of a parameter declared
        # unsigned must not divide unsigned, regardless of the type of this occurrence.
        arch = self.codegen.project.arch
        cfunc = self.codegen.cfunc
        param = cfunc.arg_list[0]
        declared = cfunc.functy.args[0]
        assert isinstance(declared, SimTypeInt) and declared.size == 32
        other = SimTypeInt(signed=not declared.signed).with_arch(arch)
        occurrence = CVariable(
            param.variable, unified_variable=param.unified_variable, variable_type=other, codegen=self.codegen
        )
        ten = CConstant(10, other, codegen=self.codegen)
        div = CBinaryOp("Div", occurrence, ten, signed=other.signed, codegen=self.codegen)
        div = MakeTypecastsImplicit().handle(div)
        assert isinstance(div.lhs, CTypeCast) and div.lhs.dst_type.signed == other.signed and div.lhs.expr is occurrence
        # the parameter is declared as it is divided, so we print the parameter without a cast
        same = CVariable(
            param.variable, unified_variable=param.unified_variable, variable_type=declared, codegen=self.codegen
        )
        div = CBinaryOp(
            "Div", same, CConstant(10, declared, codegen=self.codegen), signed=declared.signed, codegen=self.codegen
        )
        assert MakeTypecastsImplicit().handle(div).lhs is same

    def test_ordered_variable_declared_as_a_pointer_is_cast(self):
        # a 32-bit integer occurrence of a variable declared as a pointer, where `l > v` must not compare addresses
        arch = self.codegen.project.arch
        param = self.codegen.cfunc.arg_list[0]
        int_ty = SimTypeInt(signed=True).with_arch(arch)
        occurrence = CVariable(
            param.variable, unified_variable=param.unified_variable, variable_type=int_ty, codegen=self.codegen
        )
        cmp = CBinaryOp(
            "CmpGT", CConstant(7, int_ty, codegen=self.codegen), occurrence, signed=True, codegen=self.codegen
        )
        walker = MakeTypecastsImplicit()
        var = param.unified_variable if param.unified_variable is not None else param.variable
        walker._declared[var] = SimTypePointer(SimTypeChar()).with_arch(arch)
        cmp = walker.handle(cmp)
        assert isinstance(cmp.rhs, CTypeCast) and cmp.rhs.dst_type == int_ty and cmp.rhs.expr is occurrence

    def test_summed_variable_declared_as_a_pointer_is_cast(self):
        # `144 + v` adds 144 bytes to an integer occurrence of a variable that is declared as an 8-byte pointer
        arch = self.codegen.project.arch
        param = self.codegen.cfunc.arg_list[0]
        var = param.unified_variable if param.unified_variable is not None else param.variable
        int_ty = SimTypeLongLong(signed=False).with_arch(arch)
        for pointee, scaled in (
            (SimTypeLongLong(signed=False), True),
            (SimTypeChar(), False),
            (SimTypeBottom(label="void"), False),
        ):
            for op in ("Add", "Sub"):
                occurrence = CVariable(
                    param.variable, unified_variable=param.unified_variable, variable_type=int_ty, codegen=self.codegen
                )
                expr = CBinaryOp(op, occurrence, CConstant(144, int_ty, codegen=self.codegen), codegen=self.codegen)
                walker = MakeTypecastsImplicit()
                walker._declared[var] = SimTypePointer(pointee).with_arch(arch)
                expr = walker.handle(expr)
                if scaled:
                    assert isinstance(expr.lhs, CTypeCast) and expr.lhs.dst_type == int_ty
                    assert expr.lhs.expr is occurrence
                else:
                    assert expr.lhs is occurrence

    def test_compared_variable_declared_with_the_other_signedness_is_cast(self):
        # the declaration is char and this occurrence is unsigned, so an unsigned comparison must not read it as signed
        arch = self.codegen.project.arch
        var = SimRegisterVariable(48, 1)
        cfunc = self.codegen.cfunc
        decl = CVariable(
            var, unified_variable=var, variable_type=SimTypeChar(signed=True).with_arch(arch), codegen=self.codegen
        )
        v = CVariable(
            var, unified_variable=var, variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        other = CVariable(
            SimRegisterVariable(56, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        cfunc.unified_local_vars[var] = [(decl, decl.type)]
        try:
            cmp = MakeTypecastsImplicit().handle(CBinaryOp("CmpEQ", v, other, signed=False, codegen=self.codegen))
            assert isinstance(cmp.lhs, CTypeCast) and not cmp.lhs.dst_type.signed and cmp.lhs.expr is v
            assert cmp.rhs is other
            # the variable is declared as it is read, so we print the variable without a cast
            cmp = MakeTypecastsImplicit().handle(CBinaryOp("CmpEQ", decl, other, signed=True, codegen=self.codegen))
            assert cmp.lhs is decl
        finally:
            del cfunc.unified_local_vars[var]

    def test_widened_variable_declared_with_the_other_signedness_is_cast(self):
        # the variable is declared unsigned char and this occurrence is a signed char, so widening must sign-extend
        arch = self.codegen.project.arch
        var = SimRegisterVariable(64, 1)
        cfunc = self.codegen.cfunc
        decl = CVariable(
            var, unified_variable=var, variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        v = CVariable(
            var, unified_variable=var, variable_type=SimTypeChar(signed=True).with_arch(arch), codegen=self.codegen
        )
        int_ty = SimTypeInt().with_arch(arch)
        x = CVariable(SimRegisterVariable(72, 4), variable_type=int_ty, codegen=self.codegen)
        hundred = CConstant(100, int_ty, codegen=self.codegen)
        cfunc.unified_local_vars[var] = [(decl, decl.type)]
        try:
            # the cases are an explicit widening cast, an assignment, and an arithmetic promotion
            add = CBinaryOp("Add", CTypeCast(v.type, int_ty, v, codegen=self.codegen), hundred, codegen=self.codegen)
            add = MakeTypecastsImplicit().handle(add)
            assert isinstance(add.lhs, CTypeCast) and add.lhs.dst_type.signed and add.lhs.expr is v
            stmt = MakeTypecastsImplicit().handle(CAssignment(x, v, codegen=self.codegen))
            assert isinstance(stmt.rhs, CTypeCast) and stmt.rhs.dst_type.signed and stmt.rhs.expr is v
            add = MakeTypecastsImplicit().handle(CBinaryOp("Add", v, hundred, codegen=self.codegen))
            assert isinstance(add.lhs, CTypeCast) and add.lhs.dst_type.signed and add.lhs.expr is v
            # the variable is declared as it is read, so we print the variable without a cast
            add = MakeTypecastsImplicit().handle(CBinaryOp("Add", decl, hundred, codegen=self.codegen))
            assert add.lhs is decl
        finally:
            del cfunc.unified_local_vars[var]

    def test_pointer_cast_that_changes_the_signedness_of_a_read_stays(self):
        # `*(char *)p` with `unsigned char *p` reads a signed byte, and dropping the cast would read an unsigned byte
        arch = self.codegen.project.arch
        p = CVariable(
            SimRegisterVariable(16, 8),
            codegen=self.codegen,
            variable_type=SimTypePointer(SimTypeChar(signed=False)).with_arch(arch),
        )
        signed_p = SimTypePointer(SimTypeChar(signed=True)).with_arch(arch)
        cast = CTypeCast(None, signed_p, p, codegen=self.codegen)
        read = MakeTypecastsImplicit().handle(CUnaryOp("Dereference", cast, codegen=self.codegen))
        assert isinstance(read.operand, CTypeCast) and read.operand.expr is p and read.operand.dst_type.pts_to.signed
        # this also holds when the cast is below the offset, as in `*((char *)p - 1)`
        one = CConstant(1, SimTypeInt().with_arch(arch), codegen=self.codegen)
        off = CBinaryOp("Sub", CTypeCast(None, signed_p, p, codegen=self.codegen), one, codegen=self.codegen)
        read = MakeTypecastsImplicit().handle(CUnaryOp("Dereference", off, codegen=self.codegen))
        assert isinstance(read.operand, CTypeCast) and read.operand.dst_type.pts_to.signed
        # the element read as a char can also belong to an unsigned char object, as in `*&(&g)[i]`
        g = CVariable(
            SimRegisterVariable(32, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        elem = CIndexedVariable(
            CUnaryOp("Reference", g, codegen=self.codegen),
            one,
            variable_type=SimTypeChar(signed=True).with_arch(arch),
            codegen=self.codegen,
        )
        ll = SimTypeLongLong().with_arch(arch)
        addr = CTypeCast(None, ll, CUnaryOp("Reference", elem, codegen=self.codegen), codegen=self.codegen)
        read = CUnaryOp("Dereference", CTypeCast(None, signed_p, addr, codegen=self.codegen), codegen=self.codegen)
        read = MakeTypecastsImplicit().handle(read)
        assert isinstance(read.operand, CTypeCast) and read.operand.dst_type.pts_to.signed
        # a truth test or a store of the same width does not depend on the signedness, so the cast is implicit
        test = CUnaryOp(
            "Not",
            CUnaryOp("Dereference", CTypeCast(None, signed_p, p, codegen=self.codegen), codegen=self.codegen),
            codegen=self.codegen,
        )
        cond = CIfBreak(test, codegen=self.codegen)
        assert MakeTypecastsImplicit().handle(cond).condition.operand.operand is p
        zero = CConstant(48, SimTypeChar().with_arch(arch), codegen=self.codegen)
        test = CBinaryOp(
            "CmpNE",
            CUnaryOp("Dereference", CTypeCast(None, signed_p, p, codegen=self.codegen), codegen=self.codegen),
            zero,
            codegen=self.codegen,
        )
        assert MakeTypecastsImplicit().handle(CIfBreak(test, codegen=self.codegen)).condition.lhs.operand is p
        store = CAssignment(
            CUnaryOp("Dereference", p, codegen=self.codegen),
            CUnaryOp("Dereference", CTypeCast(None, signed_p, p, codegen=self.codegen), codegen=self.codegen),
            codegen=self.codegen,
        )
        assert MakeTypecastsImplicit().handle(store).rhs.operand is p
        store = CAssignment(
            CUnaryOp("Dereference", CTypeCast(None, signed_p, p, codegen=self.codegen), codegen=self.codegen),
            zero,
            codegen=self.codegen,
        )
        assert MakeTypecastsImplicit().handle(store).lhs.operand is p
        # a constant that only one signedness can hold keeps the cast
        big = CConstant(200, SimTypeInt().with_arch(arch), codegen=self.codegen)
        test = CBinaryOp(
            "CmpEQ",
            CUnaryOp("Dereference", CTypeCast(None, signed_p, p, codegen=self.codegen), codegen=self.codegen),
            big,
            codegen=self.codegen,
        )
        assert isinstance(MakeTypecastsImplicit().handle(test).lhs.operand, CTypeCast)
        # a cast of the width of the read decides the signedness, and the read stays as declared
        uchar = SimTypeChar(signed=False).with_arch(arch)
        val = CTypeCast(
            None,
            uchar,
            CUnaryOp("Dereference", CTypeCast(None, signed_p, p, codegen=self.codegen), codegen=self.codegen),
            codegen=self.codegen,
        )
        shr = MakeTypecastsImplicit().handle(CBinaryOp("Shr", val, one, codegen=self.codegen))
        assert isinstance(shr.lhs, CUnaryOp) and shr.lhs.operand is p
        q = CVariable(SimRegisterVariable(24, 8), variable_type=signed_p, codegen=self.codegen)
        unsigned_p = SimTypePointer(uchar).with_arch(arch)
        val = CTypeCast(
            None,
            SimTypeChar(signed=True).with_arch(arch),
            CUnaryOp("Dereference", CTypeCast(None, unsigned_p, q, codegen=self.codegen), codegen=self.codegen),
            codegen=self.codegen,
        )
        big = CConstant(200, SimTypeInt().with_arch(arch), codegen=self.codegen)
        cle = MakeTypecastsImplicit().handle(CBinaryOp("CmpLE", val, big, signed=True, codegen=self.codegen))
        assert isinstance(cle.lhs, CUnaryOp) and cle.lhs.operand is q
        # the signedness is the same, so the cast is still implicit
        same = CTypeCast(None, SimTypePointer(SimTypeChar(signed=False)).with_arch(arch), p, codegen=self.codegen)
        read = MakeTypecastsImplicit().handle(CUnaryOp("Dereference", same, codegen=self.codegen))
        assert read.operand is p

    def test_narrow_equality_reads_both_operands_alike(self):
        arch = self.codegen.project.arch
        signed = CVariable(
            SimRegisterVariable(16, 1), variable_type=SimTypeChar(signed=True).with_arch(arch), codegen=self.codegen
        )
        unsigned = CVariable(
            SimRegisterVariable(24, 1), variable_type=SimTypeChar(signed=False).with_arch(arch), codegen=self.codegen
        )
        # C promotes char and unsigned char differently, so we cast one of them
        assert self.codegen._equality_signedness(signed, unsigned, 8) is False
        assert self.codegen._equality_signedness(signed, signed, 8) is None
        # 255 is out of the range of a char
        c255 = CConstant(255, SimTypeInt().with_arch(arch), codegen=self.codegen)
        assert self.codegen._equality_signedness(signed, c255, 8) is True
        assert self.codegen._equality_signedness(unsigned, c255, 8) is None
        # the constant is printed as the char that it is compared as
        narrowed = self.codegen._narrow_constant(c255, 8, True)
        assert narrowed.c_repr() in ("-1", "-0x1")

    def test_wrapping_arithmetic_in_a_narrow_equality_is_truncated(self):
        # The 8-bit `~(v + 92) == 0` holds for `v = 0xa3`. As ints the comparison never holds for an unsigned char `v`.
        v = Expr.Register(0, 16, 8)
        add = Expr.BinaryOp(1, BinaryOpKind.Add, [v, Expr.Const(2, 92, 8)], False)
        inv = Expr.UnaryOp(3, UnaryOpKind.BitwiseNeg, add)
        cmp = Expr.BinaryOp(4, BinaryOpKind.CmpEQ, [inv, Expr.Const(5, 0, 8)], False)
        ccmp = self.codegen._handle(cmp)
        assert isinstance(ccmp.lhs, CTypeCast) and ccmp.lhs.dst_type.size == 8 and not ccmp.lhs.dst_type.signed
        kept = MakeTypecastsImplicit().handle(ccmp)
        assert isinstance(kept.lhs, CTypeCast)
        # an ordering comparison also takes the low bits, as in the 8-bit `v * 2 <= v`
        mul = Expr.BinaryOp(6, BinaryOpKind.Mul, [v, Expr.Const(7, 2, 8)], False)
        cle = self.codegen._handle(Expr.BinaryOp(8, BinaryOpKind.CmpLE, [mul, v], False))
        assert isinstance(cle.lhs, CTypeCast) and cle.lhs.dst_type.size == 8
        assert isinstance(MakeTypecastsImplicit().handle(cle).lhs, CTypeCast)

    def test_constant_against_promoted_arithmetic_is_not_narrowed(self):
        # C computes `c & 246` as an int in `(c & 246) == 194`, and 194 must not become -62
        arch = self.codegen.project.arch
        char = SimTypeChar(signed=True).with_arch(arch)
        c = CVariable(SimRegisterVariable(16, 1), variable_type=char, codegen=self.codegen)
        masked = CBinaryOp("And", c, CConstant(246, char, codegen=self.codegen), codegen=self.codegen)
        c194 = CConstant(194, SimTypeInt().with_arch(arch), codegen=self.codegen)
        assert self.codegen._equality_signedness(masked, c194, 8) is None


class TestStackVVarReference(unittest.TestCase):
    """
    The address of a stack vvar that is linked to a wider variable.
    The SSA of master does not produce this shape, so the tests render hand-built atoms through the code generator
    of a decompiled function.
    """

    @classmethod
    def setUpClass(cls):
        cls.proj = angr.load_shellcode(b"\xc3", arch="AMD64", load_address=0x400000)
        cfg = cls.proj.analyses.CFGFast(normalize=True)
        cls.func = cls.proj.kb.functions[0x400000]
        cls.codegen = cls.proj.analyses.Decompiler(cls.func, cfg=cfg.model).codegen
        cls.idx = itertools.count(0x10000)

    def _ref(self, ty: SimType, var_offset: int, slot: int, offset: int) -> str:
        manager = self.proj.kb.dec_variables[self.func.addr]
        var = SimStackVariable(var_offset, 16, ident=f"t_{-var_offset:x}", name="v")
        manager.add_variable("stack", var.offset, var)
        manager.set_variable_type(var, ty.with_arch(self.proj.arch))
        vvar = Expr.VirtualVariable(next(self.idx), next(self.idx), 32, Expr.VirtualVariableCategory.STACK, oident=slot)
        self.codegen._variable_map.set_variable(vvar, var, offset)
        return self.codegen._handle(Expr.UnaryOp(next(self.idx), UnaryOpKind.Reference, vvar, bits=64)).c_repr()

    def test_offset_into_an_array(self):
        assert self._ref(SimTypeFixedSizeArray(SimTypeChar(), 16), -0x30, -0x28, 8) == "(uint32_t *)&v[8]"
        assert self._ref(SimTypeFixedSizeArray(SimTypeInt(), 4), -0x50, -0x48, 8) == "&v[2]"

    def test_offset_into_a_struct(self):
        ty = SimStruct({"a": SimTypeLongLong(), "b": SimTypeInt(), "c": SimTypeInt()}, name="S")
        assert self._ref(ty, -0x70, -0x64, 12) == "&v.c"

    def test_no_offset(self):
        assert self._ref(SimTypeFixedSizeArray(SimTypeChar(), 16), -0x90, -0x90, 0) == "v"

    def test_offset_that_is_not_the_slot_is_ignored(self):
        # the variable is declared at another offset, so the offset of the variable says nothing about this slot
        assert self._ref(SimTypeFixedSizeArray(SimTypeChar(), 16), -0xB0, -0xC4, 8) == "v"


class TestGotoRendering(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.codegen = SimpleNamespace(
            comment_gotos=False,
            map_addr_to_label={},
            next_ident=lambda name: name,
            next_node_idx=lambda: 0,
        )

    def test_integer_and_pointer_targets_are_cast_to_void_pointer(self):
        target_types = {
            "integer_target": SimTypeInt(signed=False),
            "pointer_target": SimTypePointer(SimTypeInt(signed=False)),
        }

        for name, target_type in target_types.items():
            with self.subTest(target_type=name):
                target = _RenderedExpression(name, target_type, codegen=self.codegen)
                chunks = list(CGoto(target, 0, codegen=self.codegen).c_repr_chunks())

                self.assertEqual("".join(text for text, _ in chunks), f"goto *((void *)({name}));\n")
                self.assertIn((name, target), chunks)

    def test_computed_goto_preserves_dereferenced_target(self):
        target = CUnaryOp("Dereference", _RenderedExpression("target", codegen=self.codegen), codegen=self.codegen)
        chunks = CGoto(target, 0, codegen=self.codegen).c_repr_chunks()

        self.assertEqual("".join(text for text, _ in chunks), "goto *((void *)(*(target)));\n")

    def test_constant_jump_is_a_direct_goto(self):
        chunks = CGoto(0x400000, 0, codegen=self.codegen).c_repr_chunks()

        self.assertEqual("".join(text for text, _ in chunks), "goto LABEL_0x400000;\n")


class TestDereferenceRendering(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        project = angr.load_shellcode(b"\xc3", arch="x86")
        cfg = project.analyses.CFGFast(normalize=True)
        codegen = project.analyses.Decompiler(0, cfg=cfg.model).codegen
        assert isinstance(codegen, CStructuredCodeGenerator)
        cls.codegen = codegen

    def _var(self, name: str, ty: SimType) -> CVariable:
        return CVariable(SimRegisterVariable(0, 4, name=name), variable_type=ty, codegen=self.codegen)

    def test_operand_is_parenthesized_only_when_precedence_requires_it(self):
        arch = self.codegen.project.arch
        int_t = SimTypeInt().with_arch(arch)
        int_p = SimTypePointer(int_t).with_arch(arch)
        char_p = SimTypePointer(SimTypeChar()).with_arch(arch)
        struct_t = SimStruct({"q": int_p}, name="S").with_arch(arch)
        p = self._var("p", int_p)
        pp = self._var("pp", SimTypePointer(int_p).with_arch(arch))
        x = self._var("x", int_t)
        s = self._var("s", SimTypePointer(struct_t).with_arch(arch))
        one = CConstant(1, int_t, codegen=self.codegen)
        p_plus_one = CBinaryOp("Add", p, one, codegen=self.codegen)
        q = CVariableField(
            s, CStructField(struct_t, 0, "q", codegen=self.codegen), var_is_ptr=True, codegen=self.codegen
        )

        def deref(operand: CExpression) -> CUnaryOp:
            return CUnaryOp("Dereference", operand, codegen=self.codegen)

        for operand, text in (
            (p, "*p"),
            (deref(pp), "**pp"),
            (q, "*s->q"),
            (CUnaryOp("Reference", x, codegen=self.codegen), "*&x"),
            (CTypeCast(int_p, char_p, p, codegen=self.codegen), "*(char *)p"),
            (CTypeCast(int_p, char_p, p_plus_one, codegen=self.codegen), "*(char *)(p + 1)"),
            (p_plus_one, "*(p + 1)"),
            (CITE(x, p, p, codegen=self.codegen), "*(x ? p : p)"),
            (_RenderedExpression("opaque", codegen=self.codegen), "*(opaque)"),
        ):
            with self.subTest(text=text):
                assert deref(operand).c_repr() == text

    def test_sign_operators_parenthesize_only_binary_and_same_operator_operands(self):
        arch = self.codegen.project.arch
        int_t = SimTypeInt().with_arch(arch)
        x = self._var("x", int_t)
        y = self._var("y", int_t)
        one = CConstant(1, int_t, codegen=self.codegen)
        minus_one = CConstant(-1, int_t, codegen=self.codegen)
        x_plus_y = CBinaryOp("Add", x, y, codegen=self.codegen)

        def unary(op: str, operand: CExpression) -> CUnaryOp:
            return CUnaryOp(op, operand, codegen=self.codegen)

        for op, operand, text in (
            ("Neg", x, "-x"),
            ("Neg", x_plus_y, "-(x + y)"),
            ("Neg", unary("Neg", x), "-(-x)"),
            ("Neg", unary("BitwiseNeg", x), "-~x"),
            ("Neg", one, "-(1)"),
            ("Neg", minus_one, "-(-1)"),
            ("BitwiseNeg", x, "~x"),
            ("BitwiseNeg", x_plus_y, "~(x + y)"),
            ("BitwiseNeg", unary("BitwiseNeg", x), "~(~x)"),
            ("BitwiseNeg", unary("Neg", x), "~-x"),
            ("BitwiseNeg", one, "~1"),
            ("Not", x, "!x"),
            ("Not", x_plus_y, "!(x + y)"),
            ("Not", unary("Not", x), "!!x"),
            ("Not", CITE(x, x, y, codegen=self.codegen), "!(x ? x : y)"),
            ("Dereference", unary("Neg", x), "*-x"),
        ):
            with self.subTest(text=text):
                assert unary(op, operand).c_repr() == text

    def test_decompiled_dereferences_have_no_redundant_parentheses(self):
        # MSVC-inlined strlen/memcpy: "*(v)" loop guards and "*((char *)v)" byte copies
        bin_path = os.path.join(
            test_location, "i386", "windows", "9f2ef84bde1e4ef445708cc5a605a09226363d502b1f5b5bf4a1cfc6dd5fc41e"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x401D60, project_kwargs={"auto_load_libs": False}, expand_call_tree=False, run_ccc=False
        )
        dec = proj.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(cfg.functions[0x401D60], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        t = dec.codegen.text
        assert re.search(r"v\d+ -= 1;\s*v\d+ = v\d+ \+ 1;\s*\} while \(\*v\d+\);", t) is not None
        assert "*(char *)g_407728" in t
        assert "*(int *)" in t
        assert "*((" not in t
        assert re.search(r"\*\(v\d+\)", t) is None


class TestRightShiftRendering(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        project = angr.load_shellcode(b"\xc3", arch="x86")
        cfg = project.analyses.CFGFast(normalize=True)
        codegen = project.analyses.Decompiler(0, cfg=cfg.model).codegen
        assert isinstance(codegen, CStructuredCodeGenerator)
        cls.codegen = codegen

    def test_shift_signedness_is_local_to_the_operand(self):
        for type_class, width in ((SimTypeInt, 32), (SimTypeLongLong, 64)):
            for signed in (False, True):
                for op in ("Shr", "Sar"):
                    for alias in (False, True):
                        with self.subTest(width=width, signed=signed, op=op, alias=alias):
                            value_type = type_class(signed=signed).with_arch(self.codegen.project.arch)
                            if alias:
                                value_type = TypeRef("status_t", value_type)
                            lhs = _RenderedExpression("status()", value_type, codegen=self.codegen)
                            rhs = _RenderedExpression(str(width - 1), value_type, codegen=self.codegen)
                            expression = CBinaryOp(op, lhs, rhs, codegen=self.codegen)
                            desired_signed = op == "Sar"
                            if signed != desired_signed:
                                cast = type_class(signed=desired_signed).c_repr()
                                expected = f"({cast})(status()) >> {width - 1}"
                            else:
                                expected = f"status() >> {width - 1}"
                            assert expression.c_repr() == expected
                            assert lhs.type is value_type

    def test_cast_preserves_shift_count_parentheses(self):
        value_type = SimTypeInt(signed=True).with_arch(self.codegen.project.arch)
        lhs = _RenderedExpression("status()", value_type, codegen=self.codegen)
        amount = _RenderedExpression("amount", value_type, codegen=self.codegen)
        mask = _RenderedExpression("31", value_type, codegen=self.codegen)
        rhs = CBinaryOp("And", amount, mask, codegen=self.codegen)
        expression = CBinaryOp("Shr", lhs, rhs, codegen=self.codegen)
        assert expression.c_repr() == "(unsigned int)(status()) >> (amount & 31)"

    def test_same_precedence_rhs_is_parenthesized(self):
        # a < (b < c) and a << (b << c) are not a < b < c / a << b << c; a + (b + c) needs no parentheses
        value_type = SimTypeInt(signed=False).with_arch(self.codegen.project.arch)
        a, b, c = (_RenderedExpression(n, value_type, codegen=self.codegen) for n in "abc")
        for op, text in (
            ("CmpLT", "a < (b < c)"),
            ("CmpEQ", "a == (b == c)"),
            ("Shl", "a << (b << c)"),
            ("Add", "a + b + c"),
        ):
            with self.subTest(op=op):
                rhs = CBinaryOp(op, b, c, codegen=self.codegen)
                assert CBinaryOp(op, a, rhs, codegen=self.codegen).c_repr() == text

    def test_decompile_signed_call_logical_shift(self):
        for directory, type_class, width in (
            ("i386", SimTypeInt, 32),
            ("x86_64/decompiler", SimTypeLongLong, 64),
        ):
            with self.subTest(width=width):
                project = angr.Project(
                    os.path.join(test_location, directory, "right_shift_signed_calls"), auto_load_libs=False
                )
                cfg = project.analyses.CFGFast(normalize=True)
                source = cfg.kb.functions[f"signed_status{width}"]
                prototype = SimTypeFunction([], type_class(signed=True)).with_arch(project.arch)
                assert isinstance(prototype, SimTypeFunction)
                source.prototype = prototype
                source.calling_convention = project.factory.cc()
                result = project.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(
                    cfg.kb.functions[f"logical{width}"], cfg=cfg.model
                )
                assert result.codegen is not None and result.codegen.text is not None
                text = result.codegen.text
                cast = type_class(signed=False).c_repr()
                assert f"({cast})(signed_status{width}()) >> {width - 1}" in text
                assert text.count(f"signed_status{width}(") == 1
                assert source.prototype == prototype
                assert not result.structuring_failures


class TestDivisionRendering(unittest.TestCase):
    def test_division_by_constant_keeps_the_operand_signedness(self):
        arch = archinfo.ArchAMD64()
        codegen = SimpleNamespace(
            project=SimpleNamespace(arch=arch),
            cstyle_null_cmp=False,
            next_ident=lambda name: name,
            next_node_idx=lambda: 0,
        )
        for op, signed in itertools.product(("Div", "Mod"), (False, True)):
            with self.subTest(op=op, signed=signed):
                operand = _RenderedExpression("value", SimTypeInt(signed=signed).with_arch(arch), codegen=codegen)
                constant = CConstant(3, SimTypeInt(signed=False).with_arch(arch), codegen=codegen)
                expression = CBinaryOp(op, operand, constant, codegen=codegen)
                assert int_operand_signedness(expression) == signed

    def test_division_signedness_is_local_to_the_operands(self):
        for type_class, signed, code in (
            (SimTypeInt, True, "89f899f7fe"),
            (SimTypeInt, False, "89f831d2f7f6"),
            (SimTypeLongLong, True, "4889f8489948f7fe"),
            (SimTypeLongLong, False, "4889f831d248f7f6"),
        ):
            for op in ("/", "%"):
                with self.subTest(type_class=type_class, signed=signed, op=op):
                    tail = "" if op == "/" else "89d0" if type_class is SimTypeInt else "4889d0"
                    project = angr.load_shellcode(bytes.fromhex(code + tail + "c3"), arch="amd64")
                    cfg = project.analyses.CFGFast(normalize=True)
                    func = cfg.functions[0]
                    ty = type_class(signed=not signed)
                    prototype = SimTypeFunction([ty, ty], ty).with_arch(project.arch)
                    func.prototype = prototype
                    func.prototype_source = PrototypeSource.USER
                    func.calling_convention = project.factory.cc()
                    result = project.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(func, cfg=cfg.model)
                    assert result.codegen is not None and result.codegen.text is not None
                    cast = type_class(signed=signed).c_repr()
                    assert f"return ({cast})a0 {op} ({cast})a1;" in result.codegen.text
                    assert func.prototype == prototype
                    assert not result.structuring_failures

    def test_signed_division_with_computed_divisor(self):
        # issue 7826: mov ecx, [rsi]; mov eax, edi; cdq; and ecx, 127; sub ecx, 350606; idiv ecx
        for op, tail in (("/", "c3"), ("%", "89d0c3")):
            with self.subTest(op=op):
                code = bytes.fromhex("8b0e89f89983e17f81e98e590500f7f9" + tail)
                project = angr.load_shellcode(code, arch="amd64")
                cfg = project.analyses.CFGFast(normalize=True)
                result = project.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(0, cfg=cfg.model)
                assert result.codegen is not None and result.codegen.text is not None
                assert "_start(int a0, unsigned int *a1)" in result.codegen.text
                assert f"return a0 {op} (int)((*a1 & 127) - 350606);" in result.codegen.text
                assert not result.structuring_failures

    def test_signed_division_in_loop_condition(self):
        project = angr.Project(
            os.path.join(test_location, "x86_64", "decompiler", "division_signedness_sites"), auto_load_libs=False
        )
        cfg = project.analyses.CFGFast(normalize=True)
        result = project.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(
            cfg.functions["sdiv_in_condition"], cfg=cfg.model
        )
        assert result.codegen is not None and result.codegen.text is not None
        assert "sdiv_in_condition(int a0, int a1)" in result.codegen.text
        assert "i < a0 / a1;" in result.codegen.text
        assert not result.structuring_failures

    def test_zero_extended_argument_keeps_signed_divisor(self):
        # the divisor is still in edi at the call to sink, so it is also passed as a 64-bit argument
        project = angr.Project(
            os.path.join(test_location, "x86_64", "decompiler", "division_signedness_sites"), auto_load_libs=False
        )
        cfg = project.analyses.CFGFast(normalize=True)
        result = project.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(
            cfg.functions["sdiv_global_divisor"], cfg=cfg.model
        )
        assert result.codegen is not None and result.codegen.text is not None
        assert "extern int divisor;" in result.codegen.text
        # the divisor is read before the call to sink, so it is kept in a variable
        m = re.search(
            r"^    (\w+) = divisor;\n    sink\(.*\);\n    return a0 / \1;$", result.codegen.text, re.MULTILINE
        )
        assert m is not None, result.codegen.text
        assert re.search(rf"^    int {m.group(1)};", result.codegen.text, re.MULTILINE) is not None
        assert not result.structuring_failures


class TestPointerSignedCompare(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        project = angr.load_shellcode(b"\xc3", arch="amd64")
        cfg = project.analyses.CFGFast(normalize=True)
        codegen = project.analyses.Decompiler(0, cfg=cfg.model).codegen
        assert isinstance(codegen, CStructuredCodeGenerator)
        cls.codegen = codegen

    def _cmp(self, op: str, lhs: CExpression, rhs: CExpression, signed: bool) -> str:
        cg = self.codegen
        lhs, rhs = cg._compare_operands(lhs, rhs, 64, signed)
        expr = CBinaryOp(op, lhs, rhs, signed=signed, codegen=cg)
        return MakeTypecastsImplicit().handle(expr).c_repr()

    def test_a_pointer_under_a_signed_compare_is_cast(self):
        cg = self.codegen
        arch = cg.project.arch
        void_p = SimTypePointer(SimTypeBottom(label="void")).with_arch(arch)
        ull = SimTypeLongLong(signed=False).with_arch(arch)
        p = CVariable(SimRegisterVariable(0, 8, name="p"), variable_type=void_p, codegen=cg)
        q = CVariable(SimRegisterVariable(8, 8, name="q"), variable_type=void_p, codegen=cg)
        u = CVariable(SimRegisterVariable(16, 8, name="u"), variable_type=ull, codegen=cg)

        def null():
            return CConstant(0, void_p, codegen=cg)

        assert self._cmp("CmpLT", p, null(), True) == "(long long)p < 0"
        assert self._cmp("CmpGT", p, CConstant(2**64 - 1, void_p, codegen=cg), True) == "(long long)p > -0x1"
        # we print two pointers of one type as written, and we cast two pointers of different types
        assert self._cmp("CmpLT", p, q, True) == "p < q"
        char_p = SimTypePointer(SimTypeChar()).with_arch(arch)
        s = CVariable(SimRegisterVariable(24, 8, name="s"), variable_type=char_p, codegen=cg)
        assert self._cmp("CmpLT", p, s, True) == "(long long)p < (long long)s"
        p_plus_u = CBinaryOp("Add", p, u, codegen=cg)
        assert self._cmp("CmpLT", p_plus_u, CConstant(0, ull, codegen=cg), True) == "(long long)(p + u) < 0"
        p_minus_q = CBinaryOp("Sub", p, q, codegen=cg)
        assert self._cmp("CmpLT", p_minus_q, CConstant(0, ull, codegen=cg), True) == "(long long)(p - q) < 0"

    def test_a_pointer_under_an_unsigned_compare_is_left_alone(self):
        cg = self.codegen
        void_p = SimTypePointer(SimTypeBottom(label="void")).with_arch(cg.project.arch)
        p = CVariable(SimRegisterVariable(0, 8, name="p"), variable_type=void_p, codegen=cg)
        q = CVariable(SimRegisterVariable(8, 8, name="q"), variable_type=void_p, codegen=cg)
        assert self._cmp("CmpLT", p, q, False) == "p < q"
        assert self._cmp("CmpLT", p, CConstant(0, void_p, codegen=cg), False) == "p < NULL"


class TestStoreWidth(unittest.TestCase):
    """A store's emitted C must write as many bytes as the AIL store writes."""

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        codegen = proj.analyses.Decompiler(cfg.functions["main"], cfg=cfg).codegen
        assert isinstance(codegen, CStructuredCodeGenerator)
        cls.codegen = codegen

    def _dst_bits(self, idx: int, value_type, value_bits: int, size: int) -> int:
        # the destination is what _access renders as *(T*)addr, so its type is the width written
        data = Expr.Const(idx, 0, value_bits, type=value_type)
        stmt = Stmt.Store(idx, Expr.Const(idx, 0x400000, 64), data, size, "Iend_LE")
        assignment = self.codegen._handle(stmt, is_expr=False)
        assert isinstance(assignment, CAssignment)
        assert assignment.lhs.type is not None
        return assignment.lhs.type.size

    def test_value_typed_narrower_than_the_store(self):
        assert self._dst_bits(1, SimTypeInt(signed=False), 64, 8) == 64

    def test_value_typed_wider_than_the_store(self):
        assert self._dst_bits(2, SimTypeLongLong(signed=False), 8, 1) == 8

    def test_value_with_no_inferred_type(self):
        assert self._dst_bits(3, SimTypeBottom(), 128, 16) == 128

    def test_value_typed_correctly_is_left_alone(self):
        assert self._dst_bits(4, SimTypeLongLong(signed=False), 64, 8) == 64


class TestClassDefinitionRendering(unittest.TestCase):
    """How type_to_c_repr_chunks spells the class-key of a rendered C++ class definition."""

    @staticmethod
    def _render(ty) -> str:
        return "".join(text for text, _ in type_to_c_repr_chunks(ty, full=True))

    def test_elaborated_class_name_keeps_one_class_key(self):
        # angr's own C++ parser keeps the class-key in the name on its class branch, so the
        # definition used to come out as "class class DemoNs::DemoType".
        decls, _ = parse_cpp_file("void f(class DemoNs::DemoType *p);", with_param_names=True)
        assert decls is not None
        prototype = decls["f"]
        assert isinstance(prototype, SimTypeFunction)
        pointer = prototype.args[0]
        assert isinstance(pointer, SimTypePointer)
        ty = pointer.pts_to
        assert isinstance(ty, SimCppClass)
        assert ty.name == "class DemoNs::DemoType"
        assert self._render(ty) == "class DemoNs::DemoType {\n} DemoNs::DemoType;\n\n"

    def test_plain_class_name_is_unchanged(self):
        ty = SimCppClass(unique_name="DemoNs::DemoType", name="DemoNs::DemoType", members={"x": SimTypeInt()})
        assert self._render(ty) == "class DemoNs::DemoType {\n    int x;\n} DemoNs::DemoType;\n\n"


class TestAnonymousAggregateRendering(unittest.TestCase):
    """How type_to_c_repr_chunks renders anonymous aggregates that contain themselves."""

    @staticmethod
    def _render(ty) -> str:
        return "".join(text for text, _ in type_to_c_repr_chunks(ty, full=True))

    def test_nested_anonymous_structs_are_rendered_inline(self):
        inner = SimStruct({"x": SimTypeInt()}, name="<anon>")
        middle = SimStruct({"deep": inner}, name="<anon>")
        outer = SimStruct({"mid": middle, "y": SimTypeInt()}, name="outer")
        assert self._render(outer) == (
            "typedef struct outer {\n"
            "    struct {\n"
            "        struct {\n"
            "            int x;\n"
            "        } deep;\n"
            "    } mid;\n"
            "    int y;\n"
            "} outer;\n\n"
        )

    def test_a_reused_anonymous_struct_is_rendered_in_full_each_time(self):
        # only the enclosing aggregates count as a cycle: the same object used by two sibling
        # fields is rendered twice, in full
        anon = SimStruct({"x": SimTypeInt()}, name="<anon>")
        outer = SimStruct({"a": anon, "b": anon}, name="outer")
        assert self._render(outer) == (
            "typedef struct outer {\n"
            "    struct {\n"
            "        int x;\n"
            "    } a;\n"
            "    struct {\n"
            "        int x;\n"
            "    } b;\n"
            "} outer;\n\n"
        )

    def test_self_referential_anonymous_struct_terminates(self):
        # Type inference can hand codegen an anonymous aggregate that reaches itself. Anonymous
        # aggregates are rendered inline, so there is no name to refer back to and the render
        # descended until the interpreter stopped it.
        anon = SimStruct({}, name="<anon>")
        anon.fields["loop"] = anon
        anon.fields["x"] = SimTypeInt()
        outer = SimStruct({"mid": anon}, name="outer")
        assert self._render(outer) == (
            "typedef struct outer {\n"
            "    struct {\n"
            "        struct { /* recursive */ } loop;\n"
            "        int x;\n"
            "    } mid;\n"
            "} outer;\n\n"
        )

    def test_self_referential_anonymous_union_terminates(self):
        anon = SimUnion({}, name="<anon>")
        anon.members["loop"] = anon
        anon.members["x"] = SimTypeInt()
        outer = SimStruct({"mid": anon}, name="outer")
        assert self._render(outer) == (
            "typedef struct outer {\n"
            "    union {\n"
            "        union { /* recursive */ } loop;\n"
            "        int x;\n"
            "    } mid;\n"
            "} outer;\n\n"
        )


class TestMultiRegisterReturn(unittest.TestCase):
    """A return value the calling convention splits across registers must reach the C in one piece."""

    # _handle memoizes on the AIL node, so every node any test builds needs an idx of its own
    _idx = itertools.count(1)

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        codegen = proj.analyses.Decompiler(cfg.functions["main"], cfg=cfg).codegen
        assert isinstance(codegen, CStructuredCodeGenerator)
        cls.codegen = codegen

    def setUp(self):
        self._original_prototype = self.codegen._func.prototype

    def tearDown(self):
        self.codegen._func.prototype = self._original_prototype

    def _set_returnty(self, returnty) -> None:
        self.codegen._func.prototype = SimTypeFunction([], returnty)

    def _render(self, *pieces: Expr.Expression) -> str:
        stmt = Stmt.Return(next(self._idx), list(pieces))
        rendered = self.codegen._handle(stmt, is_expr=False)
        assert isinstance(rendered, CReturn)
        return rendered.c_repr().strip()

    def _const(self, value: int, bits: int) -> Expr.Const:
        return Expr.Const(next(self._idx), value, bits, type=SimTypeNum(bits, signed=False))

    def test_no_return_expression_is_a_bare_return(self):
        assert self._render() == "return;"

    def test_one_return_expression_is_unchanged(self):
        assert self._render(self._const(1, 64)) == "return 1;"

    def test_two_registers_are_concatenated_most_significant_first(self):
        # SimComboArg lists its locations least significant first, so the second expression is the high half
        # and Concat, which puts the high half first, takes it first.
        self._set_returnty(SimTypeNum(128, signed=True))
        assert self._render(self._const(1, 64), self._const(2, 64)) == "return CONCAT(2, 1);"

    def test_more_than_two_pieces_are_all_placed(self):
        self._set_returnty(SimTypeNum(96, signed=True))
        assert (
            self._render(self._const(1, 32), self._const(2, 32), self._const(3, 32))
            == "return CONCAT(3, CONCAT(2, 1));"
        )

    def test_an_aggregate_return_type_keeps_the_old_conservative_behaviour(self):
        # a homogeneous float aggregate spread over several registers is not a scalar with a high and a low
        # half, so the pieces must not be concatenated. angr/angr#6851 tracks carrying those through as one
        # typed value.
        self._set_returnty(SimStruct({"a": SimTypeFloat(), "b": SimTypeFloat()}))
        with self.assertLogs("angr.analyses.decompiler.structured_codegen.c", level="WARNING"):
            assert self._render(self._const(1, 32), self._const(2, 32)) == "return 1;"

    def test_a_return_type_that_does_not_account_for_every_piece_keeps_the_old_behaviour(self):
        # the decompiler rewrites the prototype after ReturnMaker has filled the return expressions in, so a
        # 64-bit return type beside two 64-bit expressions means the extra expression is not part of it.
        self._set_returnty(SimTypeLongLong(signed=False))
        with self.assertLogs("angr.analyses.decompiler.structured_codegen.c", level="WARNING"):
            assert self._render(self._const(1, 64), self._const(2, 64)) == "return 1;"

    def test_a_missing_prototype_keeps_the_old_behaviour(self):
        self.codegen._func.prototype = None
        with self.assertLogs("angr.analyses.decompiler.structured_codegen.c", level="WARNING"):
            assert self._render(self._const(1, 64), self._const(2, 64)) == "return 1;"


class TestMultiRegisterReturnEndToEnd(unittest.TestCase):
    """The two-word value a Go function returns in rax:rbx must survive into the C."""

    def test_a_two_word_go_return_keeps_its_high_half(self):
        # runtime.decoderune is Go's func decoderune(s string, k int) (r rune, size int). It recovers a 128-bit
        # return type, so SimCC.return_val answers SimComboArg([<rax>, <rbx>]) and ReturnMaker gives every return
        # two expressions. The C used to declare int128_t and return only rax, losing every decoded size.
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "131252a8059fdbb12d77cd4711e597c45bb48e6d4bc3ddc808697a5e0488ff2c"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        # decoderune plus one of its callers: the return type comes out of call-site analysis, so a region
        # holding the function alone recovers it as void
        cfg = proj.analyses.CFGFast(
            show_progressbar=not WORKER,
            fail_fast=True,
            normalize=True,
            start_at_entry=False,
            regions=[(0x45B220, 0x45B220 + 0x200), (0x4ADEE0, 0x4ADEE0 + 0x200)],
        )
        func = cfg.functions[0x45B220]
        dec = proj.analyses.Decompiler(func, cfg=cfg)
        assert dec.codegen is not None
        print_decompilation_result(dec)

        prototype = func.prototype
        assert prototype is not None and prototype.returnty is not None
        assert prototype.returnty.size == 128
        cc = func.calling_convention
        assert cc is not None
        return_val = cc.return_val(prototype.returnty)
        assert isinstance(return_val, SimComboArg)
        assert len(return_val.locations) == 2

        # every return carries the second location's value instead of dropping it
        text = dec.codegen.text or ""
        returns = [line.strip() for line in text.splitlines() if line.strip().startswith("return ")]
        assert len(returns) == 6
        for line in returns:
            assert re.match(r"^return CONCAT\(.+, .+\);$", line), line
        # decoderune's error path is Go's `return RuneError, 1`, so rax holds 0xfffd and rbx the size.
        # rbx is the second location, which is the high half, so it is the first operand.
        assert "return CONCAT(a2 + 1, 0xfffd);" in text, text


if __name__ == "__main__":
    unittest.main()


class TestSimpleCastQualification(unittest.TestCase):
    def test_sizeless_types_do_not_qualify_but_pointers_still_do(self):
        # a SimTypeNum without a size asserted when asked for one (git merge_ort_nonrecursive_internal); the
        # register-sized types take their size from the architecture, so a stored-size rule would have rejected
        # every pointer-integer cast
        arch = archinfo.ArchAMD64()
        ptr = SimTypePointer(SimTypeInt()).with_arch(arch)
        longlong = SimTypeLongLong().with_arch(arch)
        assert qualifies_for_simple_cast(ptr, longlong)
        assert qualifies_for_simple_cast(SimTypeNum(64).with_arch(arch), ptr)
        assert not qualifies_for_simple_cast(SimTypeInt().with_arch(arch), ptr)
        # SimTypeNum(None): the constructor is annotated int, so the size is cleared after construction
        sizeless = SimTypeNum(64)
        sizeless._size = None
        sizeless = sizeless.with_arch(arch)
        assert not qualifies_for_simple_cast(sizeless, longlong)
        assert not qualifies_for_simple_cast(longlong, sizeless)


class TestCommonType(unittest.TestCase):
    def test_a_floating_point_operand_makes_the_result_floating_point(self):
        # C11 6.3.1.8. SimTypeFloat reports signed=True, so the integer rules alone would type (unsigned int, float)
        # as unsigned int
        arch = archinfo.ArchX86()
        uint = SimTypeInt(signed=False).with_arch(arch)
        sint = SimTypeInt().with_arch(arch)
        ulonglong = SimTypeLongLong(signed=False).with_arch(arch)
        flt = SimTypeFloat().with_arch(arch)
        dbl = SimTypeDouble().with_arch(arch)
        cases = [
            (uint, flt, flt),
            (flt, uint, flt),
            (sint, flt, flt),
            (flt, sint, flt),
            (ulonglong, flt, flt),
            (flt, dbl, dbl),
            (dbl, flt, dbl),
            (dbl, uint, dbl),
        ]
        for lhs, rhs, expected in cases:
            common = CBinaryOp.compute_common_type("Mul", lhs, rhs)
            assert common is expected, (lhs, rhs, common)
        assert CBinaryOp.compute_common_type("Mul", uint, sint) is uint

    def test_floating_point_addition_is_not_pointer_arithmetic(self):
        arch = archinfo.ArchX86()
        ptr = SimTypePointer(SimTypeInt().with_arch(arch)).with_arch(arch)
        sint = SimTypeInt().with_arch(arch)
        for op in ("Add", "Sub"):
            assert CBinaryOp.compute_common_type(op, ptr, sint) is ptr
        for op in ("AddF", "SubF"):
            assert not isinstance(CBinaryOp.compute_common_type(op, ptr, sint), SimTypePointer)

    def test_a_double_minus_an_integer_is_stored_as_a_double(self):
        # restore_fx subtracts an operand typed unsigned long long from the double g_acc and stores the difference
        # back; an integer type for the difference would write the store through *(unsigned long long *)&g_acc
        proj = angr.Project(os.path.join(test_location, "decompiler_fp", "x87_env_amd64"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(cfg.functions["restore_fx"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "\n    g_acc = g_acc - " in text, text
        assert "*(unsigned long long *)&g_acc" not in text, text


class TestTypeLayoutKey(unittest.TestCase):
    """
    type_layout_key() keys a type by its memory layout so that struct definitions are emitted in an order that is
    deterministic and survives renames.
    """

    @staticmethod
    def _struct(name: str, fields: dict, arch) -> SimStruct:
        s = SimStruct(fields, name=name)
        s._arch = arch
        return s

    def test_shared_members_do_not_blow_up(self):
        # the key used to enumerate every path through the type graph, so a struct whose two fields point at the
        # same struct cost 2**depth
        arch = archinfo.ArchAMD64()
        cur: SimType = self._struct("leaf", {"a": SimTypeInt().with_arch(arch)}, arch)
        for i in range(25):
            ptr = SimTypePointer(cur)
            ptr._arch = arch
            cur = self._struct(f"s{i}", {"x": ptr, "y": ptr}, arch)

        start = time.time()
        key = type_layout_key(cur)
        assert time.time() - start < 5
        assert len(key) < 200

    def test_mutually_recursive_structs_do_not_blow_up(self):
        # ... and every simple path through a cycle, which is worse: a clique of n structs cost about n!
        arch = archinfo.ArchAMD64()
        structs = [self._struct(f"c{i}", {}, arch) for i in range(25)]
        for s in structs:
            for j, other in enumerate(structs):
                ptr = SimTypePointer(other)
                ptr._arch = arch
                s.fields[f"f{j}"] = ptr

        start = time.time()
        keys = [type_layout_key(s) for s in structs]
        assert time.time() - start < 5
        # these structs are isomorphic, so they all key the same
        assert len(set(keys)) == 1

    def test_key_ignores_names_but_not_layout(self):
        arch = archinfo.ArchAMD64()
        a = self._struct("alpha", {"x": SimTypeInt().with_arch(arch), "y": SimTypeInt().with_arch(arch)}, arch)
        renamed = self._struct("zulu", {"p": SimTypeInt().with_arch(arch), "q": SimTypeInt().with_arch(arch)}, arch)
        different = self._struct("alpha", {"x": SimTypeLongLong().with_arch(arch)}, arch)

        assert type_layout_key(a) == type_layout_key(renamed)
        assert type_layout_key(a) != type_layout_key(different)

    def test_key_does_not_depend_on_visit_order(self):
        arch = archinfo.ArchAMD64()
        structs = []
        for i in range(5):
            inner = self._struct(f"inner{i}", {"v": SimTypeInt().with_arch(arch)}, arch)
            ptr = SimTypePointer(inner)
            ptr._arch = arch
            structs.append(self._struct(f"outer{i}", {"p": ptr}, arch))

        forward = [type_layout_key(s) for s in structs]
        backward = [type_layout_key(s) for s in reversed(structs)]
        assert backward[::-1] == forward


class TestArrayReturnType(unittest.TestCase):
    """C has no array return type, so the C view adjusts one to a pointer."""

    arch = archinfo.ArchAMD64()

    def test_a_scalar_return_type_is_handed_back_unchanged(self):
        ty = SimTypeInt(signed=False).with_arch(self.arch)
        assert c_return_type(ty) is ty

    def test_a_pointer_return_type_is_handed_back_unchanged(self):
        ty = SimTypePointer(SimTypeInt()).with_arch(self.arch)
        assert c_return_type(ty) is ty

    def test_an_array_return_type_becomes_a_pointer_to_its_element(self):
        # the extent of an array is written after the declared name, which in a return type is
        # where the function name goes
        ty = SimTypeArray(SimTypeInt(signed=False), 2).with_arch(self.arch)
        adjusted = c_return_type(ty)
        assert isinstance(adjusted, SimTypePointer)
        assert adjusted.c_repr(name="") == "unsigned int *"
        assert adjusted._arch is self.arch

    def test_an_array_of_a_named_element_keeps_the_element(self):
        ty = SimTypeArray(SimTypeChar(), 16).with_arch(self.arch)
        assert c_return_type(ty).c_repr(name="") == "char *"

    def test_a_nested_array_reaches_the_innermost_element(self):
        # SimTypePointer renders a pointer to an array without the star, so decaying one dimension
        # would print an array again
        ty = SimTypeArray(SimTypeArray(SimTypeInt(signed=False), 3), 2).with_arch(self.arch)
        adjusted = c_return_type(ty)
        assert isinstance(adjusted, SimTypePointer)
        assert isinstance(adjusted.pts_to, SimTypeInt)
        assert adjusted.c_repr(name="") == "unsigned int *"

    def test_a_length_less_array_still_becomes_a_pointer(self):
        ty = SimTypeArray(SimTypeInt(signed=False)).with_arch(self.arch)
        assert c_return_type(ty).c_repr(name="") == "unsigned int *"

    def test_a_handle_out_parameter_slot_is_returned_by_value(self):
        # sub_141e0 passes a 24-byte stack slot to ObOpenObjectByPointer as its PHANDLE out-parameter and returns
        # the handle it received. The slot used to be typed HANDLE[3] (and the function rendered as returning
        # HANDLE *); the out-parameter's pointee types the slot as one HANDLE. Nothing here injects the type.
        proj = angr.Project(os.path.join(test_location, "x86_64", "windows", "dirtymoe.sys"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(recover_variables=True, cfg=cfg.model)
        func = cfg.functions[0x141E0]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None
        prototype = func.prototype
        assert prototype is not None
        assert not isinstance(prototype.returnty, SimTypeArray)

        text = dec.codegen.text or ""
        signature = next(line for line in text.splitlines() if "sub_141e0(" in line)
        assert signature.startswith("HANDLE sub_141e0("), signature
        m = re.search(r"HANDLE (\w+);  // \[bp-0x18\]", text)
        assert m is not None, text
        assert f"return {m.group(1)};" in text, text


class TestLogicalChainCollapsing(unittest.TestCase):
    def test_logical_operators_do_not_collapse(self):
        # close_stdout: `if (a != 0 && (b == 0 || c != 9))`. The depth cutoff used to turn the condition into `...`;
        # a chain of && and || is long, not deep, and only its operands collapse.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dirname")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x402CB1)
        dec = proj.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(
            cfg.functions[0x402CB1], cfg=cfg.model, expr_collapse_depth=2
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert (
            re.search(r"if \((close_stream\(stdout\)( != 0)?|\.\.\.) && \(\.\.\. \|\| \.\.\.\)\)", dec.codegen.text)
            is not None
        )


class TestPointerStepInCommaExpression(unittest.TestCase):
    def test_pointer_increment_is_scaled_inside_comma_expression(self):
        # arm_mat_trans_f32: the same `p = p + 4` (bytes) on an `unsigned int *` printed as `p + 1` as a statement
        # but as `p + 4` once it was folded into a loop condition's comma expression, because the C AST walkers
        # (PointerArithmeticFixer) never descended into CMultiStatementExpression.
        # We disable LoopConditionMSERewriter to keep the comma expression in the loop condition.
        bin_path = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x803AC99, window=0x400)
        dec = proj.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(
            cfg.functions[0x803AC99], cfg=cfg.model, disable_opts=[LoopConditionMSERewriter]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text

        comma_steps = re.findall(r"\((?:[^()]*, )?(\w+) = (\w+) \+ (\d+)[,)]", text)
        assert comma_steps, "expected a pointer step inside a comma expression"
        for dst, _, step in comma_steps:
            assert re.search(rf"unsigned int \*{dst};", text) is not None
            assert step == "1", f"{dst} stepped by {step} bytes inside the comma expression"
