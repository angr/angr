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
from unittest import mock

import archinfo

import angr
from angr.ailment import Expr, Stmt
from angr.analyses.decompiler.optimization_passes import LoopConditionMSERewriter
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpression,
    CGoto,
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
    c_return_type,
    int_operand_signedness,
    qualifies_for_simple_cast,
    type_layout_key,
    type_to_c_repr_chunks,
)
from angr.analyses.decompiler.variable_map import VariableMap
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
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimUnion,
    TypeRef,
    parse_cpp_file,
)
from angr.sim_variable import SimRegisterVariable, SimStackVariable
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
        codegen = proj.analyses.Decompiler(cfg.functions["main"], cfg=cfg).codegen
        assert isinstance(codegen, CStructuredCodeGenerator)
        cls.codegen = codegen

    def _render(self, from_bits: int, to_bits: int, value: int = 0x1234) -> str:
        conv = Expr.Convert(0, from_bits, to_bits, False, Expr.Const(0, value, from_bits))
        return self.codegen._handle(conv).c_repr()

    def test_truncation_to_unrepresentable_width_is_masked(self):
        # No C type is 5, 3 or 1 bits wide. A cast would round up to the next real type and keep
        # bits the conversion discards, so these have to be spelled as a mask instead.
        assert self._render(32, 5) == "4660 & 31"
        assert self._render(32, 3) == "4660 & 7"
        assert self._render(32, 1) == "4660 & 1"

    def test_truncation_to_representable_width_is_a_cast(self):
        assert self._render(32, 8) == "(char)4660"
        assert self._render(32, 16) == "(unsigned short)4660"

    def test_signed_and_unsigned_short_loads(self):
        # rust_eh_personality reads three offsets using either zero or sign extension.
        path = os.path.join(test_location, "x86_64", "rust", "fmt_arguments", "fmtdemo-1.98.1")
        proj, cfg = load_project_with_scoped_cfg(
            path, 0x420390, expand_call_tree=False, project_kwargs={"auto_load_libs": False}
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x420390], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text
        assert re.search(r"case 2:(?:\s+\w+ = \(unsigned short\)\*\(short \*\)[^;]+;){3}", text)
        assert re.search(r"case 10:(?:\s+\w+ = \*\(short \*\)[^;]+;){3}", text)

    def test_negative_index_offset_requires_integer_promotion(self):
        gen = self.codegen
        elem = SimTypeInt().with_arch(gen.project.arch)
        ptr = CVariable(SimRegisterVariable(0, 8, name="p"), variable_type=SimTypePointer(elem), codegen=gen)

        def read(ty, offset, base: CExpression = ptr):
            index = CVariable(SimRegisterVariable(8, ty.size // 8, name="i"), variable_type=ty, codegen=gen)
            scaled = CBinaryOp("Mul", index, CConstant(4, elem, codegen=gen), codegen=gen)
            addr = CBinaryOp("Add", base, scaled, codegen=gen)
            addr = CBinaryOp("Sub", addr, CConstant(offset, elem, codegen=gen), codegen=gen)
            return gen._access(addr, elem, False).c_repr()

        byte = SimTypeChar(signed=False).with_arch(gen.project.arch)
        assert read(byte, 4) == "p[i - 1]"
        assert "p[" not in read(byte, 1)
        assert "p[" not in read(byte, 1 << 33)
        unsigned = SimTypeInt(signed=False).with_arch(gen.project.arch)
        assert "p[" not in read(unsigned, 4)

        # With i = j = 0, &p[j] - 1 is p - 1, but j + (i - 1) wraps to UINT_MAX.
        j = CVariable(SimRegisterVariable(16, 4, name="j"), variable_type=unsigned, codegen=gen)
        base = CUnaryOp("Reference", CIndexedVariable(ptr, j, codegen=gen), codegen=gen)
        assert "&p[j]" in read(byte, 4, base)

    def test_zero_extended_byte_in_comparison(self):
        load = Expr.Load(0, Expr.Const(1, 0x601080, 64), 1, "Iend_LE")
        extended = Expr.Convert(2, 8, 32, False, load)
        cmp = Expr.BinaryOp(3, Expr.BinaryOpKind.CmpEQ, [extended, Expr.Const(4, 200, 32)], False)
        expr = MakeTypecastsImplicit().handle(self.codegen._handle(cmp))
        assert "(uint8_t)" in expr.c_repr()

    def test_widened_comparison_has_no_byte_cast(self):
        a = Expr.Const(0, 1, 32)
        b = Expr.Const(1, 2, 32)
        cmp = Expr.BinaryOp(2, Expr.BinaryOpKind.CmpLT, [a, b], False)
        expr = self.codegen._handle(Expr.Convert(3, 1, 32, False, cmp))
        assert "uint8_t" not in MakeTypecastsImplicit().handle(expr).c_repr()

    def test_extensions_of_an_unsigned_char(self):
        # An unsigned char prints as char, which angr and x86-64 compilers read as signed. A zero extension needs
        # (uint8_t); a sign extension, such as movsx rdx, bl before add rdx, -6, must not get one.
        gen = self.codegen
        uchar = SimTypeChar(signed=False).with_arch(gen.project.arch)
        schar = SimTypeChar(signed=True).with_arch(gen.project.arch)
        wide = SimTypeLongLong().with_arch(gen.project.arch)
        c = CVariable(SimRegisterVariable(0, 1, name="c"), variable_type=uchar, codegen=gen)
        y = CVariable(SimRegisterVariable(8, 8, name="y"), variable_type=wide, codegen=gen)
        for signed in (True, False):
            with self.subTest(signed=signed):
                byte = CTypeCast(uchar, schar, c, codegen=gen) if signed else c
                extended = CTypeCast(schar if signed else uchar, wide, byte, codegen=gen)
                diff = CBinaryOp("Sub", extended, CConstant(6, wide, codegen=gen), codegen=gen)
                text = MakeTypecastsImplicit().handle(CAssignment(y, diff, codegen=gen)).rhs.c_repr()
                assert ("uint8_t" in text) is not signed, text

    def test_wider_read_of_an_unsigned_char_variable(self):
        # A 64-bit vvar can map to a variable of one byte, and ldr x3, [sp, #0x1c0] then reads the whole slot. The
        # printer forces a cast to the vvar's width. That cast widens no byte, so it must not become (uint8_t).
        gen = self.codegen
        uchar = SimTypeChar(signed=False).with_arch(gen.project.arch)
        wide = SimTypeLongLong(signed=False).with_arch(gen.project.arch)
        slot = Expr.VirtualVariable(0, 0x7FFF, 64, Expr.VirtualVariableCategory.STACK, oident=-0x40)
        variables = VariableMap()
        variables.set_variable(slot, SimStackVariable(-0x40, 1, name="v"))
        with (
            mock.patch.object(gen, "_variable_map", variables),
            mock.patch.object(gen, "_get_variable_type", return_value=uchar),
            mock.patch.object(gen, "_variables_in_use", {}),
        ):
            read = gen._handle(slot)
        assert isinstance(read, CTypeCast) and read.dst_type.size == 64
        y = CVariable(SimRegisterVariable(8, 8, name="y"), variable_type=wide, codegen=gen)
        text = MakeTypecastsImplicit().handle(CAssignment(y, read, codegen=gen)).c_repr()
        assert "uint8_t" not in text, text

    def test_unsigned_char_below_0x80(self):
        # c & 7 is between 0 and 7, which a byte holds the same signed or unsigned, so its extension needs no
        # (uint8_t). The value of c & 0x80 does need it.
        gen = self.codegen
        uchar = SimTypeChar(signed=False).with_arch(gen.project.arch)
        wide = SimTypeLongLong().with_arch(gen.project.arch)
        c = CVariable(SimRegisterVariable(0, 1, name="c"), variable_type=uchar, codegen=gen)
        y = CVariable(SimRegisterVariable(8, 8, name="y"), variable_type=wide, codegen=gen)
        for mask, cast in ((7, False), (0x80, True)):
            with self.subTest(mask=mask):
                masked = CBinaryOp("And", c, CConstant(mask, uchar, codegen=gen), codegen=gen)
                extended = CTypeCast(uchar, wide, masked, codegen=gen)
                text = MakeTypecastsImplicit().handle(CAssignment(y, extended, codegen=gen)).rhs.c_repr()
                assert ("uint8_t" in text) is cast, text

    def test_switch_on_an_unsigned_char(self):
        # When every label is below 0x80, a byte reaches the same case whichever way C extends it, and every other
        # byte goes to the default, so the switch needs no (uint8_t). A label of 0x80 or more does need it.
        gen = self.codegen
        uchar = SimTypeChar(signed=False).with_arch(gen.project.arch)
        c = CVariable(SimRegisterVariable(0, 1, name="c"), variable_type=uchar, codegen=gen)
        for labels, expected in (((10, (35, 0x7F)), "c"), ((10, 0x80), "(uint8_t)c")):
            with self.subTest(labels=labels):
                extended = CTypeCast(uchar, SimTypeInt().with_arch(gen.project.arch), c, codegen=gen)
                cases = [(label, CStatements([], codegen=gen)) for label in labels]
                switch = CSwitchCase(extended, cases, None, codegen=gen)
                assert MakeTypecastsImplicit().handle(switch).switch.c_repr() == expected

    def test_unsigned_char_in_a_signed_compare(self):
        # BZ2_decompress zero-extends a byte and then compares it signed (movzx; cmp; jge). A signed compare visits
        # its operands again after the (uint8_t) is inserted, and the (uint8_t) must stay.
        gen = self.codegen
        uchar = SimTypeChar(signed=False).with_arch(gen.project.arch)
        sint = SimTypeInt(signed=True).with_arch(gen.project.arch)
        uint = SimTypeInt(signed=False).with_arch(gen.project.arch)
        for signed in (True, None):
            with self.subTest(signed=signed):
                c = CVariable(SimRegisterVariable(0, 1, name="c"), variable_type=uchar, codegen=gen)
                v = CVariable(SimRegisterVariable(8, 4, name="v"), variable_type=sint, codegen=gen)
                operand = CTypeCast(uint, sint, CTypeCast(uchar, uint, c, codegen=gen), codegen=gen)
                cmp = CBinaryOp("CmpLT", v, operand, signed=signed, codegen=gen)
                assert MakeTypecastsImplicit().handle(cmp).c_repr() == "v < (uint8_t)c"

    def test_widening_logical_and_bitwise_negation(self):
        # !x is always zero or one, but (int)~x can be negative even when x is unsigned.
        x = CVariable(SimRegisterVariable(0, 4, name="x"), variable_type=SimTypeInt(signed=False), codegen=self.codegen)
        y = CVariable(SimRegisterVariable(8, 8, name="y"), variable_type=SimTypeLongLong(), codegen=self.codegen)
        for op, expected in (("Not", "!x"), ("BitwiseNeg", "(int)~x")):
            with self.subTest(op=op):
                unary = CUnaryOp(op, x, codegen=self.codegen)
                signed = CTypeCast(None, SimTypeInt(), unary, codegen=self.codegen)
                assignment = CAssignment(y, signed, codegen=self.codegen)
                assert MakeTypecastsImplicit().handle(assignment).rhs.c_repr() == expected

    def test_assignment_without_a_destination_type_keeps_truncation(self):
        x = CVariable(SimRegisterVariable(0, 8, name="x"), variable_type=SimTypeLongLong(), codegen=self.codegen)
        y = CVariable(SimRegisterVariable(8, 8, name="y"), codegen=self.codegen)
        narrow = CTypeCast(None, SimTypeInt(), x, codegen=self.codegen)
        wide = CTypeCast(None, SimTypeLongLong(), narrow, codegen=self.codegen)
        assignment = CAssignment(y, wide, codegen=self.codegen)
        assert MakeTypecastsImplicit().handle(assignment).rhs.c_repr() == "(int)x"

    def test_wide_stack_slot_with_byte_alias(self):
        # A byte alias and a whole-word access can share a stack offset. A signed int is not a byte alias.
        for size, ty, expected in ((1, SimTypeChar(), "unsigned long long"), (4, SimTypeInt(), "int")):
            alias = SimStackVariable(-8, size, name="slot")
            word = SimStackVariable(-8, 8, name="word")
            entries = []
            for var, t in ((alias, ty), (word, SimTypeLongLong(signed=False))):
                bound = t.with_arch(self.codegen.project.arch)
                entries.append((CVariable(var, variable_type=bound, codegen=self.codegen), bound))
            func = self.codegen.cfunc
            assert func is not None
            old_vars = func.unified_local_vars
            try:
                func.unified_local_vars = {alias: entries}
                text = "".join(chunk for chunk, _ in func.variable_list_repr_chunks())
                assert text.strip().startswith(f"{expected} slot;")
            finally:
                func.unified_local_vars = old_vars

    def test_sign_extension_before_increment(self):
        # The addition is 64-bit even when the literal 1 would fit in an int.
        ty = SimTypeInt(signed=False).with_arch(self.codegen.project.arch)
        var = CVariable(SimRegisterVariable(0, 4, name="x"), variable_type=ty, codegen=self.codegen)
        signed = CTypeCast(None, SimTypeInt(), var, codegen=self.codegen)
        wide = CTypeCast(None, SimTypeLongLong(), signed, codegen=self.codegen)
        one = CConstant(1, wide.type, codegen=self.codegen)
        add = CBinaryOp("Add", wide, one, codegen=self.codegen)
        assert MakeTypecastsImplicit().handle(add).c_repr() == "(long long)(int)x + 1"

    def test_extend_both_concatenated_lanes(self):
        lhs = Expr.Const(0, 3, 32)
        rhs = Expr.Const(1, 2, 32)
        pair = Expr.BinaryOp(2, Expr.BinaryOpKind.Concat, [lhs, rhs], False, bits=64)
        assert self.codegen._handle(pair).type.size == 64
        extended = Expr.Convert(3, 64, 128, False, pair)
        expr = MakeTypecastsImplicit().handle(self.codegen._handle(extended))
        assert "(unsigned int)" not in expr.c_repr()

    def test_narrow_product_of_remainder(self):
        ty = SimTypeInt().with_arch(self.codegen.project.arch)
        a, b, c = (_RenderedExpression(name, ty, codegen=self.codegen) for name in ("a", "b", "c"))
        remainder = CBinaryOp("Mod", b, c, codegen=self.codegen)
        product = CBinaryOp("Mul", a, remainder, codegen=self.codegen)
        assert product.c_repr() == "a * (b % c)"

    def test_widening_is_always_a_cast(self):
        # Rounding up only loses information when truncating, so widening keeps casting even to a
        # width no C type has.
        assert self._render(1, 5, value=1) == "(char)1"
        assert self._render(8, 12, value=3) == "(unsigned short)3"
        assert self._render(32, 64, value=3) == "(unsigned long long)3"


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
        assert "return a0 / divisor;" in result.codegen.text
        assert not result.structuring_failures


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


class TestWideningKeepsCast(unittest.TestCase):
    def test_widening_single_precision_product(self):
        # Two cvtsd2ss instructions and mulss round before cvtss2sd widens the result for the store.
        path = os.path.join(test_location, "decompiler_fp", "narrow_product_amd64.o")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        dec = proj.analyses.Decompiler(cfg.functions["narrow_product"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert re.search(r"\*\(double \*\)\w+ = \(float\)\w+ \* \(float\)\w+;", dec.codegen.text)

    def test_sign_extension_of_product_before_unsigned_division(self):
        # catgets computes the dividend with mul w6, w1, w2 followed by sxtw x6, w6 and udiv.
        path = os.path.join(test_location, "aarch64", "libc.so.6")
        proj, cfg = load_project_with_scoped_cfg(
            path, 0x4323B8, window=0x100, expand_call_tree=False, project_kwargs={"auto_load_libs": False}
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x4323B8], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert re.search(r"\(unsigned long long\)\(int\)\(\(unsigned int\)\w+ \* \w+\) / \w+", dec.codegen.text)

    def test_sign_extension_before_square(self):
        # fmt_paragraph twice sign-extends r14d before squaring r14 and shifting right by one.
        path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj, cfg = load_project_with_scoped_cfg(
            path, 0x401F00, window=0x200, expand_call_tree=False, project_kwargs={"auto_load_libs": False}
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x401F00], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        # Both unsigned operands need the signed interpretation. One widening promotes the other operand.
        squares = re.findall(r"(\(long long\))?\(int\)(\w+) \* (\(long long\))?\(int\)\2 >> 1;", dec.codegen.text)
        assert len(squares) == 2
        assert all(left or right for left, _, right in squares)

    def test_int_sum_stored_to_long_long_is_sign_extended(self):
        # known_patterns_stl4's main initializes a Pair's long long field from argc + 2 (lea eax, [r12 + 2]; cdqe).
        # the decompiled code keeps argc in an unsigned int variable, so without its (int) cast the sum zero-extends.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "known_patterns_stl4")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        dec = proj.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(cfg.functions["main"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert re.search(r"= \(int\)\(\w+ \+ 2\);", dec.codegen.text) is not None

    def test_int_plus_wide_constant_is_not_truncated(self):
        # set_block stores (long long)first + 0x100000000 (movsxd; movabs 0x100000000; add; 64-bit store). The AIL
        # must add the constant after widening. Casting the sum to int would discard the entire constant.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "widened_int_plus_wide_constant")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        dec = proj.analyses[angr.analyses.Decompiler].prep(fail_fast=True)(cfg.functions["set_block"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert re.search(r"= \w+ \+ 0x100000000;", dec.codegen.text) is not None
        # Dropping both casts can accidentally print the right expression even if AIL truncated the constant.
        assert dec.clinic is not None and dec.clinic.graph is not None
        store = next(
            stmt
            for block in dec.clinic.graph
            for stmt in block.statements
            if isinstance(stmt, Stmt.Store) and stmt.size == 8
        )
        assert isinstance(store.data, Expr.BinaryOp) and store.data.op == Expr.BinaryOpKind.Add
        assert store.data.bits == 64
