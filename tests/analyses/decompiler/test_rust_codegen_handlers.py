#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest
from unittest import mock

import angr
from angr.ailment import Manager
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    DirtyExpression,
    Insert,
    Register,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import CAS, DirtyStatement, IncompleteSwitchCaseHeadStatement, Jump, Store, WeakAssignment
from angr.analyses import Decompiler
from angr.analyses.decompiler.structured_codegen.rust import (
    RustBinaryOp,
    RustConstant,
    RustExpression,
    RustStructuredCodeGenerator,
    RustTypeCast,
    RustVariable,
    variable_display_name,
)
from angr.analyses.decompiler.structurer_nodes import (
    IncompleteSwitchCaseNode,
    SequenceNode,
)
from angr.rust.sim_type import RustSimTypeInt, RustSimTypeStrRef
from angr.sim_type import SimType, SimTypeBottom, SimTypeDouble
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

# what the Rust backend emits for a node it has no handler for
PLACEHOLDER = "unsupported instruction"


def _render(node):
    return "".join(chunk for chunk, _ in node.c_repr_chunks())


class TestRustCodegenHandlers(unittest.TestCase):
    """
    _handle_AILBlock() substitutes a placeholder for any statement the backend has no handler for, so a missing
    handler silently drops whatever the statement contained.
    """

    @classmethod
    def setUpClass(cls):
        # any binary will do: we only need a constructed Rust code generator to drive handlers with
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None
        cls.proj = proj
        cls.codegen = dec.codegen

    def _manager(self):
        return Manager()

    @staticmethod
    def _vvar(m, varid, bits=64, category=VirtualVariableCategory.REGISTER):
        return VirtualVariable(m.next_atom(), varid, bits, category)

    def test_handler_table_covers_everything_the_c_backend_covers(self):
        """A missing handler degrades silently, so guard the whole class rather than one node type at a time."""
        proj = self.proj
        cfg = proj.kb.cfgs.get_most_accurate()
        c_dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg, flavor="pseudocode")
        assert c_dec.codegen is not None

        missing = set(c_dec.codegen._handlers) - set(self.codegen._handlers)
        assert not missing, f"Rust backend has no handler for {sorted(str(k) for k in missing)}"

    def test_operators_without_a_renderer_keep_their_operands(self):
        """The operator name is derived from the VEX op, so the renderer table cannot enumerate it."""
        cases = [
            # ARM's division helper counts leading zeros (Iop_ClzNat32 since libVEX 3.27).
            ("armel", "test_division", 0x8678, "ClzNat("),
        ]

        for arch, name, function_addr, rendered in cases:
            with self.subTest(binary=name):
                proj = angr.Project(os.path.join(test_location, arch, name), auto_load_libs=False)
                cfg = proj.analyses.CFGFast(normalize=True, data_references=True, show_progressbar=False)
                proj.analyses.CompleteCallingConventions(recover_variables=True)
                dec = proj.analyses[Decompiler].prep(fail_fast=True)(
                    proj.kb.functions[function_addr], cfg=cfg.model, flavor="rust"
                )
                assert dec.codegen is not None
                text = dec.codegen.text
                assert text is not None

                self.assertIn(rendered, text)
                # the operand used to be discarded, leaving the operator name as bare text
                self.assertNotIn("UnaryOp ", text)
                self.assertNotIn("BinaryOp ", text)

        # CmpORD outside a recognized condition still needs the generic renderer.
        m = self._manager()
        expr = BinaryOp(m.next_atom(), BinaryOpKind.CmpORD, [Const(m.next_atom(), 1, 32), Const(m.next_atom(), 2, 32)])
        self.assertRegex(_render(self.codegen._handle(expr)), r"CmpORD\(1,\s*2\)")

    def test_insert(self):
        m = self._manager()
        expr = Insert(
            m.next_atom(),
            self._vvar(m, 1),
            Const(m.next_atom(), 0, 8),
            self._vvar(m, 2, bits=32),
            "Iend_LE",
        )

        out = _render(self.codegen._handle(expr))
        assert "_INSERT(" in out
        assert PLACEHOLDER not in out

    def test_dirty_statement(self):
        m = self._manager()
        dirty = DirtyExpression(m.next_atom(), "amd64g_dirtyhelper_RDTSC", [], bits=64)
        stmt = DirtyStatement(m.next_atom(), dirty, ins_addr=0x400100)

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "amd64g_dirtyhelper_RDTSC" in out
        assert PLACEHOLDER not in out

    def test_weak_assignment(self):
        m = self._manager()
        stmt = WeakAssignment(m.next_atom(), self._vvar(m, 1), self._vvar(m, 2), ins_addr=0x400100)

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "=" in out
        assert PLACEHOLDER not in out

    def test_cas(self):
        m = self._manager()
        stmt = CAS(
            m.next_atom(),
            Const(m.next_atom(), 0x1000, 64),
            Const(m.next_atom(), 1, 32),
            None,
            Const(m.next_atom(), 0, 32),
            None,
            self._vvar(m, 2, bits=32),
            None,
            "Iend_LE",
            ins_addr=0x400100,
        )

        out = _render(self.codegen._handle(stmt, is_expr=False))
        assert "atomic_compare_exchange" in out
        assert PLACEHOLDER not in out

    def test_incomplete_switch_case_head_statement(self):
        m = self._manager()
        case_blocks = [Block(0x400200 + i, 1, statements=[]) for i in range(2)]
        stmt = IncompleteSwitchCaseHeadStatement(
            m.next_atom(),
            self._vvar(m, 1),
            [
                (case_blocks[0], 0, 0x400300, None, 0x400210),
                (case_blocks[1], 1, 0x400400, None, 0x400220),
                (None, "default", 0x400500, None, 0x400230),
            ],
            ins_addr=0x400100,
        )

        out = _render(self.codegen._handle(stmt, is_expr=False))
        # every case target has to survive, plus the default
        assert "0x400300" in out
        assert "0x400400" in out
        assert "0x400500" in out
        assert PLACEHOLDER not in out

    def test_incomplete_switch_case_node(self):
        m = self._manager()
        head = Block(
            0x400100, 1, statements=[Jump(m.next_atom(), Const(m.next_atom(), 0x400200, 64), ins_addr=0x400100)]
        )
        cases = [
            SequenceNode(
                0x400200,
                nodes=[
                    Block(
                        0x400200,
                        1,
                        statements=[Jump(m.next_atom(), Const(m.next_atom(), 0x400300, 64), ins_addr=0x400200)],
                    )
                ],
            )
        ]
        node = IncompleteSwitchCaseNode(0x400100, head, cases)

        out = _render(self.codegen._handle(node, is_expr=False))
        assert "incomplete" in out
        assert "0x400200" in out
        assert PLACEHOLDER not in out

    def test_bbbq_rust_flavor_has_no_placeholders(self):
        bin_path = os.path.join(test_location, "x86_64", "bbbq")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x410920, expand_call_tree=False, run_ccc=False)
        proj.analyses.RustSymbolRecovery()
        proj.analyses.TypeDBLoader()
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x410920, cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert PLACEHOLDER not in text
        # the bit-insertions that used to be dropped are rendered now
        assert "_INSERT(" in text

    def test_unmapped_register_vvar_renders_as_register(self):
        m = self._manager()
        # rsp (offset 48) on AMD64; variable recovery creates no variable for it
        rsp = VirtualVariable(m.next_atom(), 9001, 64, VirtualVariableCategory.REGISTER, oident=48)
        assert _render(self.codegen._handle(rsp)) == "rsp"
        stk = VirtualVariable(m.next_atom(), 9002, 64, VirtualVariableCategory.STACK, oident=-0x20)
        assert _render(self.codegen._handle(stk)) == "vvar_9002"

    def test_fallbacks_never_emit_a_repr(self):
        m = self._manager()
        dirty = DirtyExpression(m.next_atom(), "not an identifier", [], bits=64)
        assert _render(self.codegen._handle(dirty)) == "/* unsupported instruction */"
        assert list(RustExpression._try_c_repr_chunks(Const(m.next_atom(), 1, 64))) == [
            ("/* unsupported instruction */", None)
        ]

    def test_unnamed_variable_is_an_identifier(self):
        # __printf_fp_l: a 1-byte stack variable outside every unified group used to print as its SimVariable repr
        var = SimStackVariable(-0x158, 1, ident="is_36", region=0x4D3920)
        assert variable_display_name(var) == "s_158"
        assert variable_display_name(SimStackVariable(0x10, 8, ident="is_37")) == "arg_10"

    def test_realigned_stack_pointer_is_not_an_ail_repr(self):
        # _dl_runtime_profile_avx512: `and rsp, -0x40; sub rsp, 0x380`, then rsp-relative spills
        bin_path = os.path.join(test_location, "x86_64", "langdetect_rust")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4C5FA0, expand_call_tree=False, run_ccc=False)
        proj.analyses.RustSymbolRecovery()
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x4C5FA0, cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert re.search(r"vvar_\d+\{", text) is None
        assert "& -0x40" not in text
        # a later dynamic adjustment of the stack pointer still leaves a register variable
        assert re.search(r"rsp = &v\d+ - v\d+", text) is not None


class TestRustStoreWidth(unittest.TestCase):
    """A store's emitted Rust has to write as many bytes as the AIL store writes."""

    @classmethod
    def setUpClass(cls):
        # any binary will do: we only need a constructed Rust code generator to drive the handler with
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg.model, flavor="rust")
        assert isinstance(dec.codegen, RustStructuredCodeGenerator)
        cls.codegen = dec.codegen

    def _store(self, idx: int, value_type, value_bits: int, size: int):
        # the destination is what _access turns into the dereference, so its type is the width written
        data = Const(idx, 0, value_bits, type=value_type)
        # an address inside no section, so the constant handler cannot retype it as a string or a function pointer
        stmt = Store(idx, Const(idx, 0x7FFF00000000, 64), data, size, "Iend_LE")
        return self.codegen._handle(stmt, is_expr=False)

    def test_value_typed_narrower_than_the_store(self):
        assert self._store(1, RustSimTypeInt(size=32, signed=False), 32, 8).lhs.type.size == 64

    def test_value_typed_wider_than_the_store(self):
        assert self._store(2, RustSimTypeInt(size=64, signed=False), 64, 1).lhs.type.size == 8

    def test_value_with_no_inferred_type(self):
        # SimTypeBottom carries no size at all, so the store width is the only information there is
        store = self._store(3, SimTypeBottom(), 128, 16)
        assert store.lhs.type.size == 128
        # Rust has a native 128-bit integer, so the repaired width is spelled directly
        assert "u128" in _render(store)

    def test_value_typed_correctly_is_left_alone(self):
        assert self._store(4, RustSimTypeInt(size=64, signed=False), 64, 8).lhs.type.size == 64

    def test_aggregate_value_is_not_cast(self):
        # a scalar cast cannot change the width of a &str, so the mismatch is reported, not "repaired"
        store = self._store(5, RustSimTypeStrRef(), 128, 8)
        assert store.lhs.type.size == 128

    def test_value_with_no_type_at_all(self):
        """A value whose type comes back None must not take the handler down.

        RustIndexedVariable and RustBinaryOp both return None for a type they cannot work out.
        Guarding only the diagnostic, as the C backend does, moves the crash from the diagnostic
        into _access ("no type whatsoever for dereference"), so the value is retyped instead.
        """

        class Untyped(RustExpression):
            """stands in for any Rust expression whose type comes back None"""

            __slots__ = ()

            @property
            def type(self):
                return None

            def c_repr_chunks(self, indent=0, asexpr=False):
                yield "UNTYPED", self

        untyped = Untyped(codegen=self.codegen)
        real_handle = self.codegen._handle

        def handle(node, **kwargs):
            # the AIL layer does not preserve object identity, so key on the constant's value
            return untyped if getattr(node, "value", None) == 0xD1CE else real_handle(node, **kwargs)

        stmt = Store(6, Const(6, 0x7FFF00000000, 64), Const(6, 0xD1CE, 64), 8, "Iend_LE")
        with mock.patch.object(self.codegen, "_handle", handle):
            store = RustStructuredCodeGenerator._handle_Stmt_Store(self.codegen, stmt)
        assert store.lhs.type.size == 64


class TestRustWideningMultiply(unittest.TestCase):
    """
    A widening multiply (Mull) yields a product twice as wide as its operands, while Rust multiplies at the operands'
    type, so the Rust backend casts its narrower operands to the product's type.
    """

    codegen: RustStructuredCodeGenerator

    @classmethod
    def setUpClass(cls):
        # any binary will do: we only need a constructed Rust code generator to render nodes with
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["main"], cfg=cfg.model, flavor="rust")
        assert isinstance(dec.codegen, RustStructuredCodeGenerator)
        cls.codegen = dec.codegen

    def _variable(self, name: str, ty: SimType) -> RustVariable:
        ty = ty.with_arch(self.codegen.project.arch)
        assert ty.size is not None
        return RustVariable(SimRegisterVariable(16, ty.size // 8, name=name), variable_type=ty, codegen=self.codegen)

    def _literal(self, value: int, bits: int = 32) -> RustConstant:
        ty = RustSimTypeInt(bits, False).with_arch(self.codegen.project.arch)
        return RustConstant(value, ty, codegen=self.codegen)

    def _widened(self, lhs, rhs, bits: int, signed: bool) -> RustBinaryOp:
        # what _handle_Expr_BinaryOp builds for a widening multiply whose product may not fit at the operands' width
        mull = RustBinaryOp("Mull", lhs, rhs, signed=signed, codegen=self.codegen)
        mull.set_type(self.codegen.default_simtype_from_size(bits // 8, signed=signed))
        return mull

    def test_a_product_that_may_overflow_is_computed_at_the_product_width(self):
        x = self._variable("x", RustSimTypeInt(64, False))
        assert _render(self._widened(x, self._literal(10, 64), 128, False)) == "x as u128 * 10"

    def test_a_signed_multiply_sign_extends_an_unsigned_operand(self):
        # `as` extends by the source's signedness, so the operand is first read as signed at its own width
        y = self._variable("y", RustSimTypeInt(32, False))
        assert _render(self._widened(y, self._literal(40), 64, True)) == "y as i32 as i64 * 40"

    def test_a_narrowing_cast_is_merged_only_into_an_integer_reinterpretation(self):
        u32 = RustSimTypeInt(32, False)
        x = self._variable("x", RustSimTypeInt(64, False))
        cast = RustTypeCast(None, u32, x, codegen=self.codegen)
        assert _render(self._widened(cast, self._literal(40), 64, True)) == "x as i32 as i64 * 40"
        # float-to-integer casts saturate: `-1.0 as u32 as i32` is 0, while `-1.0 as i32` is -1
        f = self._variable("f", SimTypeDouble())
        cast = RustTypeCast(None, u32, f, codegen=self.codegen)
        assert _render(self._widened(cast, self._literal(40), 64, True)) == "f as u32 as i32 as i64 * 40"

    def test_a_bare_register_is_printed_as_is(self):
        # RustRegister.type is a placeholder, so the width a cast would start from is unknown
        mull = BinaryOp(0, BinaryOpKind.Mull, [Register(0, 16, 64), Const(0, 10, 64)], False)
        assert _render(self.codegen._handle(mull)) == "rax * 10"


if __name__ == "__main__":
    unittest.main()
