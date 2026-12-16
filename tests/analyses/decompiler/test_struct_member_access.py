#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

import archinfo

import angr
from angr import ailment, default_cc
from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CExpression,
    CStructuredCodeGenerator,
    FieldReferenceCleanup,
)
from angr.sim_type import (
    PointerDisposition,
    SimCppClass,
    SimStruct,
    SimTypeArray,
    SimTypeChar,
    SimTypeInt,
    SimTypePointer,
)
from angr.sim_variable import SimRegisterVariable
from tests.common import bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
class TestStructMemberAccess(unittest.TestCase):
    def test_struct_member_write(self):
        self._check_struct_member_write(None)

    def test_struct_member_write_in_pointer(self):
        # the callee is known to read the struct: the members are merged into one stack variable during SSA
        self._check_struct_member_write(PointerDisposition.IN)

    def _check_struct_member_write(self, disposition: PointerDisposition | None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "struct_member_access")
        proj = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = proj.analyses.CFG(data_references=True, normalize=True)

        main_func = cfg.functions["main"]
        foo_func = cfg.functions["foo"]

        angr.types.register_types(angr.types.parse_type("struct Inner {long long a; int b;}"))
        angr.types.register_types(angr.types.parse_type("struct Outer {char* a; struct Inner b;}"))

        foo_func.calling_convention = default_cc(
            proj.arch.name, platform=proj.simos.name if proj.simos is not None else None
        )(proj.arch)
        foo_func.prototype = angr.types.parse_type("void (struct Outer *a)").with_arch(proj.arch)
        if disposition is not None:
            foo_func.prototype.args[0].disposition = disposition

        dec = proj.analyses.Decompiler(main_func, cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text
        assert '.a = "123"' in text
        assert ".b.a = 2" in text
        assert ".b.b = 3" in text

    @staticmethod
    def _decompile_shellcode_dec(code: bytes, *callee_addrs: int):
        # we decompile the callees first so that the caller at 0x400000 sees their prototypes
        proj = angr.load_shellcode(code, arch="amd64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000, *callee_addrs])
        proj.analyses.CompleteCallingConventions(recover_variables=False)
        for addr in callee_addrs:
            proj.analyses.Decompiler(addr, cfg=cfg.model, fail_fast=True)
        dec = proj.analyses.Decompiler(0x400000, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        return proj, dec

    def _decompile_shellcode(self, code: bytes, *callee_addrs: int) -> str:
        return self._decompile_shellcode_dec(code, *callee_addrs)[1].codegen.text

    @staticmethod
    def _store_of_typed_zero(proj, dec, ty) -> str:
        # we render the `stack vvar = 0` statement of the caller again with the constant typed as ty
        stmt = next(
            stmt
            for block in dec.clinic.graph.nodes
            for stmt in block.statements
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.Const)
        )
        src = ailment.Expr.Const(None, 0, stmt.src.bits, type=ty.with_arch(proj.arch), **stmt.src.tags)
        typed = ailment.Stmt.Assignment(None, stmt.dst, src, **stmt.tags)
        return dec.codegen._handle_Stmt_Assignment(typed).c_repr().strip()

    def test_read_leading_member_of_stack_struct(self):
        # caller:
        #   push rbx; sub rsp, 0x20; mov rsi, rdi; mov rdi, rsp; call callee
        #   mov rax, [rsp]; mov ebx, [rax+4]; xor esi, esi; mov rdi, rsp; call callee
        #   mov eax, ebx; add rsp, 0x20; pop rbx; ret
        # callee:
        #   mov [rdi], rsi; mov dword ptr [rdi+8], 1; mov byte ptr [rdi+0xc], 2; ret
        code = bytes.fromhex(
            "534883ec204889fe4889e7e819000000488b04248b580431f64889e7e80800000089d84883c4205bc3"
            "488937c7470801000000c6470c02c3"
        )
        text = self._decompile_shellcode(code, 0x400029)
        m = re.search(r"^\s+st_\w+ (v\d+);", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the pointer in the first member is dereferenced, and the struct itself is never cast to a scalar
        assert re.search(rf"\({var}\.field_0 \+ 4\)", text) is not None, text
        assert re.search(rf"\)\s*{var}\b(?!\.)", text) is None, text

    def test_read_leading_element_of_stack_array(self):
        # caller:
        #   sub rsp, 0x28; mov rdi, rsp; call callee; mov rax, [rsp]; mov eax, [rax+4]; add rsp, 0x28; ret
        # callee:
        #   mov rax, [rdi+8]; add rax, [rdi+0x18]; ret
        code = bytes.fromhex("4883ec284889e7e80c000000488b04248b40044883c428c3488b470848034718c3")
        text = self._decompile_shellcode(code, 0x400018)
        m = re.search(r"^\s+unsigned long long (v\d+)\[\d+\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the pointer in the first element is dereferenced, not the address of the array
        assert re.search(rf"\((\*{var}|{var}\[0\]) \+ 4\)", text) is not None, text

    def test_write_leading_element_of_stack_array(self):
        # caller:
        #   push rbx; sub rsp, 0x20; mov rbx, rdi; mov rdi, rsp; call callee
        #   mov [rsp], rbx; mov rdi, rsp; call callee; add rsp, 0x20; pop rbx; ret
        # callee:
        #   mov rax, [rdi+8]; add rax, [rdi+0x18]; ret
        code = bytes.fromhex("534883ec204889fb4889e7e81200000048891c244889e7e8060000004883c4205bc3488b470848034718c3")
        text = self._decompile_shellcode(code, 0x400022)
        m = re.search(r"^\s+unsigned long long (v\d+)\[\d+\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # an array is not assignable
        assert re.search(rf"^\s+(\*{var}|{var}\[0\]) = ", text, re.MULTILINE) is not None, text
        assert re.search(rf"^\s+{var} = ", text, re.MULTILINE) is None, text

    def test_read_stack_array_of_the_same_size(self):
        # caller:
        #   push rbx; sub rsp, 0x10; mov rbx, rdi; lea rdi, [rsp+8]; call callee
        #   mov rax, [rsp+8]; mov [rsp+8], rbx; mov rbx, rax; lea rdi, [rsp+8]; call callee
        #   mov rax, rbx; add rsp, 0x10; pop rbx; ret
        # callee:
        #   mov dword ptr [rdi], 1; mov dword ptr [rdi+4], 2; ret
        code = bytes.fromhex(
            "534883ec104889fb488d7c2408e820000000488b44240848895c24084889c3488d7c2408e8090000004889d84883c4105bc3"
            "c70701000000c7470402000000c3"
        )
        text = self._decompile_shellcode(code, 0x400032)
        m = re.search(r"^\s+unsigned int (v\d+)\[2\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the 8 bytes in the array are returned, not its address
        assert re.search(rf"return \*\(\w+ \*\){var};", text) is not None, text

    def test_write_stack_array_of_the_same_size(self):
        # caller:
        #   push rbx; sub rsp, 0x10; lea rdi, [rsp+8]; call callee; mov qword ptr [rsp+8], 0
        #   lea rdi, [rsp+8]; call callee; add rsp, 0x10; pop rbx; ret
        # callee:
        #   mov dword ptr [rdi], 1; mov dword ptr [rdi+4], 2; ret
        code = bytes.fromhex(
            "534883ec10488d7c2408e81900000048c744240800000000488d7c2408e8060000004883c4105bc3"
            "c70701000000c7470402000000c3"
        )
        proj, dec = self._decompile_shellcode_dec(code, 0x400028)
        text = dec.codegen.text
        m = re.search(r"^\s+unsigned int (v\d+)\[2\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        assert re.search(rf"^\s+\*\(\w+ \*\){var} = 0;", text, re.MULTILINE) is not None, text
        # a constant typed as the array itself is still the 8 bytes stored
        typed = self._store_of_typed_zero(proj, dec, SimTypeArray(SimTypeInt(signed=False), 2))
        assert re.fullmatch(rf"\*\(\w+ \*\){var} = 0;", typed) is not None, typed

    # caller:
    #   sub rsp, 0x28; mov rsi, rdi; mov rdi, rsp; call callee; mov <size> ptr [rsp], 0
    #   xor esi, esi; mov rdi, rsp; call callee; add rsp, 0x28; ret
    # callee:
    #   mov [rdi], rsi; mov dword ptr [rdi+8], 1; mov byte ptr [rdi+0xc], 2; ret
    STRUCT_WRITE_CALLEE = "488937c7470801000000c6470c02c3"

    def test_write_leading_member_of_stack_struct_composite_constant(self):
        # mov qword ptr [rsp], 0
        code = bytes.fromhex(
            "4883ec284889fe4889e7e81700000048c704240000000031f64889e7e8050000004883c428c3" + self.STRUCT_WRITE_CALLEE
        )
        proj, dec = self._decompile_shellcode_dec(code, 0x400026)
        # a constant typed as a struct of the size of the store is still an integer
        pair = SimStruct({"x": SimTypeInt(), "y": SimTypeInt()}, name="P")
        typed = self._store_of_typed_zero(proj, dec, pair)
        assert re.fullmatch(r"v\d+\.field_0 = 0;", typed) is not None, typed

    def test_write_leading_member_of_stack_struct_narrow(self):
        # mov byte ptr [rsp], 0
        code = bytes.fromhex(
            "4883ec284889fe4889e7e813000000c604240031f64889e7e8050000004883c428c3" + self.STRUCT_WRITE_CALLEE
        )
        proj, dec = self._decompile_shellcode_dec(code, 0x400022)
        assert re.search(r"^\s+\*\(char \*\)&v\d+\.field_0 = 0;", dec.codegen.text, re.MULTILINE) is not None
        # one byte is written when the constant is typed as a struct of another size
        pair = SimStruct({"x": SimTypeInt(), "y": SimTypeInt()}, name="P")
        typed = self._store_of_typed_zero(proj, dec, pair)
        assert re.fullmatch(r"\*\(uint8_t \*\)&v\d+\.field_0 = 0;", typed) is not None, typed

    def test_write_leading_member_of_stack_struct_struct_source(self):
        # caller:
        #   push rbx; sub rsp, 0x20; mov rbx, rdi; mov rdi, rsp; call callee; mov [rsp], rbx
        #   mov rdi, rsp; call callee; add rsp, 0x20; pop rbx; ret
        # callee:
        #   mov dword ptr [rdi], 1; mov dword ptr [rdi+4], 2; mov qword ptr [rdi+8], 3; mov byte ptr [rdi+0x10], 4; ret
        code = bytes.fromhex(
            "534883ec204889fb4889e7e81200000048891c244889e7e8060000004883c4205bc3"
            "c70701000000c747040200000048c7470803000000c6471004c3"
        )
        proj, dec = self._decompile_shellcode_dec(code, 0x400022)
        stmt = next(
            stmt
            for block in dec.clinic.graph.nodes
            for stmt in block.statements
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.VirtualVariable)
        )
        assert isinstance(stmt.dst, ailment.Expr.VirtualVariable) and stmt.dst.was_stack
        # the source is typed as a struct of the size of the store, so the two leading members are copied as a struct
        codegen = dec.codegen
        pair = SimStruct({"x": SimTypeInt(), "y": SimTypeInt()}, name="P").with_arch(proj.arch)
        src_var = codegen._variable_map.variable(stmt.src)
        proj.kb.dec_variables[0x400000].set_variable_type(src_var, pair)
        codegen.ailexpr2cnode.clear()
        text = codegen._handle_Stmt_Assignment(stmt).c_repr().strip()
        assert re.match(r"\*\(struct P \*\)&v\d+\.field_0 = ", text) is not None, text

    def test_leading_member_only_at_variable_base(self):
        # the caller of test_read_leading_element_of_stack_array
        code = bytes.fromhex("4883ec284889e7e80c000000488b04248b40044883c428c3488b470848034718c3")
        _, dec = self._decompile_shellcode_dec(code, 0x400018)
        ret = next(
            stmt
            for block in dec.clinic.graph.nodes
            for stmt in block.statements
            if isinstance(stmt, ailment.Stmt.Return)
        )
        vvar = ret.ret_exprs[0].addr.operands[0]
        assert isinstance(vvar, ailment.Expr.VirtualVariable) and vvar.was_stack
        codegen = dec.codegen
        var = codegen._variable_map.variable(vvar)
        assert re.fullmatch(r"\*v\d+", codegen._handle_VirtualVariable(vvar).c_repr()) is not None
        # the vvar is not the leading element when it is linked 4 bytes into the variable
        codegen._variable_map.set_variable(vvar, var, 4)
        assert re.fullmatch(r"v\d+", codegen._handle_VirtualVariable(vvar).c_repr()) is not None

    def test_register_carried_variable_typed_as_array_stays_plain(self):
        # two scalars that live in registers are spilled to stack slots
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "du.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(proj.kb.functions["process_file"], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        codegen = dec.codegen
        spills = [
            stmt
            for block in dec.clinic.graph.nodes
            for stmt in block.statements
            if isinstance(stmt, ailment.Stmt.Assignment)
            and isinstance(stmt.dst, ailment.Expr.VirtualVariable)
            and stmt.dst.was_stack
            and isinstance(codegen._variable_map.variable(stmt.dst), SimRegisterVariable)
        ]
        assert spills
        for stmt in spills:
            # the register variable is typed char[8]
            var = codegen._variable_map.variable(stmt.dst)
            ty = SimTypeArray(SimTypeChar(), stmt.dst.size).with_arch(proj.arch)
            proj.kb.dec_variables[codegen._func.addr].set_variable_type(var, ty)
            codegen.ailexpr2cnode.clear()
            # its stack accesses read like its register accesses
            assert re.fullmatch(r"\w+", codegen._handle_VirtualVariable(stmt.dst).c_repr()) is not None
            assert re.match(r"\w+ = ", codegen._handle_Stmt_Assignment(stmt).c_repr().strip()) is not None

    def test_no_cast_to_array_type(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "head.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(proj.kb.functions["elide_tail_lines_seekable"], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text
        # a scalar that lives in rbp is typed char[8]
        m = re.search(r"^\s+char (\w+)\[8\];  // rbp", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        assert re.search(rf"^\s+{var} = \w", text, re.MULTILINE) is not None, text
        assert re.search(r"\(\w+\[\d+\]\)", text) is None, text

    def test_extract_from_dereferenced_leading_member(self):
        # caller:
        #   push rbx; push rbp; sub rsp, 0x28; mov rdi, rsp; call callee; mov rbx, [rsp]; mov ebp, [rsp]
        #   mov rdi, rsp; call callee; mov edi, ebp; call sink; add rax, rbx; add rsp, 0x28; pop rbp; pop rbx; ret
        # callee:
        #   mov dword ptr [rdi+0x10], 1; mov byte ptr [rdi+0x14], 2; ret
        # sink:
        #   lea eax, [rdi+1]; ret
        code = bytes.fromhex(
            "53554883ec284889e7e820000000488b1c248b2c244889e7e81100000089efe8160000004801d84883c4285d5bc3"
            "c7471001000000c6471402c38d4701c3"
        )
        text = self._decompile_shellcode(code, 0x40002E, 0x40003A)
        m = re.search(r"^\s+st_\w+ (v\d+);", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the low 4 of the leading 8 bytes are read without taking the address of a dereference
        assert re.search(rf"\(\*\(unsigned int \*\)&?{var}\.padding_0(\[0\])?\)", text) is not None, text
        assert "&*" not in text, text

    def test_extract_beyond_leading_array_member(self):
        # caller:
        #   push rbx; sub rsp, 0x20; mov rdi, rsp; call callee; mov ebx, [rsp]; shr ebx, 16
        #   mov rdi, rsp; call callee; movzx eax, bl; add rsp, 0x20; pop rbx; ret
        # callee:
        #   mov byte ptr [rdi+2], 1; mov dword ptr [rdi+4], 2; ret
        code = bytes.fromhex(
            "534883ec204889e7e8170000008b1c24c1eb104889e7e8090000000fb6c34883c4205bc3c6470201c7470402000000c3"
        )
        _, dec = self._decompile_shellcode_dec(code, 0x400024)
        text = dec.codegen.text
        assert re.search(r"^\s+char padding_0\[2\];", text, re.MULTILINE) is not None, text
        ret = next(
            stmt
            for block in dec.clinic.graph.nodes
            for stmt in block.statements
            if isinstance(stmt, ailment.Stmt.Return)
        )
        vvar = ret.ret_exprs[0].operands[0].operands[0]
        assert isinstance(vvar, ailment.Expr.VirtualVariable) and vvar.was_stack and vvar.bits == 32

        def byte_at(offset: int) -> str:
            extract = ailment.Expr.Extract(None, 8, vvar, ailment.Expr.Const(None, offset, 64), archinfo.Endness.LE)
            return FieldReferenceCleanup().handle(dec.codegen._handle(extract)).c_repr()

        assert re.fullmatch(r"\*&v\d+\.padding_0\[1\]", byte_at(1)) is not None, byte_at(1)
        # byte 2 is past the 2-byte padding, so it is not an element of the padding
        assert re.search(r"padding_0\)?\[", byte_at(2)) is None, byte_at(2)
        assert re.search(r"\+ 2\)$", byte_at(2)) is not None, byte_at(2)


class _MinimalCodegen(CStructuredCodeGenerator):
    """The real code generator with only the state ``_access`` reads.

    Constructing a full ``CStructuredCodeGenerator`` needs a decompilation; ``_access`` itself
    needs an architecture and the node-numbering counters, so this initialises exactly those
    and leaves the method under test untouched.
    """

    class _Project:  # pylint:disable=too-few-public-methods
        def __init__(self, arch):
            self.arch = arch

    def __init__(self, arch):  # pylint:disable=super-init-not-called
        self.project = self._Project(arch)
        self.reset_ident_counters()
        self._next_node_idx = 0
        self.cstyle_null_cmp = False

    def _access_constant_offset(self, *args, **kwargs):
        # A tripwire rather than a stub: if the walk ever descends by a constant offset the test
        # has taken a different path and would otherwise pass for the wrong reason.
        raise AssertionError("_access should not reach _access_constant_offset here")


class _TypedExpression(CExpression):
    """A leaf expression that only has to carry a type."""

    def __init__(self, ty, codegen):
        super().__init__(codegen=codegen)
        self._ty = ty

    @property
    def type(self):
        return self._ty

    def c_repr_chunks(self, indent=0, asexpr=False):
        yield "x", self


class TestAccessOpaqueAggregate(unittest.TestCase):
    def test_access_through_pointer_to_member_less_class(self):
        # An opaque C++ class - one whose layout angr does not know - is built with no members
        # and a forced size, so its `offsets` is empty while its size is non-zero. Indexing
        # through a pointer to one used to select the greatest field offset not past the running
        # constant, which is `max()` over an empty sequence.
        #
        # The shape matters: two summed terms are needed for `_access` to enter its `while terms`
        # loop at all, because a lone expression becomes the kernel and the loop never runs. With
        # `p + i` the state on entry is a zero constant, a kernel stride of the class size and a
        # next stride of one, which is the state observed on a real binary that hit this.
        arch = archinfo.ArchX86()
        codegen = _MinimalCodegen(arch)
        opaque = SimCppClass(unique_name="Opaque", name="Opaque", members={}, size=32)
        assert not opaque.with_arch(arch).offsets

        pointer = _TypedExpression(SimTypePointer(opaque).with_arch(arch), codegen)
        index = _TypedExpression(SimTypeInt(signed=True).with_arch(arch), codegen)
        summed = CBinaryOp("Add", pointer, index, codegen=codegen)

        # bails out to pointer arithmetic instead of raising
        result = CStructuredCodeGenerator._access(codegen, summed, SimTypeInt(signed=True).with_arch(arch), False)
        assert isinstance(result, CExpression)


if __name__ == "__main__":
    unittest.main()
