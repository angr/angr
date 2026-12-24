#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest
from collections import OrderedDict

import archinfo
import networkx

import angr
from angr import ailment, default_cc
from angr.ailment import Block, Manager
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Extract,
    Insert,
    Load,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CExpression,
    CStructuredCodeGenerator,
    FieldReferenceCleanup,
)
from angr.analyses.decompiler.variable_map import VariableMap
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import (
    PointerDisposition,
    SimCppClass,
    SimStruct,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypePointer,
)
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from angr.utils.vvar_set import VVarSet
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

    def test_load_of_an_array_member_reads_its_bytes(self):
        # mov eax, dword ptr [rdi + 8]; ret
        # the load is as wide as the array member, but an array is not a value
        proj = angr.load_shellcode(b"\x8b\x47\x08\xc3", "amd64")
        proj.analyses.CFGFast(normalize=True, function_starts=[0])
        func = proj.kb.functions[0]
        members = OrderedDict(
            [("a", SimTypeInt()), ("b", SimTypeInt()), ("pad", SimTypeArray(SimTypeChar(), 4)), ("c", SimTypeInt())]
        )
        func.calling_convention = angr.calling_conventions.SimCCSystemVAMD64(proj.arch)
        proto = SimTypeFunction([SimTypePointer(SimStruct(members, name="padded"))], SimTypeInt(), arg_names=["p"])
        func.set_prototype(None, proto.with_arch(proj.arch), PrototypeSource.USER)
        dec = proj.analyses.Decompiler(func, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert re.search(r"return \*\((unsigned )?int \*\)&?\w+->pad;", dec.codegen.text) is not None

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
    def _decompile_dec(func_name: str, *callee_names: str):
        # we decompile the callees first so that the caller sees their prototypes
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stack_composite_leading_member")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(recover_variables=False)
        for name in callee_names:
            proj.analyses.Decompiler(proj.kb.functions[name], cfg=cfg.model, fail_fast=True)
        dec = proj.analyses.Decompiler(proj.kb.functions[func_name], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        return proj, dec

    def _decompile(self, func_name: str, *callee_names: str) -> str:
        return self._decompile_dec(func_name, *callee_names)[1].codegen.text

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
        # the function loads a pointer from the start of a stack struct and reads 4 bytes through the pointer
        text = self._decompile("read_pointer_in_stack_struct", "init_record")
        m = re.search(r"^\s+st_\w+ (v\d+);", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the pointer in the first member is dereferenced, and the struct itself is never cast to a scalar
        assert re.search(rf"\({var}\.field_0 \+ 4\)", text) is not None, text
        assert re.search(rf"\)\s*{var}\b(?!\.)", text) is None, text

    def test_read_leading_element_of_stack_array(self):
        # the function loads a pointer from the start of a stack array and reads 4 bytes through the pointer
        text = self._decompile("read_pointer_in_stack_array", "sum_elements")
        m = re.search(r"^\s+unsigned long long (v\d+)\[\d+\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the pointer in the first element is dereferenced, not the address of the array
        assert re.search(rf"\((\*{var}|{var}\[0\]) \+ 4\)", text) is not None, text

    def test_write_leading_element_of_stack_array(self):
        # the function stores its argument at the start of a stack array
        text = self._decompile("write_stack_array_element", "sum_elements")
        m = re.search(r"^\s+unsigned long long (v\d+)\[\d+\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # an array is not assignable
        assert re.search(rf"^\s+(\*{var}|{var}\[0\]) = ", text, re.MULTILINE) is not None, text
        assert re.search(rf"^\s+{var} = ", text, re.MULTILINE) is None, text

    def test_read_stack_array_of_the_same_size(self):
        # the function reads the 8 bytes of a stack array of two 4-byte elements, overwrites the array with its argument,
        # and returns the bytes that it read
        text = self._decompile("read_whole_stack_array", "init_int_pair")
        m = re.search(r"^\s+unsigned int (v\d+)\[2\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the 8 bytes in the array are read, not its address
        m = re.search(rf"^\s+(v\d+) = \*\(\w+ \*\){var};", text, re.MULTILINE)
        assert m is not None, text
        # the read stays before the array is overwritten
        assert re.search(rf"^\s+\*\(\w+ \*\){var} = \(\w+\)a0;", text[m.end() :], re.MULTILINE) is not None, text
        assert f"return {m.group(1)};" in text, text

    def test_write_stack_array_of_the_same_size(self):
        # the function stores an 8-byte zero to a stack array of two 4-byte elements
        proj, dec = self._decompile_dec("zero_whole_stack_array", "init_int_pair")
        text = dec.codegen.text
        m = re.search(r"^\s+unsigned int (v\d+)\[2\];", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        assert re.search(rf"^\s+\*\(\w+ \*\){var} = 0;", text, re.MULTILINE) is not None, text
        # a constant typed as the array itself is still the 8 bytes stored
        typed = self._store_of_typed_zero(proj, dec, SimTypeArray(SimTypeInt(signed=False), 2))
        assert re.fullmatch(rf"\*\(\w+ \*\){var} = 0;", typed) is not None, typed

    def test_write_leading_member_of_stack_struct_composite_constant(self):
        # the function stores an 8-byte zero to the 8-byte leading member of a stack struct
        proj, dec = self._decompile_dec("zero_stack_struct_member", "init_record")
        # a constant typed as a struct of the size of the store is still an integer
        pair = SimStruct({"x": SimTypeInt(), "y": SimTypeInt()}, name="P")
        typed = self._store_of_typed_zero(proj, dec, pair)
        assert re.fullmatch(r"v\d+\.field_0 = 0;", typed) is not None, typed

    def test_write_leading_member_of_stack_struct_narrow(self):
        # the function stores a 1-byte zero to the 8-byte leading member of a stack struct
        proj, dec = self._decompile_dec("zero_stack_struct_byte", "init_record")
        assert re.search(r"^\s+\*\(unsigned char \*\)&v\d+\.field_0 = 0;", dec.codegen.text, re.MULTILINE) is not None
        # one byte is written when the constant is typed as a struct of another size
        pair = SimStruct({"x": SimTypeInt(), "y": SimTypeInt()}, name="P")
        typed = self._store_of_typed_zero(proj, dec, pair)
        assert re.fullmatch(r"\*\(uint8_t \*\)&v\d+\.field_0 = 0;", typed) is not None, typed

    def test_write_leading_member_of_stack_struct_struct_source(self):
        # the function stores its 8-byte argument over the two 4-byte leading members of a stack struct
        proj, dec = self._decompile_dec("write_two_stack_struct_members", "init_wide_record")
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
        proj.kb.dec_variables[codegen._func.addr].set_variable_type(src_var, pair)
        codegen.ailexpr2cnode.clear()
        text = codegen._handle_Stmt_Assignment(stmt).c_repr().strip()
        assert re.match(r"\*\(struct P \*\)&v\d+\.field_0 = ", text) is not None, text

    def test_leading_member_only_at_variable_base(self):
        # the function loads a pointer from the start of a stack array and reads 4 bytes through the pointer
        _, dec = self._decompile_dec("read_pointer_in_stack_array", "sum_elements")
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
        m = re.search(r"^\s+(?:unsigned )?char (\w+)\[8\];  // rbp", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        assert re.search(rf"^\s+{var} = \w", text, re.MULTILINE) is not None, text
        assert re.search(r"\(\w+\[\d+\]\)", text) is None, text

    def test_extract_from_dereferenced_leading_member(self):
        # the function reads the leading 8 bytes and the leading 4 bytes of a stack struct with 16 bytes of padding
        text = self._decompile("read_stack_struct_padding", "init_record_tail", "add_one")
        m = re.search(r"^\s+st_\w+ (v\d+);", text, re.MULTILINE)
        assert m is not None, text
        var = m.group(1)
        # the low 4 of the leading 8 bytes are read without taking the address of a dereference
        m = re.search(rf"^\s+(v\d+) = \*\(unsigned int \*\)&?{var}\.padding_0(\[0\])?;", text, re.MULTILINE)
        assert m is not None, text
        assert "&*" not in text, text
        assert f"add_one({m.group(1)})" in text, text
        # the second call to `init_record_tail()` may write the struct, so both reads stay before the call
        assert text.count(f"init_record_tail(&{var});") == 2, text
        assert "padding_0" not in text[text.rindex("init_record_tail(") :], text

    def test_extract_beyond_leading_array_member(self):
        # the function reads the leading 4 bytes of a stack struct with 2 bytes of padding and returns the third byte
        _, dec = self._decompile_dec("read_byte_past_stack_struct_padding", "init_padded_record")
        text = dec.codegen.text
        assert re.search(r"^\s+(?:unsigned )?char padding_0\[2\];", text, re.MULTILINE) is not None, text
        # the second call to `init_padded_record()` writes the third byte, so the read stays before the call
        read = next(
            stmt
            for block in dec.clinic.graph.nodes
            for stmt in block.statements
            if isinstance(stmt, ailment.Stmt.Assignment)
        )
        vvar = read.src.operands[0].operands[0]
        assert isinstance(vvar, ailment.Expr.VirtualVariable) and vvar.was_stack and vvar.bits == 32

        def byte_at(offset: int) -> str:
            extract = ailment.Expr.Extract(None, 8, vvar, ailment.Expr.Const(None, offset, 64), archinfo.Endness.LE)
            return FieldReferenceCleanup().handle(dec.codegen._handle(extract)).c_repr()

        assert re.fullmatch(r"\*&v\d+\.padding_0\[1\]", byte_at(1)) is not None, byte_at(1)
        # byte 2 is past the 2-byte padding, so it is not an element of the padding
        assert re.search(r"padding_0\)?\[", byte_at(2)) is None, byte_at(2)
        assert re.search(r"\+ 2\)$", byte_at(2)) is not None, byte_at(2)


class TestStructMemberSlotReuse(unittest.TestCase):
    def test_struct_member_read_before_overwrite(self):
        # gcc -O2 of: s.a = x; s.b = y; g(&s); old = s.a; s.a = y + 1; h(old); g(&s); return s.b;
        # The old s.a is reloaded into rdi before the slot is overwritten, so `h()` gets the old value.
        f_addr, g_addr, h_addr = 0x401130, 0x401180, 0x401190
        code = bytes.fromhex(
            "55534889f34883c3014883ec184889e548893c244889ef4889742408e82f000000488b3c2448891c24e832000000"
            "4889efe81a000000488b4424084883c4185b5dc3662e0f1f8400000000000f1f4000"
            "488b074803470848894708c30f1f4000"  # g
            "48893d812e0000c3"  # h
        )
        proj = angr.load_shellcode(code, arch="AMD64", load_address=f_addr)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[f_addr, g_addr, h_addr])
        proj.analyses.CompleteCallingConventions(recover_variables=False)
        proj.kb.functions[g_addr].name = "g"
        proj.kb.functions[h_addr].name = "h"
        arch = proj.arch
        struct = SimStruct({"a": SimTypeLongLong(), "b": SimTypeLongLong()}, name="S").with_arch(arch)
        proj.kb.functions[g_addr].prototype = SimTypeFunction([SimTypePointer(struct)], SimTypeLongLong()).with_arch(
            arch
        )
        proj.kb.functions[h_addr].prototype = SimTypeFunction([SimTypeLongLong()], SimTypeBottom()).with_arch(arch)

        dec = proj.analyses.Decompiler(proj.kb.functions[f_addr], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        text = dec.codegen.text
        assert re.search(r"\b(v\d+)\.a = [^;]+;\s*h\(\1\.a\);", text) is None, text
        written = re.search(r"\b(v\d+)\.a = a0;", text)
        assert written is not None, text
        assert re.search(rf"\bh\({written.group(1)}\.a\);", text) is not None, text


class _FakeVariableManager:
    """
    A variable manager that answers `find_variables_by_atom()` from a fixed table.
    The table maps `(stmt_idx, atom idx)` to `(variable, offset)`.
    """

    def __init__(self, atom_vars):
        self.atom_vars = atom_vars

    def find_variables_by_atom(self, block_addr, stmt_idx, atom, block_idx=None):  # pylint:disable=unused-argument
        v = self.atom_vars.get((stmt_idx, atom.idx))
        return {v} if v is not None else set()

    def unified_variable(self, variable):
        return variable


class _FakeVariablesPlugin:
    def __init__(self, manager):
        self.manager = manager

    def __getitem__(self, key):
        return self.manager

    def get_global_manager(self, flavor=None):  # pylint:disable=unused-argument
        return self

    def get_global_variables(self, addr):  # pylint:disable=unused-argument
        return set()


class _FakeKB:
    def __init__(self, manager):
        self.variables = _FakeVariablesPlugin(manager)


class _FakeFunction:
    addr = 0x400000


class _FakeLiveness:
    def __init__(self, block):
        self.model = type("model", (), {"live_outs": {(block.addr, block.idx): VVarSet()}})()


class TestStructMemberLinking(unittest.TestCase):
    """
    These tests link one hand-built block against a 0x34-byte struct-typed stack variable at -0x34.
    Both shapes come from devirtualized VM bodies and do not occur in the sweep binaries on master.
    """

    STRUCT = SimStackVariable(-0x34, 0x34, ident="s_34", name="s")

    @classmethod
    def _link(cls, statements, atom_vars):
        block = Block(0x400000, 0x10, statements=statements, idx=0)
        graph = networkx.DiGraph()
        graph.add_node(block)
        clinic = Clinic.__new__(Clinic)
        clinic.function = _FakeFunction()
        # the project is only consulted for constants
        clinic.project = angr.load_shellcode(b"\x90", arch="AMD64")
        clinic.flavor = None
        clinic.entry_node_addr = (block.addr, block.idx)
        clinic.variable_map = VariableMap()
        clinic._stack_complex_types = {cls.STRUCT.offset: (cls.STRUCT, 0x34)}
        clinic._stack_complex_type_offsets = [cls.STRUCT.offset]
        clinic._stack_vvar_struct_cover = {}
        clinic._stack_vvars_outside_struct = {}
        clinic._pending_stack_memory_members = []
        clinic._link_variables_on_block(block, _FakeKB(_FakeVariableManager(atom_vars)))
        clinic._map_stack_vvars_to_struct_members(graph, _FakeLiveness(block))
        return clinic.variable_map

    def test_load_through_unmapped_vvar_is_not_a_member(self):
        # w covers the struct and is read after v overwrites part of w, so v stays its own variable. A load through &v
        # must then not read the struct either.
        m = Manager()
        whole = VirtualVariable(m.next_atom(), 1, 0x34 * 8, VirtualVariableCategory.STACK, oident=-0x34)
        part = VirtualVariable(m.next_atom(), 2, 48, VirtualVariableCategory.STACK, oident=-18)
        part_use = VirtualVariable(m.next_atom(), 2, 48, VirtualVariableCategory.STACK, oident=-18)
        whole_use = VirtualVariable(m.next_atom(), 1, 0x34 * 8, VirtualVariableCategory.STACK, oident=-0x34)
        load = Load(
            m.next_atom(),
            BinaryOp(
                m.next_atom(),
                BinaryOpKind.Add,
                [UnaryOp(m.next_atom(), UnaryOpKind.Reference, part_use, bits=64), Const(m.next_atom(), 2, 64)],
                False,
                bits=64,
            ),
            2,
            "Iend_LE",
        )

        def reg(varid):
            return VirtualVariable(m.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=16)

        statements = [
            Assignment(m.next_atom(), whole, reg(10), ins_addr=0x400000),
            Assignment(m.next_atom(), part, reg(11), ins_addr=0x400004),
            Assignment(m.next_atom(), reg(12), load, ins_addr=0x400008),
            Assignment(m.next_atom(), reg(13), whole_use, ins_addr=0x40000C),
        ]
        part_var = SimStackVariable(-18, 6, ident="s_12")
        vm = self._link(
            statements,
            {
                (0, whole.idx): (self.STRUCT, 0),
                (1, part.idx): (part_var, 0),
                (2, part_use.idx): (part_var, 0),
                (2, load.idx): (part_var, 2),
                (3, whole_use.idx): (self.STRUCT, 0),
            },
        )
        assert vm.struct_member(part) is None
        assert vm.struct_member(load) is None

    def test_load_linked_to_unmapped_variable_is_not_a_member(self):
        # x overwrites bytes of w that are read afterwards, so x stays its own variable. p does not, so p is a member.
        # A load through &p that reads x must not read the struct.
        m = Manager()

        def stack(varid, offset, size):
            return VirtualVariable(m.next_atom(), varid, size * 8, VirtualVariableCategory.STACK, oident=offset)

        def reg(varid, bits=64):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16)

        whole, p, x = stack(1, -0x34, 0x34), stack(2, -18, 6), stack(3, -24, 16)
        p_use, whole_use = stack(2, -18, 6), stack(1, -0x34, 0x34)
        load = Load(
            m.next_atom(),
            BinaryOp(
                m.next_atom(),
                BinaryOpKind.Add,
                [UnaryOp(m.next_atom(), UnaryOpKind.Reference, p_use, bits=64), Const(m.next_atom(), 2, 64)],
                False,
                bits=64,
            ),
            4,
            "Iend_LE",
        )
        statements = [
            Assignment(m.next_atom(), whole, reg(10, 0x34 * 8), ins_addr=0x400000),
            Assignment(m.next_atom(), p, reg(11, 48), ins_addr=0x400004),
            Assignment(m.next_atom(), x, reg(12, 128), ins_addr=0x400008),
            Assignment(m.next_atom(), reg(13, 32), load, ins_addr=0x40000C),
            Assignment(
                m.next_atom(),
                reg(14, 32),
                Extract(m.next_atom(), 32, whole_use, Const(m.next_atom(), 0x34 - 24, 64), "Iend_LE"),
                ins_addr=0x400010,
            ),
        ]
        p_var = SimStackVariable(-18, 6, ident="s_12")
        x_var = SimStackVariable(-24, 16, ident="s_18")
        vm = self._link(
            statements,
            {
                (0, whole.idx): (self.STRUCT, 0),
                (1, p.idx): (p_var, 0),
                (2, x.idx): (x_var, 0),
                (3, p_use.idx): (p_var, 0),
                (3, load.idx): (x_var, 8),
                (4, whole_use.idx): (self.STRUCT, 0),
            },
        )
        assert vm.struct_member(p) == (self.STRUCT, 0x34 - 18)
        assert vm.struct_member(x) is None
        assert vm.struct_member(load) is None

    def test_vvar_in_struct_region_variable_is_a_member(self):
        # The reference to v is linked to the variable of the whole region. v is still a member at its own offset.
        m = Manager()
        part = VirtualVariable(m.next_atom(), 2, 32, VirtualVariableCategory.STACK, oident=-20)
        part_ref = VirtualVariable(m.next_atom(), 2, 32, VirtualVariableCategory.STACK, oident=-20)
        statements = [
            Assignment(
                m.next_atom(),
                part,
                VirtualVariable(m.next_atom(), 10, 32, VirtualVariableCategory.REGISTER, oident=16),
                ins_addr=0x400000,
            ),
            Assignment(
                m.next_atom(),
                VirtualVariable(m.next_atom(), 11, 64, VirtualVariableCategory.REGISTER, oident=24),
                UnaryOp(m.next_atom(), UnaryOpKind.Reference, part_ref, bits=64),
                ins_addr=0x400004,
            ),
        ]
        vm = self._link(
            statements,
            {(0, part.idx): (SimStackVariable(-20, 4, ident="s_14"), 0), (1, part_ref.idx): (self.STRUCT, None)},
        )
        assert vm.struct_member(part) == (self.STRUCT, 0x34 - 20)
        assert vm.struct_member(part_ref) == (self.STRUCT, 0x34 - 20)

    def test_vvar_linked_to_struct_and_other_variable_is_a_member(self):
        # One occurrence of the whole-struct vvar is linked to the struct, and another occurrence is linked to a
        # separate variable at the same slot. All occurrences must render as the struct.
        m = Manager()
        whole = VirtualVariable(m.next_atom(), 2, 0x34 * 8, VirtualVariableCategory.STACK, oident=-0x34)
        whole_ref = VirtualVariable(m.next_atom(), 2, 0x34 * 8, VirtualVariableCategory.STACK, oident=-0x34)
        statements = [
            Assignment(
                m.next_atom(),
                whole,
                VirtualVariable(m.next_atom(), 10, 0x34 * 8, VirtualVariableCategory.REGISTER, oident=16),
                ins_addr=0x400000,
            ),
            Assignment(
                m.next_atom(),
                VirtualVariable(m.next_atom(), 11, 64, VirtualVariableCategory.REGISTER, oident=24),
                UnaryOp(m.next_atom(), UnaryOpKind.Reference, whole_ref, bits=64),
                ins_addr=0x400004,
            ),
        ]
        other = SimStackVariable(-0x34, 0x34, ident="s_34_other")
        vm = self._link(statements, {(0, whole.idx): (other, 0), (1, whole_ref.idx): (self.STRUCT, None)})
        assert vm.struct_member(whole) == (self.STRUCT, 0)
        assert vm.struct_member(whole_ref) == (self.STRUCT, 0)

    def test_vvars_of_one_variable_are_mapped_together(self):
        # a and b belong to one variable x. b overwrites bytes of w while w is still read, so b stays x. Then a must
        # stay x too.
        m = Manager()

        def stack(varid, offset):
            return VirtualVariable(m.next_atom(), varid, 32, VirtualVariableCategory.STACK, oident=offset)

        def reg(varid):
            return VirtualVariable(m.next_atom(), varid, 32, VirtualVariableCategory.REGISTER, oident=16)

        w, b, a, w_use = stack(1, -0x34), stack(2, -0x34), stack(3, -0x30), stack(1, -0x34)
        statements = [
            Assignment(m.next_atom(), w, reg(10), ins_addr=0x400000),
            Assignment(m.next_atom(), b, reg(11), ins_addr=0x400004),
            Assignment(m.next_atom(), a, reg(12), ins_addr=0x400008),
            Assignment(m.next_atom(), reg(13), w_use, ins_addr=0x40000C),
        ]
        x = SimStackVariable(-0x34, 8, ident="s_34_x")
        vm = self._link(
            statements,
            {
                (0, w.idx): (self.STRUCT, 0),
                (1, b.idx): (x, 0),
                (2, a.idx): (x, 4),
                (3, w_use.idx): (self.STRUCT, 0),
            },
        )
        assert vm.struct_member(b) is None
        assert vm.struct_member(a) is None

    def test_taking_the_address_of_the_older_value_is_not_a_read(self):
        # w is only referenced after v overwrites part of w. The reference names the storage, so v is a member.
        m = Manager()
        whole = VirtualVariable(m.next_atom(), 1, 0x34 * 8, VirtualVariableCategory.STACK, oident=-0x34)
        part = VirtualVariable(m.next_atom(), 2, 48, VirtualVariableCategory.STACK, oident=-18)
        whole_ref = VirtualVariable(m.next_atom(), 1, 0x34 * 8, VirtualVariableCategory.STACK, oident=-0x34)

        def reg(varid, bits):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16)

        statements = [
            Assignment(m.next_atom(), whole, reg(10, 0x34 * 8), ins_addr=0x400000),
            Assignment(m.next_atom(), part, reg(11, 48), ins_addr=0x400004),
            Assignment(
                m.next_atom(),
                reg(12, 64),
                UnaryOp(m.next_atom(), UnaryOpKind.Reference, whole_ref, bits=64),
                ins_addr=0x400008,
            ),
        ]
        vm = self._link(
            statements,
            {
                (0, whole.idx): (self.STRUCT, 0),
                (1, part.idx): (SimStackVariable(-18, 6, ident="s_12"), 0),
                (2, whole_ref.idx): (self.STRUCT, None),
            },
        )
        assert vm.struct_member(part) == (self.STRUCT, 0x34 - 18)

    def _link_insert_then_read(self, read_offset: int):
        # `n = Insert(w, 0, 8 bytes)` is a variable of its own. w is read at `read_offset` afterwards.
        m = Manager()
        bits = 0x34 * 8

        def whole(varid):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.STACK, oident=-0x34)

        def reg(varid, reg_bits):
            return VirtualVariable(m.next_atom(), varid, reg_bits, VirtualVariableCategory.REGISTER, oident=16)

        w, w_base, n, w_use = whole(1), whole(1), whole(2), whole(1)
        statements = [
            Assignment(m.next_atom(), w, reg(10, bits), ins_addr=0x400000),
            Assignment(
                m.next_atom(),
                n,
                Insert(m.next_atom(), w_base, Const(m.next_atom(), 0, 64), reg(11, 64), "Iend_LE"),
                ins_addr=0x400004,
            ),
            Assignment(
                m.next_atom(),
                reg(12, 32),
                Extract(m.next_atom(), 32, w_use, Const(m.next_atom(), read_offset, 64), "Iend_LE"),
                ins_addr=0x400008,
            ),
        ]
        other = SimStackVariable(-0x34, 0x34, ident="s_34_other")
        vm = self._link(
            statements,
            {
                (0, w.idx): (self.STRUCT, 0),
                (1, n.idx): (other, 0),
                (1, w_base.idx): (self.STRUCT, 0),
                (2, w_use.idx): (self.STRUCT, 0),
            },
        )
        return vm.struct_member(n)

    def test_insert_only_conflicts_with_reads_of_the_inserted_bytes(self):
        # the bytes of w that n did not replace are the same in w and in n
        assert self._link_insert_then_read(16) == (self.STRUCT, 0)
        assert self._link_insert_then_read(4) is None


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
