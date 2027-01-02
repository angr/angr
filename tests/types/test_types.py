#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

import json
import unittest
from typing import cast

import archinfo
import pydemumble
from archinfo import Endness

import angr
from angr import AngrMissingTypeError
from angr.sim_type import (
    SimCppClass,
    SimStruct,
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeCppFunction,
    SimTypeDouble,
    SimTypeEnum,
    SimTypeFixedSizeArray,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLong,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeRef,
    SimTypeReference,
    SimTypeString,
    SimTypeTop,
    SimTypeWideChar,
    SimUnion,
    TypeRef,
    parse_cpp_file,
)
from angr.utils.library import convert_cppproto_to_py, convert_cproto_to_py
from angr.utils.types import (
    dereference_simtype,
    find_type_refs,
    replace_pointer_pts_to,
    type_collections_for_lib,
)


class TestTypes(unittest.TestCase):
    def test_cproto_conversion(self):
        # A normal function declaration
        cproto_0 = "int main(int argc, char** argv);"
        pyproto_name, pyproto, the_str = convert_cproto_to_py(cproto_0)

        assert pyproto_name == "main"
        assert isinstance(pyproto, SimTypeFunction)
        assert isinstance(pyproto.args[0], SimTypeInt)
        assert isinstance(pyproto.args[1], SimTypePointer)
        assert isinstance(pyproto.args[1].pts_to.pts_to, SimTypeChar)
        assert isinstance(pyproto.returnty, SimTypeInt)

        # Directly comparing the strings... how bad can I be?
        assert the_str == (
            '# int main(int argc, char** argv);\n"main": SimTypeFunction([SimTypeInt(signed=True), SimTypePointer('
            'SimTypePointer(SimTypeChar(), offset=0), offset=0)], SimTypeInt(signed=True), arg_names=["argc", "argv"]),'
        )

        # A bad function declaration
        cproto_1 = "int bad(xxxxxxx);"
        pyproto_name, pyproto, the_str = convert_cproto_to_py(cproto_1)  # pylint:disable=unused-variable

        assert pyproto_name == "bad"
        assert pyproto is not None

        # A even worse function declaration
        # Special thanks to @schieb, see GitHub PR #958
        cproto_2 = "__attribute__ ((something)) void foo(void);"
        pyproto_name, pyproto, the_str = convert_cproto_to_py(cproto_2)  # pylint:disable=unused-variable

        assert pyproto_name == "foo"

    def test_cppproto_conversion(self):
        # a demangled class constructor prototype, without parameter names
        proto_0 = (
            "std::basic_ifstream<char, std::char_traits<char>>::basic_ifstream<char, std::char_traits<char>>("
            "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>> const&, std::_Ios_Openmode)"
        )
        name, proto, _ = convert_cppproto_to_py(proto_0, with_param_names=False)
        assert proto is not None
        assert proto.ctor is True
        assert name == "std::basic_ifstream<char, std::char_traits<char>>::basic_ifstream<char, std::char_traits<char>>"
        assert len(proto.args) == 3
        assert isinstance(proto.args[0], SimTypePointer)  # this
        assert isinstance(proto.args[1], SimTypeReference)
        assert isinstance(proto.args[1].refs, SimTypeString)
        assert (
            proto.args[1].refs.name == "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>"
        )
        # assert proto.args[1].refs.unqualified_name(lang="c++") == "basic_string"

        proto_1 = "void std::basic_string<CharT,Traits,Allocator>::push_back(CharT ch)"
        name, proto, _ = convert_cppproto_to_py(proto_1, with_param_names=True)
        assert proto is not None
        assert name == "std::basic_string<CharT, Traits, Allocator>::push_back"
        assert isinstance(proto.returnty, SimTypeBottom)
        assert isinstance(proto.args[0], SimTypePointer)  # this
        assert isinstance(proto.args[1], SimTypeChar)

        proto_2 = "void std::basic_string<CharT,Traits,Allocator>::swap(basic_string& other)"
        name, proto, _ = convert_cppproto_to_py(proto_2, with_param_names=True)
        assert proto is not None
        assert name == "std::basic_string<CharT, Traits, Allocator>::swap"
        assert isinstance(proto.returnty, SimTypeBottom)
        assert isinstance(proto.args[0], SimTypePointer)  # this
        assert isinstance(proto.args[1], SimTypeReference)
        assert isinstance(proto.args[1].refs, SimTypeString)

        proto_3 = "std::ios_base::~ios_base()"
        name, proto, _ = convert_cppproto_to_py(proto_3, with_param_names=True)
        assert proto is not None
        assert name == "std::ios_base::~ios_base"
        assert proto.dtor is True
        assert isinstance(proto.returnty, SimTypeBottom)

        proto_4 = "std::ios_base::~ios_base()"
        name, proto, _ = convert_cppproto_to_py(proto_4, with_param_names=True)
        assert proto is not None
        assert name == "std::ios_base::~ios_base"

        proto_5 = "void foo(int & bar);"
        name, proto, _ = convert_cppproto_to_py(proto_5, with_param_names=True)
        assert proto is not None
        assert name == "foo"
        # note that there is no "this" pointer
        assert len(proto.args) == 1
        assert isinstance(proto.args[0], SimTypeReference)
        assert isinstance(proto.args[0].refs, SimTypeInt)
        assert isinstance(proto.returnty, SimTypeBottom)

    def test_cppproto_parse_operator_new(self):
        proto = "operator new(unsigned long)"
        _, proto, _ = convert_cppproto_to_py(proto)
        assert proto is not None
        assert len(proto.args) == 1

    def test_cppproto_parse_msvc_fixed_width_integer(self):
        # A demangled MSVC signature carries no parameter names, so a fixed-width integer ends at a
        # comma or a closing parenthesis. Both of these are demangled symbols of
        # binaries/tests/x86_64/windows/msvcr120.dll.
        _, proto, _ = convert_cppproto_to_py(
            "void Concurrency::set_task_execution_resources(unsigned __int64)", with_param_names=False
        )
        assert proto is not None
        assert isinstance(proto.args[1], SimTypeLongLong)

        _, proto, _ = convert_cppproto_to_py(
            "unsigned __int64 Concurrency::event::wait_for_multiple("
            "class Concurrency::event **, unsigned __int64, bool, unsigned int)",
            with_param_names=False,
        )
        assert proto is not None
        assert isinstance(proto.args[2], SimTypeLongLong)
        assert isinstance(proto.returnty, SimTypeLongLong)

    def test_cppproto_parse_operator_shl(self):
        proto = "std::ostream::operator<<(std::ostream& (*)(std::ostream&))"
        _, proto, _ = convert_cppproto_to_py(proto)
        assert proto is not None
        assert len(proto.args) == 2

    def test_cppproto_parse_class_destructor(self):
        mangled_proto = "??1?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@XZ"
        proto = pydemumble.demangle(mangled_proto)
        _, proto, _ = convert_cppproto_to_py(proto)
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.dtor is True
        assert proto.convention == "__thiscall"
        assert len(proto.args) == 1

    def test_cppproto_parse_std_string_operator_equals(self):
        mangled_proto = "??4?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV01@ABV01@@Z"
        proto = pydemumble.demangle(mangled_proto)
        _, proto, _ = convert_cppproto_to_py(proto)
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.ctor is False
        assert proto.dtor is False
        assert proto.convention == "__thiscall"
        assert len(proto.args) == 2

    def test_struct_deduplication(self):
        angr.types.register_types(angr.types.parse_type("struct ahdr { int a ;}"))
        angr.types.register_types(angr.types.parse_type("struct bhdr { int b ;}"))
        angr.types.register_types(angr.types.parse_type("struct chdr { int c ;}"))
        dhdr = angr.types.parse_type("struct dhdr { struct ahdr a; struct bhdr b; struct chdr c;}")
        assert isinstance(dhdr, SimStruct)
        assert isinstance(dhdr.fields["a"], SimStruct)
        assert dhdr.fields["a"].fields

    def test_parse_type(self):
        int_ptr = angr.types.parse_type("int *")
        assert isinstance(int_ptr, SimTypePointer)
        assert isinstance(int_ptr.pts_to, SimTypeInt)

        char_ptr = angr.types.parse_type("char *c")
        assert isinstance(char_ptr, SimTypePointer)
        assert isinstance(char_ptr.pts_to, SimTypeChar)

        struct_parse_type = angr.types.parse_type("struct parse_type { char c; float f; }")
        assert isinstance(struct_parse_type, SimStruct)
        assert struct_parse_type.name == "parse_type"
        assert len(struct_parse_type.fields) == 2
        assert isinstance(struct_parse_type.fields["c"], SimTypeChar)
        assert isinstance(struct_parse_type.fields["f"], SimTypeFloat)

        union_dcba = angr.types.parse_type("union dcba { double d; long long int lli; }")
        assert isinstance(union_dcba, SimUnion)
        assert union_dcba.name == "dcba"
        assert len(union_dcba.members) == 2
        assert isinstance(union_dcba.members["d"], SimTypeDouble)
        assert isinstance(union_dcba.members["lli"], SimTypeLongLong)

        struct_llist = angr.types.parse_type("struct llist { int data; struct llist * next; }")
        assert isinstance(struct_llist, SimStruct)
        assert struct_llist.name == "llist"
        assert len(struct_llist.fields) == 2
        assert isinstance(struct_llist.fields["data"], SimTypeInt)
        assert isinstance(struct_llist.fields["next"], SimTypePointer)
        assert isinstance(struct_llist.fields["next"].pts_to, SimStruct)
        assert struct_llist.fields["next"].pts_to.name == "llist"

        func_ptr = angr.types.parse_type("double (*) (int, float)")
        assert isinstance(func_ptr, SimTypePointer)
        assert isinstance(func_ptr.pts_to, SimTypeFunction)
        assert isinstance(func_ptr.pts_to.returnty, SimTypeDouble)
        assert len(func_ptr.pts_to.args) == 2
        assert isinstance(func_ptr.pts_to.args[0], SimTypeInt)
        assert isinstance(func_ptr.pts_to.args[1], SimTypeFloat)

    def test_parse_integer_constants(self):
        # u and l suffixes and octal used to give an array size of 0 and wrong enum values
        for text, value in [("16u", 16), ("0x10UL", 16), ("020", 16), ("16LL", 16), ("1u << 4", 16), ("00", 0)]:
            struct = angr.types.parse_type(f"struct s {{ char name[{text}]; }}")
            assert isinstance(struct, SimStruct)
            array = struct.fields["name"]
            assert isinstance(array, SimTypeFixedSizeArray)
            assert array.length == value, text
            enum = angr.types.parse_type(f"enum {{ A = {text} }}")
            assert isinstance(enum, SimTypeEnum)
            assert enum.members == {"A": value}, text

    def test_parse_file_with_predefined_types(self):
        declarations, types = angr.sim_type.parse_file(
            "typedef long custom_time_t; struct custom_timespec { custom_time_t tv_sec; custom_t value; };",
            predefined_types={"custom_t": SimTypeInt()},
        )
        assert not declarations
        assert isinstance(types["custom_time_t"], SimTypeLong)
        assert isinstance(types["struct custom_timespec"].fields["tv_sec"], SimTypeLong)
        assert isinstance(types["struct custom_timespec"].fields["value"], SimTypeInt)

    def test_parse_type_with_changing_predefined_types(self):
        # parse_type_with_name reuses a parser, so each call must reset its scope and token state.
        for name, ty in (("custom_t", SimTypeInt()), ("other_t", SimTypeChar()), ("custom_t", SimTypeLong())):
            with self.subTest(name=name, ty=type(ty)):
                parsed = angr.sim_type.parse_type(f"{name} *", predefined_types={name: ty})
                assert isinstance(parsed, SimTypePointer)
                assert isinstance(parsed.pts_to, type(ty))

    def test_parse_type_no_basic_types(self):
        time_t = angr.types.parse_type("time_t")
        assert isinstance(time_t, SimTypeLong)

        byte = angr.types.parse_type("byte")
        assert isinstance(byte, SimTypeNum)
        assert byte.size == 8
        assert not byte.signed

    def test_self_referential_struct_or_union(self):
        struct_llist = angr.types.parse_type("struct llist { int data; struct llist *next; }")
        assert isinstance(struct_llist, SimStruct)
        assert isinstance(struct_llist.fields["next"], SimTypePointer)
        next_struct_llist = struct_llist.fields["next"].pts_to
        assert len(next_struct_llist.fields) == 2
        assert isinstance(next_struct_llist.fields["data"], SimTypeInt)
        assert isinstance(next_struct_llist.fields["next"], SimTypePointer)

        union_heap = angr.types.parse_type("union heap { int data; union heap *forward; }")
        assert isinstance(union_heap, SimUnion)
        assert isinstance(union_heap.members["forward"], SimTypePointer)
        forward_union_heap = union_heap.members["forward"].pts_to
        assert len(forward_union_heap.members) == 2
        assert isinstance(forward_union_heap.members["data"], SimTypeInt)
        assert isinstance(forward_union_heap.members["forward"], SimTypePointer)

    def test_union_struct_referencing_each_other(self):
        angr.types.register_types(angr.types.parse_type("struct a"))
        angr.types.register_types(angr.types.parse_type("struct b"))
        a = angr.types.parse_type("struct a { struct b *b_ptr; }")
        b = angr.types.parse_type("struct b { struct a *a_ptr; }")
        assert isinstance(a, SimStruct)
        assert isinstance(b, SimStruct)

        assert len(a.fields) == 1
        assert isinstance(a.fields["b_ptr"], SimTypePointer)
        assert isinstance(a.fields["b_ptr"].pts_to, SimStruct)
        assert a.fields["b_ptr"].pts_to.name == "b"

        assert len(b.fields) == 1
        assert isinstance(b.fields["a_ptr"], SimTypePointer)
        assert isinstance(b.fields["a_ptr"].pts_to, SimStruct)
        assert b.fields["a_ptr"].pts_to.name == "a"

        angr.types.register_types(angr.types.parse_type("union a"))
        angr.types.register_types(angr.types.parse_type("union b"))
        a = angr.types.parse_type("union a { union b *b_ptr; }")
        b = angr.types.parse_type("union b { union a *a_ptr; }")
        assert isinstance(a, SimUnion)
        assert isinstance(b, SimUnion)

        assert len(a.members) == 1
        assert isinstance(a.members["b_ptr"], SimTypePointer)
        assert isinstance(a.members["b_ptr"].pts_to, SimUnion)
        assert a.members["b_ptr"].pts_to.name == "b"

        assert len(b.members) == 1
        assert isinstance(b.members["a_ptr"], SimTypePointer)
        assert isinstance(b.members["a_ptr"].pts_to, SimUnion)
        assert b.members["a_ptr"].pts_to.name == "a"

    def test_top_type(self):
        angr.types.register_types({"undefined": SimTypeTop()})
        fdef: dict[str, SimTypeFunction] = angr.types.parse_defns("undefined f(undefined param_1, int param_2);")
        sig = fdef["f"]
        assert sig.args == (SimTypeTop(), SimTypeInt())

    def test_arg_names(self):
        angr.types.register_types({"undefined": SimTypeTop()})
        fdef: dict[str, SimTypeFunction] = angr.types.parse_defns("int f(int param_1, int param_2);")
        sig = fdef["f"]
        assert sig.arg_names == ("param_1", "param_2")

        # Check that arg_names survive a with_arch call
        nsig = sig.with_arch(archinfo.ArchAMD64())
        assert sig.arg_names == nsig.arg_names, (
            "Function type generated with .with_arch() doesn't have identical arg_names"
        )

        # If for some reason only some of the parameters are named,
        # the list can only be partially not None, but has to match the positions
        fdef: dict[str, SimTypeFunction] = angr.types.parse_defns("int f(int param1, int);")
        sig = fdef["f"]
        assert sig.arg_names == ("param1", None)

        fdef: dict[str, SimTypeFunction] = angr.types.parse_defns("int f();")
        sig = fdef["f"]
        assert sig.arg_names == ()

    def test_varargs(self):
        fdef = angr.types.parse_defns("int printf(const char *fmt, ...);")
        sig = fdef["printf"]

        assert sig.variadic
        assert "..." in repr(sig)
        assert len(sig.args) == 1
        assert len(sig.arg_names) == 1
        assert "..." not in sig._init_str()

    def test_forward_declaration_typedef_struct(self):
        _, extra_types = angr.types.parse_file("typedef struct _A A; struct _A {int a;int b;};")
        assert isinstance(extra_types["A"], SimStruct)
        assert isinstance(extra_types["struct _A"], SimStruct)

        assert extra_types["A"].fields is not None
        assert isinstance(extra_types["A"].fields["a"], SimTypeInt)
        assert isinstance(extra_types["A"].fields["b"], SimTypeInt)

        assert extra_types["struct _A"].fields is not None
        assert isinstance(extra_types["struct _A"].fields["a"], SimTypeInt)
        assert isinstance(extra_types["struct _A"].fields["b"], SimTypeInt)

    def test_forward_declaration_typedef_union(self):
        _, extra_types = angr.types.parse_file("typedef union _A A; union _A {int a;int b;};")
        assert isinstance(extra_types["A"], SimUnion)
        assert isinstance(extra_types["union _A"], SimUnion)

        assert extra_types["A"].members is not None
        assert isinstance(extra_types["A"].members["a"], SimTypeInt)
        assert isinstance(extra_types["A"].members["b"], SimTypeInt)

        assert extra_types["union _A"].members is not None
        assert isinstance(extra_types["union _A"].members["a"], SimTypeInt)
        assert isinstance(extra_types["union _A"].members["b"], SimTypeInt)

    def test_bitfield_struct(self):
        code = """
        struct bitfield_struct {
            uint64_t    qword;
            uint64_t    a    : 36,
                        b     :  8,
                        c  :  7,
                        d      : 12,
                        e      :  1;
            char*       name;
        }"""
        ty = angr.types.parse_type(code)
        assert isinstance(ty, SimStruct)
        ty = ty.with_arch(archinfo.ArchAArch64())
        assert [(t.size, t.offset) for t in list(ty.fields.values())[1:-1]] == [  # type: ignore
            (36, 0),
            (8, 4),
            (7, 4),
            (12, 3),
            (1, 7),
        ]

    def test_struct_size_includes_trailing_padding(self):
        arch = archinfo.ArchAMD64()
        s = angr.types.parse_type("struct s { long a; char b; }").with_arch(arch)
        assert isinstance(s, SimStruct)
        assert s.size == 16 * 8

        outer = SimStruct({"in": s, "c": angr.types.parse_type("char")}, name="outer").with_arch(arch)
        assert outer.offsets == {"in": 0, "c": 16}
        assert outer.size == 24 * 8

        # an array of structs strides by sizeof(struct)
        proj = angr.load_shellcode(b"\xc3", arch="amd64")
        state = proj.factory.blank_state()
        state.memory.store(0x1000, b"A" * 8 + b"B" + b"\x00" * 7 + b"C" * 8 + b"D" + b"\x00" * 7)
        arr = state.mem[0x1000].with_type(SimTypeFixedSizeArray(s, 2)).resolved
        assert state.solver.eval(arr[1]["b"]) == ord("D")

        # packed structs disregard the alignment of their fields, so they are not padded
        packed = SimStruct(dict(s.fields), name="packed", pack=True).with_arch(arch)
        assert packed.alignment == 1
        assert packed.size == 9 * 8
        holder = SimStruct({"c": SimTypeChar(), "p": packed}, name="holder").with_arch(arch)
        assert holder.offsets == {"c": 0, "p": 1}
        assert holder.size == 10 * 8

        # packed and aligned: laid out packed, then padded to the given alignment
        packed_aligned = SimStruct(dict(s.fields), name="packed_aligned", pack=True, align=4).with_arch(arch)
        assert packed_aligned.alignment == 4
        assert packed_aligned.size == 12 * 8

    def test_sub_byte_types_align_to_one_byte(self):
        # SimTypeNum is sized in bits, so a type narrower than a byte used to report an
        # alignment of zero -- the truncated quotient -- and every struct laying such a
        # field out divided by zero while rounding the running bit offset up.
        arch = archinfo.ArchX86()

        assert [SimTypeNum(bits).with_arch(arch).alignment for bits in range(1, 9)] == [1] * 8
        assert SimTypeInt().with_arch(arch).alignment == 4  # wider types are unchanged

        # Aggregates take a max() over their members, so they propagated the zero outwards.
        assert SimTypeFixedSizeArray(SimTypeNum(4), 3).with_arch(arch).alignment == 1
        assert SimUnion({"m": SimTypeNum(4)}, name="nibble_union").with_arch(arch).alignment == 1

        nibble = cast(SimStruct, SimStruct({"b": SimTypeNum(4)}, name="nibble").with_arch(arch))
        assert nibble.offsets == {"b": 0}
        holds_union = cast(
            SimStruct,
            SimStruct(
                {"a": SimTypeInt(), "u": SimUnion({"m": SimTypeNum(4)}, name="nibble_union2")},
                name="holds_nibble_union",
            ).with_arch(arch),
        )
        assert holds_union.offsets == {"a": 0, "u": 4}

    def test_dereference_type_anonymous_struct(self):
        angr.procedures.definitions.load_win32_type_collections()
        variant_type = angr.SIM_TYPE_COLLECTIONS["win32"].get("VARIANT")
        assert isinstance(variant_type, SimStruct)
        assert isinstance(variant_type.fields["Anonymous"], SimUnion)
        assert variant_type.fields["Anonymous"].members["Anonymous"].anonymous is True  # type: ignore
        t = dereference_simtype(variant_type, [angr.SIM_TYPE_COLLECTIONS["win32"]]).with_arch(archinfo.ArchX86())
        assert t.size is not None
        assert t.size > 0  # an exception is raised if anonymous structs are not handled correctly

    def test_win32_struct_type_declaration(self):
        t = angr.sim_type.parse_type("struct IMAGE_NT_HEADERS64*")
        ref_t = angr.utils.types.make_type_reference(t)
        expected = SimTypePointer(SimTypeRef("IMAGE_NT_HEADERS64", SimStruct))
        assert ref_t == expected
        assert t != expected

    def test_win32_struct_type_declaration_dereference_succeeds(self):
        angr.procedures.definitions.load_win32_type_collections()
        t = angr.sim_type.parse_type("struct IMAGE_NT_HEADERS64*")
        ref_t = angr.utils.types.make_type_reference(t)

        deref_t = dereference_simtype(ref_t, [angr.SIM_TYPE_COLLECTIONS["win32"]])
        assert isinstance(deref_t, SimTypePointer)
        assert isinstance(deref_t.pts_to, SimStruct)
        assert list(deref_t.pts_to.fields) == ["Signature", "FileHeader", "OptionalHeader"]

    def test_win32_struct_type_declaration_dereference_fails(self):
        angr.procedures.definitions.load_win32_type_collections()
        t = angr.sim_type.parse_type("struct IMAGE_NT_HEADERS96*")
        ref_t = angr.utils.types.make_type_reference(t)

        try:
            _deref_t = dereference_simtype(ref_t, [angr.SIM_TYPE_COLLECTIONS["win32"]])
        except AngrMissingTypeError as ex:
            assert ex.missing_type == "IMAGE_NT_HEADERS96"
        else:
            assert False, "The expected AngrMissingTypeError was not raised"

    def test_simunion_size_bottom_types(self):
        arch = archinfo.ArchAMD64()
        union_type = SimUnion(
            {"filterType": SimTypeBottom(label="Guid"), "calloutKey": SimTypeBottom(label="Guid")},
            name="<anon>",
            label="None",
        )
        union_type = union_type.with_arch(arch)
        assert union_type.size == arch.bits  # fall back to architecture word size

    def test_widechar_extraction(self):
        proj = angr.load_shellcode(b"\x90\x90\x90\x90", arch="AMD64")
        state = proj.factory.blank_state()
        state.memory.store(0xC000_0000, b"a\x00b\x00c\x00D\x00E\x00\x00\x00")

        wchar_t = SimTypeWideChar(endness=Endness.LE).with_arch(proj.arch)
        assert wchar_t.extract(state, 0xC000_0000, concrete=True) == "a"

        wchar_array = SimTypeArray(SimTypeWideChar(endness=Endness.LE), length=5).with_arch(proj.arch)
        assert wchar_array.extract(state, 0xC000_0000, concrete=True) == ["a", "b", "c", "D", "E"]

    def test_serialize_recursive_types(self):
        angr.procedures.definitions.load_win32_type_collections()
        t = angr.SIM_TYPE_COLLECTIONS["win32"].get("DEVICE_OBJECT")
        deref_t = dereference_simtype(t, [angr.SIM_TYPE_COLLECTIONS["win32"]])
        d = deref_t.to_json()
        assert isinstance(d, dict)  # shall not raise

        new_t = SimType.from_json(d)
        deref_new_t = dereference_simtype(new_t, [angr.SIM_TYPE_COLLECTIONS["win32"]])
        assert deref_t == deref_new_t

    def test_from_json_resolves_repeated_and_recursive_structs(self):
        # to_json() emits a reference for every repeated occurrence of a named struct; from_json() must resolve those
        # references (including references back to a struct that is still being decoded) to the same object
        s0 = SimStruct({"a": SimTypeInt()}, name="struct_0")
        s0.fields["self"] = SimTypePointer(s0)
        s1 = SimStruct({"p": SimTypePointer(s0)}, name="struct_1")
        s0.fields["other"] = SimTypePointer(s1)
        proto = SimTypeFunction([SimTypePointer(s0), SimTypePointer(s1)], SimTypePointer(s0))

        back = SimType.from_json(json.loads(json.dumps(proto.to_json())))
        assert isinstance(back, SimTypeFunction)
        b0 = cast(SimTypePointer, back.args[0]).pts_to
        b1 = cast(SimTypePointer, back.args[1]).pts_to
        assert isinstance(b0, SimStruct) and isinstance(b1, SimStruct)
        assert cast(SimTypePointer, b0.fields["self"]).pts_to is b0
        assert cast(SimTypePointer, b0.fields["other"]).pts_to is b1
        assert cast(SimTypePointer, b1.fields["p"]).pts_to is b0
        assert cast(SimTypePointer, back.returnty).pts_to is b0
        assert back == proto

    def test_cppclass_json_roundtrip(self):
        # SimCppClass.to_json() used to emit a bare SimTypeRef for the first occurrence of a class, so a class
        # returned by value came back from any JSON round trip (function spilling, angrdb) as a TypeRef around an
        # unresolvable SimTypeRef with no size
        arch = archinfo.ArchAMD64()
        cls = SimCppClass(members={"x": SimTypeInt()}, name="class Base::Type").with_arch(arch)
        proto = SimTypeFunction([SimTypePointer(cls)], TypeRef("class Base::Type", cls)).with_arch(arch)

        back = SimType.from_json(json.loads(json.dumps(proto.to_json())))
        assert isinstance(back, SimTypeFunction)
        ret = back.returnty
        assert isinstance(ret, TypeRef)
        assert isinstance(ret.type, SimCppClass)
        assert list(ret.type.fields) == ["x"]
        assert ret.size == 32
        # the repeated occurrence is a reference resolved to the same decoded class
        assert cast(SimTypePointer, back.args[0]).pts_to is ret.type

        empty = SimCppClass(name="class Empty").with_arch(arch)
        back_empty = SimType.from_json(json.loads(json.dumps(empty.to_json())))
        assert isinstance(back_empty, SimCppClass)
        assert back_empty.size == 0

    def test_simstruct_cmp_recursion_error(self):
        t0 = SimStruct(fields={"a": SimTypeBottom()})
        t0.fields["a"] = t0
        t1 = SimStruct(fields={"a": SimTypeBottom()})
        t1.fields["a"] = t0

        assert t0 == t1  # should not raise RecursionError

    def test_simstruct_arch_memo_cache_leak(self):
        # regression test: this bug is causing angr management to fail to display complex win32 types during
        # decompilation.
        #
        # during dereference_simtype(), SimStruct._arch_memo may leak to the parent SimStruct, causing with_arch() to
        # return an incomplete archified SimStruct.

        angr.procedures.definitions.load_win32_type_collections()
        st = SimStruct({}, name="foobar")
        # the leak from _arch_memo happens when dereference_simtype() processes st.fields["a"].pts_to, which pollutes
        # st._arch_memo
        st.fields["a"] = SimTypePointer(st)
        st.fields["b"] = SimTypeRef("UNICODE_STRING", SimStruct)

        st = st.with_arch(archinfo.ArchAMD64())

        st_deref = cast(SimStruct, dereference_simtype(st, [angr.SIM_TYPE_COLLECTIONS["win32"]]))
        assert "a" in st_deref.fields
        assert "b" in st_deref.fields
        assert "a" in st_deref.offsets
        assert "b" in st_deref.offsets  # this assertion fails because st_deref.fields["b"] is a SimTypeRef

    def test_dereference_simtype_keeps_recursive_types_cyclic(self):
        # dereference_simtype() used to call with_arch() on every level, which deep-copies the members and so
        # discards the object sharing that the memo establishes. Recursive types were unrolled into ever deeper
        # trees of struct copies with a dangling SimTypeRef at the bottom, and every extra call grew the tree.
        angr.procedures.definitions.load_win32_type_collections()
        arch = archinfo.ArchX86()
        collections = [angr.SIM_TYPE_COLLECTIONS["win32"]]

        def struct_count(t: SimType) -> tuple[int, int]:
            structs: set[int] = set()
            refs = 0
            queue = [t]
            while queue:
                ty = queue.pop()
                while isinstance(ty, (SimTypePointer, SimTypeArray, SimTypeFixedSizeArray)):
                    ty = ty.pts_to if isinstance(ty, SimTypePointer) else ty.elem_type
                if isinstance(ty, SimTypeRef):
                    refs += 1
                elif isinstance(ty, SimStruct):
                    if id(ty) in structs:
                        continue
                    structs.add(id(ty))
                    queue.extend(ty.fields.values())
                elif isinstance(ty, SimUnion):
                    queue.extend(ty.members.values())
            return len(structs), refs

        # CRITICAL_SECTION <-> CRITICAL_SECTION_DEBUG is a two-struct cycle; LIST_ENTRY points at itself
        t = SimTypePointer(SimTypeRef("CRITICAL_SECTION", SimStruct)).with_arch(arch)
        deref = dereference_simtype(t, collections)
        assert struct_count(deref) == (3, 0)

        # ... and dereferencing again changes nothing: the operation is idempotent
        for _ in range(3):
            deref = dereference_simtype(deref, collections)
            assert struct_count(deref) == (3, 0)

        # the cycle is a real cycle, not a copy
        cs = cast(SimTypePointer, deref).pts_to
        assert isinstance(cs, SimStruct)
        debug = cs.fields["DebugInfo"]
        assert isinstance(debug, SimTypePointer)
        assert isinstance(debug.pts_to, SimStruct)
        assert cast(SimTypePointer, debug.pts_to.fields["CriticalSection"]).pts_to is cs
        assert cs._arch is arch
        assert debug.pts_to._arch is arch

    def test_dereference_simtype_keeps_anonymous_types_distinct(self):
        # every unnamed struct and union is called "<anon>", so the memo must key them by identity: keying by name
        # merged unrelated anonymous types into one, which could even make a type contain itself
        angr.procedures.definitions.load_win32_type_collections()
        arch = archinfo.ArchX86()
        collections = [angr.SIM_TYPE_COLLECTIONS["win32"]]
        u1 = SimUnion({"a": SimTypeInt()})
        u2 = SimUnion({"b": SimTypeChar()})
        outer = SimStruct({"u1": u1, "u2": u2}, name="holder").with_arch(arch)

        deref = cast(SimStruct, dereference_simtype(outer, collections))
        d1, d2 = deref.fields["u1"], deref.fields["u2"]
        assert isinstance(d1, SimUnion)
        assert isinstance(d2, SimUnion)
        assert d1 is not d2
        assert set(d1.members) == {"a"}
        assert set(d2.members) == {"b"}

    def test_serialize_keeps_anonymous_unions_distinct(self):
        # unnamed unions are all called "<anon>", so serializing the second one as a reference to that name made
        # both of them load back as the first one
        u1 = SimUnion({"a": SimTypeInt()})
        u2 = SimUnion({"b": SimTypeChar()})
        outer = SimStruct({"u1": u1, "u2": u2}, name="holder").with_arch(archinfo.ArchAMD64())

        back = SimType.from_json(outer.to_json())
        assert isinstance(back, SimStruct)
        m1, m2 = back.fields["u1"], back.fields["u2"]
        assert isinstance(m1, SimUnion)
        assert isinstance(m2, SimUnion)
        assert set(m1.members) == {"a"}
        assert set(m2.members) == {"b"}

    def test_serialize_recursive_union(self):
        # a union that (transitively) contains itself must serialize like a recursive struct does
        u = SimUnion({"i": SimTypeInt()}, name="recursive_union")
        u.members["self"] = SimTypePointer(u)
        u = cast(SimUnion, u.with_arch(archinfo.ArchAMD64()))

        d = u.to_json()  # shall not raise
        new_u = SimType.from_json(d)
        assert isinstance(new_u, SimUnion)
        assert set(new_u.members) == {"i", "self"}
        assert cast(SimTypePointer, new_u.members["self"]).pts_to is new_u

    def test_with_arch_keeps_anonymous_structs_distinct(self):
        # anonymous structs may share a name, so with_arch() must memoize them by identity: keying by name made the
        # first one answer for the second, which turned the first one into its own descendant
        s1 = SimStruct({"a": SimTypeInt()}, name="same_name", anonymous=True)
        s2 = SimStruct({"b": SimTypeChar()}, name="same_name", anonymous=True)
        outer = SimStruct({"s1": s1, "s2": SimUnion({"inner": s2})}, name="holder")

        archified = cast(SimStruct, outer.with_arch(archinfo.ArchAMD64()))
        a1 = archified.fields["s1"]
        a2 = cast(SimUnion, archified.fields["s2"]).members["inner"]
        assert isinstance(a1, SimStruct)
        assert isinstance(a2, SimStruct)
        assert a1 is not a2
        assert a1.anonymous and a2.anonymous
        assert set(a1.fields) == {"a"}
        assert set(a2.fields) == {"b"}

    def test_serialize_win32_variant_with_arch(self):
        # issue #7270: VARIANT holds three distinct structs named "_Anonymous_e__Struct". with_arch() used to merge
        # them into one, creating a cycle through no pointer that made to_json() recurse forever
        angr.procedures.definitions.load_win32_type_collections()
        variant = angr.SIM_TYPE_COLLECTIONS["win32"].get("VARIANT").with_arch(archinfo.ArchAMD64())
        assert isinstance(variant, SimStruct)

        d = variant.to_json()  # shall not raise
        back = SimType.from_json(d).with_arch(archinfo.ArchAMD64())
        assert isinstance(back, SimStruct)
        assert back.size == variant.size

    def test_parse_cpp_member_pointer_param(self):
        # a pointer-to-member-function parameter used to raise NotImplementedError
        decls, _ = angr.sim_type.parse_cpp_file(
            "std::__exception_ptr::exception_ptr::exception_ptr(void (std::__exception_ptr::exception_ptr::*)())"
        )
        assert decls is not None and len(decls) == 1
        proto = next(iter(decls.values()))
        assert isinstance(proto, SimTypeCppFunction)
        assert isinstance(proto.args[-1], SimTypePointer)
        assert isinstance(proto.args[-1].pts_to, SimTypeFunction)

    def test_win32_struct_tags_resolve_to_typedef_names(self):
        # The Windows SDK declares ``typedef struct tagRECT {...} RECT;`` and MSVC mangling records the tag, while the
        # win32 type collection names the struct RECT.
        angr.procedures.definitions.load_win32_type_collections()
        win32 = angr.SIM_TYPE_COLLECTIONS["win32"]
        for tag, name in [
            ("tagRECT", "RECT"),
            ("_SYSTEMTIME", "SYSTEMTIME"),
            ("_RTL_CRITICAL_SECTION", "CRITICAL_SECTION"),
            ("_RTL_SRWLOCK", "SRWLOCK"),
            ("_GUID", "Guid"),
            ("tagDEC", "DECIMAL"),
            ("sockaddr", "SOCKADDR"),
            ("addrinfo", "ADDRINFOA"),
        ]:
            assert tag in win32
            assert win32.get(tag) is win32.get(name)
        # DECLARE_HANDLE(HWND) declares struct HWND__, and commctrl.h declares typedef struct _TREEITEM *HTREEITEM;
        for tag, name in [("HWND__", "HWND"), ("_TREEITEM", "HTREEITEM")]:
            assert win32.get_pointer_alias(tag) is win32.get(name)
        assert "tagNO_SUCH_STRUCT" not in win32
        with self.assertRaises(AngrMissingTypeError):
            win32.get("tagNO_SUCH_STRUCT")

    def test_type_collection_alias_never_shadows_a_defined_name(self):
        tc = angr.procedures.definitions.SimTypeCollection()
        rect = SimStruct({"left": SimTypeInt()}, name="RECT")
        other = SimStruct({"x": SimTypeInt()}, name="tagRECT")
        tc.add("RECT", rect)
        tc.add("tagRECT", other)
        tc.add_alias("RECT", "tagRECT", "_RECT")
        assert tc.get("tagRECT") is other
        assert tc.get("_RECT") is rect

    def test_msvc_struct_tag_argument_gets_its_size(self):
        # public: void __thiscall CWidget::Move(struct tagRECT, bool)
        angr.procedures.definitions.load_win32_type_collections()
        demangled = pydemumble.demangle("?Move@CWidget@@QAEXUtagRECT@@_N@Z")
        decls, _ = parse_cpp_file(demangled)
        assert decls is not None and len(decls) == 1
        proto = next(iter(decls.values())).with_arch(archinfo.ArchX86())
        assert isinstance(proto, SimTypeFunction)
        assert isinstance(proto.args[1], SimTypeRef)

        proto = dereference_simtype(proto, type_collections_for_lib(None))
        assert isinstance(proto, SimTypeFunction)
        rect = proto.args[1]
        assert isinstance(rect, SimStruct)
        assert rect.name == "RECT"
        assert list(rect.fields) == ["left", "top", "right", "bottom"]
        assert rect.size == 128

        # the RECT takes 16 bytes of the stack, so the bool comes after it
        locs = angr.calling_conventions.SimCCMicrosoftThiscall(archinfo.ArchX86()).arg_locs(proto)
        assert isinstance(locs[2], angr.calling_conventions.SimStackArg)
        assert locs[2].stack_offset == 0x14

    def test_msvc_handle_tag_pointer_is_the_handle_type(self):
        # DECLARE_HANDLE(HWND) declares struct HWND__ and typedef struct HWND__ *HWND;
        # public: void __thiscall CWidget::Show(struct HWND__ *)
        angr.procedures.definitions.load_win32_type_collections()
        demangled = pydemumble.demangle("?Show@CWidget@@QAEXPAUHWND__@@@Z")
        decls, _ = parse_cpp_file(demangled)
        assert decls is not None and len(decls) == 1
        proto = next(iter(decls.values())).with_arch(archinfo.ArchX86())
        assert isinstance(proto, SimTypeFunction)
        assert isinstance(proto.args[1], SimTypePointer) and isinstance(proto.args[1].pts_to, SimTypeRef)

        proto = dereference_simtype(proto, type_collections_for_lib(None))
        assert isinstance(proto, SimTypeFunction)
        hwnd = proto.args[1]
        assert isinstance(hwnd, SimTypePointer)
        assert hwnd.label == "HWND"
        assert not find_type_refs(proto)

    def test_msvc_struct_tag_behind_a_reference_resolves(self):
        # public: void __thiscall CWidget::Draw(struct tagRECT const &), the usual way MSVC code passes a RECT
        angr.procedures.definitions.load_win32_type_collections()
        demangled = pydemumble.demangle("?Draw@CWidget@@QAEXABUtagRECT@@@Z")
        decls, _ = parse_cpp_file(demangled)
        assert decls is not None and len(decls) == 1
        proto = next(iter(decls.values())).with_arch(archinfo.ArchX86())
        assert isinstance(proto, SimTypeFunction)
        assert isinstance(proto.args[1], SimTypeReference) and isinstance(proto.args[1].refs, SimTypeRef)

        proto = dereference_simtype(proto, type_collections_for_lib(None))
        assert isinstance(proto, SimTypeFunction)
        ref = proto.args[1]
        assert isinstance(ref, SimTypeReference)
        assert isinstance(ref.refs, SimStruct) and ref.refs.name == "RECT"
        assert ref.size == 32

    def test_typehoon_translates_win32_struct_and_handle_tags(self):
        angr.procedures.definitions.load_win32_type_collections()
        from angr.analyses.typehoon import typeconsts  # pylint:disable=import-outside-toplevel
        from angr.analyses.typehoon.translator import TypeTranslator  # pylint:disable=import-outside-toplevel

        translator = TypeTranslator(archinfo.ArchX86())
        with self.assertNoLogs("angr.analyses.typehoon.translator", level="ERROR"):
            rect = translator.simtype2tc(SimTypeRef("tagRECT", SimStruct))
            hwnd = translator.simtype2tc(SimTypePointer(SimTypeRef("HWND__", SimStruct)))
        assert isinstance(rect, typeconsts.Struct)
        assert rect.name == "RECT"
        assert sorted(rect.fields) == [0, 4, 8, 12]
        assert isinstance(hwnd, typeconsts.Pointer32)
        assert hwnd.name == "HWND"

    def test_replace_pointer_pts_to(self):
        struct = SimStruct({"a": SimTypeInt()}, name="s")
        new = SimTypeChar()
        replaced = replace_pointer_pts_to(SimTypePointer(SimTypePointer(struct)), struct, new)
        assert isinstance(replaced, SimTypePointer) and isinstance(replaced.pts_to, SimTypePointer)
        assert replaced.pts_to.pts_to is new
        # no match anywhere in the pointer chain: None, not a pointer whose pts_to is None
        assert replace_pointer_pts_to(SimTypePointer(SimTypePointer(SimTypeInt())), struct, new) is None


if __name__ == "__main__":
    unittest.main()
