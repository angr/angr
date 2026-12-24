#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import json
import os
import unittest

import archinfo

from angr.rustylib.cpp_decl import parse_decl, parse_decls
from angr.sim_type import (
    SimCppClass,
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeCppFunction,
    SimTypeFunction,
    SimTypeInt,
    SimTypePointer,
    SimTypeRef,
    SimTypeReference,
    cpp_decl_specifies_return_type,
    cpp_function_prototype,
    parse_cpp_file,
    parse_cpp_symbol,
)
from tests.common import bin_location

GOLDEN_PATH = os.path.join(bin_location, "tests_data", "cpp_decl", "golden.jsonl")
MANGLED_PATH = os.path.join(bin_location, "tests_data", "cpp_decl", "mangled.jsonl")


def canonical_type(ty: SimType | None) -> list | None:
    if ty is None:
        return None
    if isinstance(ty, SimTypeCppFunction):
        args = [canonical_type(arg) for arg in ty.args]
        return ["fn", canonical_type(ty.returnty), args, list(ty.arg_names), ty.convention, ty.variadic]
    if isinstance(ty, SimTypeReference):
        return ["ref", canonical_type(ty.refs)]
    if isinstance(ty, SimTypePointer):
        return ["ptr", canonical_type(ty.pts_to)]
    if isinstance(ty, SimTypeArray):
        return ["arr", canonical_type(ty.elem_type), ty.length]
    if isinstance(ty, SimCppClass):
        return ["class", ty.name]
    if isinstance(ty, SimTypeRef):
        return ["struct", ty.name]
    if isinstance(ty, SimTypeBottom):
        return ["bottom", ty.label]
    if isinstance(ty, SimTypeInt):
        return [type(ty).__name__, ty.signed]
    return [type(ty).__name__]


def canonical_prototype(proto: SimTypeFunction) -> dict:
    canonical = {
        "cls": type(proto).__name__,
        "label": proto.label,
        "args": [canonical_type(arg) for arg in proto.args],
        "arg_names": list(proto.arg_names),
        "ret": canonical_type(proto.returnty),
        "variadic": proto.variadic,
    }
    if isinstance(proto, SimTypeCppFunction):
        canonical["ctor"] = proto.ctor
        canonical["dtor"] = proto.dtor
        canonical["convention"] = proto.convention
    return canonical


def canonical_result(cpp_decl: str) -> dict | None:
    parsed, _ = parse_cpp_file(cpp_decl)
    if parsed is None:
        return None
    return {name: canonical_prototype(proto) for name, proto in parsed.items()}


class TestCppDecl(unittest.TestCase):
    def test_golden_prototypes(self):
        # the golden file holds demangled function names of real binaries and the prototypes that angr builds for them
        mismatches = []
        count = 0
        with open(GOLDEN_PATH, encoding="utf-8") as f:
            for line in f:
                entry = json.loads(line)
                count += 1
                name = entry["name"]
                if (
                    canonical_result(name) != entry["result"]
                    or cpp_decl_specifies_return_type(name) != entry["ret_specified"]
                ):
                    mismatches.append(name)
        assert count > 500
        assert not mismatches, f"{len(mismatches)} of {count} declarations differ, e.g. {mismatches[:3]}"

    def test_mangled_names_agree_with_demangled_names(self):
        # the prototype that angr creates from a mangled name is the prototype of its demangled name
        mismatches = []
        count = 0
        with open(MANGLED_PATH, encoding="utf-8") as f:
            for line in f:
                entry = json.loads(line)
                count += 1
                mangled, demangled = entry["mangled"], entry["demangled"]
                expected = canonical_result(demangled)
                sym = parse_cpp_symbol(mangled)
                if sym is None:
                    result = None
                else:
                    result = {sym[0]: canonical_prototype(sym[1])}
                    if sym[2] != cpp_decl_specifies_return_type(demangled):
                        mismatches.append(demangled)
                if result != expected:
                    mismatches.append(demangled)
        assert count > 500
        assert not mismatches, f"{len(mismatches)} of {count} names differ, e.g. {mismatches[:3]}"

    def test_mangled_msvc_names(self):
        sym = parse_cpp_symbol("?f@A@@SAXH@Z")
        assert sym is not None
        name, proto, ret_specified = sym
        assert name == "A::f"
        assert ret_specified
        # a static member function does not take `this`
        assert not isinstance(proto, SimTypeCppFunction)
        assert [canonical_type(arg) for arg in proto.args] == [["SimTypeInt", True]]

        sym = parse_cpp_symbol("??_GA@@UEAAPEAXI@Z")
        assert sym is not None
        name, proto, _ = sym
        assert name == "A::`scalar deleting dtor'"
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.dtor
        assert proto.convention == "__cdecl"
        assert proto.arg_names == ("this", "arg_0")

    def test_mangled_itanium_names(self):
        sym = parse_cpp_symbol("_ZN2ns1fEiPKc")
        assert sym is not None
        name, proto, ret_specified = sym
        assert name == "ns::f"
        assert not ret_specified
        assert proto.arg_names == ("this", "arg_0", "arg_1")
        assert canonical_type(proto.returnty) == ["bottom", "void"]

        # the mangled name tells that `Upgrade` is a function in a namespace of the same name
        sym = parse_cpp_symbol("_ZN3APT7Upgrade7UpgradeER11pkgDepCacheiP10OpProgress")
        assert sym is not None
        assert isinstance(sym[1], SimTypeCppFunction)
        assert not sym[1].ctor
        parsed, _ = parse_cpp_file("APT::Upgrade::Upgrade(pkgDepCache&, int, OpProgress*)")
        assert parsed is not None
        (proto,) = parsed.values()
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.ctor

    def test_names_without_prototypes_from_mangled_names(self):
        # a vtable, a compiler-generated clone, a C name, and a Rust name
        for mangled in ("_ZTV1A", "_ZN2ns1fEi.cold", "main", "_RNvCs1234_7mycrate3foo"):
            assert parse_cpp_symbol(mangled) is None, mangled
        assert cpp_function_prototype("_ZN2ns1fEi.cold", "ns::f(int) (.cold)") is None

    def test_msvc_member_function(self):
        parsed, _ = parse_cpp_file("public: virtual char const * __cdecl exception::what(void) const")
        assert parsed is not None
        proto = parsed["exception::what"]
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.convention == "__cdecl"
        assert not proto.ctor and not proto.dtor
        assert proto.arg_names == ("this",)
        assert canonical_type(proto.returnty) == ["ptr", ["SimTypeChar"]]

    def test_msvc_functions_without_this(self):
        for decl in (
            "public: static void __cdecl A::f(int)",
            "void __cdecl ns::f(int)",
            "bool __cdecl ns::operator==(struct ns::A const &, struct ns::A const &)",
        ):
            parsed, _ = parse_cpp_file(decl)
            assert parsed is not None, decl
            (proto,) = parsed.values()
            assert not isinstance(proto, SimTypeCppFunction), decl
            assert "this" not in proto.arg_names, decl

        # an Itanium name does not tell whether the function is a member
        parsed, _ = parse_cpp_file("ns::f(int)")
        assert parsed is not None
        assert parsed["ns::f"].arg_names == ("this", "arg_0")

    def test_itanium_name_has_placeholder_return_type(self):
        assert not cpp_decl_specifies_return_type("ns::C<int>::f(char const*, unsigned long) const")
        assert cpp_decl_specifies_return_type("void std::swap<int>(int&, int&)")

    def test_user_written_declaration(self):
        parsed, _ = parse_cpp_file("void qsort(void *base, size_t n, size_t size, int (*compar)(const void *));")
        assert parsed is not None
        proto = parsed["qsort"]
        assert not isinstance(proto, SimTypeCppFunction)
        assert proto.arg_names == ("base", "n", "size", "compar")
        assert canonical_type(proto.args[3]) == [
            "ptr",
            ["fn", ["SimTypeInt", True], [["ptr", ["bottom", "void"]]], [], None, False],
        ]

    def test_names_and_labels_are_demangler_text(self):
        for decl, name in (
            ("public: static void * __cdecl A::operator new(unsigned __int64)", "A::operator new"),
            ("public: bool __cdecl A::operator bool(void) const", "A::operator bool"),
            ("ns::A::operator bool() const", "ns::A::operator bool"),
            ("ns::C<int const&>::operator()(int) const", "ns::C<int const&>::operator()"),
            ("void * __cdecl operator new[](unsigned __int64)", "operator new[]"),
        ):
            parsed, _ = parse_cpp_file(decl)
            assert parsed is not None, decl
            assert list(parsed) == [name]
            assert parsed[name].label == name

        decl = "void f(class ns::A<unsigned __int64, struct ns::B const &> const &, struct ns::B *, int volatile *)"
        parsed, _ = parse_cpp_file(decl)
        assert parsed is not None
        assert [canonical_type(arg) for arg in parsed["f"].args] == [
            ["ref", ["class", "class ns::A<unsigned __int64, struct ns::B const &>"]],
            ["ptr", ["struct", "ns::B"]],
            ["ptr", ["SimTypeInt", True]],
        ]

    def test_msvc_function_pointer_argument(self):
        parsed, _ = parse_cpp_file("void __cdecl ns::atexit(void (__cdecl *)(void *), void *)")
        assert parsed is not None
        assert [canonical_type(arg) for arg in parsed["ns::atexit"].args] == [
            ["ptr", ["fn", ["bottom", "void"], [["ptr", ["bottom", "void"]]], [], "__cdecl", False]],
            ["ptr", ["bottom", "void"]],
        ]

    def test_itanium_operator_function(self):
        decl = "operator new(unsigned long)"
        parsed, _ = parse_cpp_file(decl)
        assert parsed is not None
        proto = parsed["operator new"]
        assert canonical_type(proto.returnty) == ["bottom", "void"]
        assert not cpp_decl_specifies_return_type(decl)

    def test_variadic_functions(self):
        for decl in (
            "int __cdecl ns::printf(char const *, ...)",
            "public: void __cdecl A::log(char const *, ...)",
            "ns::A::log(char const*, ...)",
        ):
            parsed, _ = parse_cpp_file(decl)
            assert parsed is not None, decl
            (proto,) = parsed.values()
            assert proto.variadic, decl
            assert canonical_type(proto.args[-1]) == ["ptr", ["SimTypeChar"]], decl
            assert proto.with_arch(archinfo.ArchAMD64()).variadic, decl
            assert proto.copy().variadic, decl

        parsed, _ = parse_cpp_file("void f(void (*callback)(char const *, ...))")
        assert parsed is not None
        assert canonical_type(parsed["f"].args[0]) == [
            "ptr",
            ["fn", ["bottom", "void"], [["ptr", ["SimTypeChar"]]], [], None, True],
        ]

    def test_constructors_and_destructors(self):
        for decl, ctor, dtor in (
            ("public: __cdecl A::A(void)", True, False),
            ("public: __cdecl ns::path::path<wchar_t[260], 0>(wchar_t const (&)[260], enum ns::format)", True, False),
            ("public: virtual __cdecl A<int>::~A<int>(void)", False, True),
            ("std::vector<int, std::allocator<int>>::vector(unsigned long)", True, False),
            ("std::vector<int, std::allocator<int>>::~vector()", False, True),
            ("A::A<int, void>(int*)", True, False),
            ("public: void __cdecl A::A(int)", False, False),
        ):
            parsed, _ = parse_cpp_file(decl)
            assert parsed is not None, decl
            (proto,) = parsed.values()
            assert isinstance(proto, SimTypeCppFunction)
            assert (proto.ctor, proto.dtor) == (ctor, dtor), decl
            assert cpp_decl_specifies_return_type(decl)

    def test_msvc_name_without_return_type(self):
        decl = "public: __cdecl A::f(int) const"
        parsed, _ = parse_cpp_file(decl)
        assert parsed is not None
        proto = parsed["A::f"]
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.convention == "__cdecl"
        assert not proto.ctor
        assert canonical_type(proto.returnty) == ["bottom", "void"]
        assert not cpp_decl_specifies_return_type(decl)

    def test_msvc_deleting_destructor(self):
        parsed, _ = parse_cpp_file("public: virtual void * __cdecl A::`scalar deleting dtor'(unsigned int)")
        assert parsed is not None
        proto = parsed["A::`scalar deleting dtor'"]
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.dtor
        assert proto.arg_names == ("this", "arg_0")
        assert canonical_type(proto.args[1]) == ["SimTypeInt", False]
        assert canonical_type(proto.returnty) == ["ptr", ["bottom", "void"]]

    def test_msvc_thunks(self):
        # an adjustor thunk has the signature of its target
        adjustor = "[thunk]: public: virtual unsigned long __cdecl A::Release`adjustor{16}'(void)"
        parsed, _ = parse_cpp_file(adjustor)
        assert parsed is not None
        proto = parsed["A::Release`adjustor{16}'"]
        assert proto.arg_names == ("this",)
        assert canonical_type(proto.returnty) == ["SimTypeLong", False]
        assert cpp_decl_specifies_return_type(adjustor)

        # the name of a vcall thunk does not have arguments or a return type
        vcall = "[thunk]: __cdecl A::`vcall'{216, {flat}}"
        parsed, _ = parse_cpp_file(vcall)
        assert parsed is not None
        proto = parsed["A::`vcall'{216, {flat}}"]
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.convention == "__cdecl"
        assert proto.arg_names == ("this",)
        assert not cpp_decl_specifies_return_type(vcall)

    def test_msvc_local_lambda(self):
        parsed, _ = parse_cpp_file(
            "public: __cdecl `public: void __cdecl G::F(void)'::`10'::<lambda_1>::~<lambda_1>(void)"
        )
        assert parsed is not None
        (proto,) = parsed.values()
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.dtor

    def test_itanium_special_names(self):
        for decl, name, arg_count in (
            ("(anonymous namespace)::g(int, char*)", "(anonymous namespace)::g", 3),
            ("non-virtual thunk to A::f(int)", "A::f", 2),
            ("A::f(int)::'lambda'(long)::operator()(long) const", "A::f(int)::'lambda'(long)::operator()", 2),
            ("std::string::substr[abi:cxx11](unsigned long) const", "std::string::substr[abi:cxx11]", 2),
        ):
            parsed, _ = parse_cpp_file(decl)
            assert parsed is not None, decl
            assert list(parsed) == [name]
            assert len(parsed[name].args) == arg_count, decl

    def test_itanium_local_names_keep_the_enclosing_return_type(self):
        # a demangler prints the return type of an enclosing function template as a part of the name
        decl = "int* ns::f<int>(int*)::'lambda'(void const*)::_FUN(void const*)"
        parsed, _ = parse_cpp_file(decl)
        assert parsed is not None
        assert list(parsed) == ["int* ns::f<int>(int*)::'lambda'(void const*)::_FUN"]
        assert not cpp_decl_specifies_return_type(decl)

        parsed, _ = parse_cpp_file("ns::g(void ns::f<int>(int*)::A*)")
        assert parsed is not None
        assert canonical_type(parsed["ns::g"].args[1]) == ["ptr", ["class", "void ns::f<int>(int*)::A"]]

    def test_itanium_abi_tag_and_complement_operator(self):
        parsed, _ = parse_cpp_file("std::ios_base::failure[abi:cxx11]::failure(std::error_code const&)")
        assert parsed is not None
        (proto,) = parsed.values()
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.ctor

        decl = "ns::A::operator~() const"
        parsed, _ = parse_cpp_file(decl)
        assert parsed is not None
        assert canonical_type(parsed["ns::A::operator~"].returnty) == ["bottom", "void"]
        assert not cpp_decl_specifies_return_type(decl)

    def test_gcc_clones_have_no_prototype(self):
        for suffix in ("(.cold)", "(.isra.0)", "(.constprop.0)", "(.part.0)", "(.lto_priv.0)", "[clone .cold]"):
            assert parse_cpp_file(f"ns::f(int) {suffix}") == (None, None), suffix
            assert not cpp_decl_specifies_return_type(f"void ns::f(int) {suffix}"), suffix

    def test_unparsable_declarations(self):
        for decl in (
            "",
            "func",
            "vtable for A",
            "public: static int A::count",
            "this is not c++ ((",
            "namespace a { void f(); }",
        ):
            assert parse_cpp_file(decl) == (None, None), decl
            assert not cpp_decl_specifies_return_type(decl), decl

    def test_batch_parsing(self):
        decls = ["void f(int)", "this is not c++ ((", "public: __cdecl A::~A(void)"]
        assert parse_decls(decls) == [parse_decl(decl) for decl in decls]

    def test_hostile_input(self):
        for decl in (
            "A<" * 20000,
            "void f(" + "(" * 20000,
            "void f(__int64\u00e9, \u4e2d\u6587 __int\u00e9)",
            "\x00\x1cf()",
        ):
            parse_cpp_file(decl)


if __name__ == "__main__":
    unittest.main()
