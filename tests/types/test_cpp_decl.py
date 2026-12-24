#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import json
import os
import unittest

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
    parse_cpp_file,
)
from tests.common import bin_location

GOLDEN_PATH = os.path.join(bin_location, "tests_data", "cpp_decl", "golden.jsonl")


def canonical_type(ty: SimType | None) -> list | None:
    if ty is None:
        return None
    if isinstance(ty, SimTypeCppFunction):
        args = [canonical_type(arg) for arg in ty.args]
        return ["fn", canonical_type(ty.returnty), args, list(ty.arg_names), ty.convention]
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

    def test_msvc_member_function(self):
        parsed, _ = parse_cpp_file("public: virtual char const * __cdecl exception::what(void) const")
        assert parsed is not None
        proto = parsed["exception::what"]
        assert isinstance(proto, SimTypeCppFunction)
        assert proto.convention == "__cdecl"
        assert not proto.ctor and not proto.dtor
        assert proto.arg_names == ("this",)
        assert canonical_type(proto.returnty) == ["ptr", ["SimTypeChar"]]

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
            ["fn", ["SimTypeInt", True], [["ptr", ["bottom", "void"]]], [], None],
        ]

    def test_unparsable_declarations(self):
        for decl in ("", "func", "vtable for A", "this is not c++ ((", "namespace a { void f(); }"):
            assert parse_cpp_file(decl) == (None, None), decl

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
