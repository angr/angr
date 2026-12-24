#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

import angr
from angr.sim_type import cpp_decl_specifies_arguments_only, cpp_decl_specifies_return_type
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestCppPlaceholderReturnType(unittest.TestCase):
    def test_itanium_name_does_not_state_the_return_type(self):
        assert not cpp_decl_specifies_return_type("std::string::length() const")
        assert not cpp_decl_specifies_return_type("plouf(std::string, std::string)")
        assert not cpp_decl_specifies_return_type("operator new(unsigned long)")
        # a template function, a constructor, and a Microsoft name
        assert cpp_decl_specifies_return_type("bool std::operator==<char>(std::string const&, char const*)")
        assert cpp_decl_specifies_return_type("std::ios_base::Init::Init()")
        assert cpp_decl_specifies_return_type("public: void __thiscall A::bar(int)")

    def test_result_of_a_cpp_library_function_survives(self):
        proj = angr.Project(os.path.join(test_location, "i386", "cpp_regression_test_ch25"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)

        # the name of std::string::length() does not state a return type, so void is not a declaration
        for func in proj.kb.functions.values():
            if func.demangled_name == "std::string::length() const":
                assert func.is_prototype_guessed
            elif func.demangled_name == "std::ios_base::Init::Init()":
                assert not func.is_prototype_guessed

        # plouf uses the result of std::string::length() as a divisor
        dec = proj.analyses.Decompiler(proj.kb.functions["_Z5ploufSsSs"], cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert re.search(r"^\s*std::string::length\(\w*\);$", text, re.MULTILINE) is None
        assert re.search(r"% [^;\n]*std::string::length\(", text) is not None or re.search(
            r"(\w+) = [^;\n]*std::string::length\(.*\n(.*\n)*.*% \1\b", text
        )

    def test_itanium_name_specifies_only_the_arguments(self):
        assert cpp_decl_specifies_arguments_only("get_fhc(int)")
        assert cpp_decl_specifies_arguments_only("plouf(std::string, std::string)")
        assert cpp_decl_specifies_arguments_only("operator delete(void*)")
        # a member may have a this pointer, a template states its return type, and so does a Microsoft name
        assert not cpp_decl_specifies_arguments_only("std::string::length() const")
        assert not cpp_decl_specifies_arguments_only("void foo<int>(int)")
        assert not cpp_decl_specifies_arguments_only("public: void __thiscall A::bar(int)")
        assert not cpp_decl_specifies_arguments_only("int __cdecl foo(int)")

    def test_return_type_of_a_defined_function_comes_from_its_body(self):
        bin_path = os.path.join(test_location, "armel", "efm32gg.elf")
        # get_fhc(int) returns r3 on every path, and evil_read() does not set r0 before it returns
        get_fhc, evil_read = 0x1415, 0x2061
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            get_fhc,
            extra_func_addrs=(evil_read,),
            expand_call_tree=False,
            window=0x100,
            project_kwargs={"auto_load_libs": False},
        )
        func = proj.kb.functions[get_fhc]
        assert func.demangled_name == "get_fhc(int)"
        proto = func.prototype
        assert proto is not None
        assert [type(arg) for arg in proto.args] == [angr.sim_type.SimTypeInt]
        assert proto.args[0].signed
        assert not isinstance(proto.returnty, angr.sim_type.SimTypeBottom)
        # the return type is a guess, and the arguments are declared
        assert func.is_prototype_guessed
        assert func.is_prototype_args_groundtruth_for(None)
        void_proto = proj.kb.functions[evil_read].prototype
        assert void_proto is not None
        assert not void_proto.args
        assert isinstance(void_proto.returnty, angr.sim_type.SimTypeBottom)

        dec = proj.analyses.Decompiler(func, cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert re.search(r"^\w[\w ]*\*? ?get_fhc\(int idx\)$", text, re.MULTILINE) is not None
        assert not text.startswith("void ") and "void get_fhc" not in text
        assert re.search(r"\breturn;", text) is None
        assert re.search(r"\breturn \w+;", text) is not None
        func = proj.kb.functions[get_fhc]
        assert func.prototype is not None
        assert [type(arg) for arg in func.prototype.args] == [angr.sim_type.SimTypeInt]

    def test_operator_without_a_return_value_is_void(self):
        bin_path = os.path.join(test_location, "armel", "Nucleo_read_hyperterminal.elf")
        # operator delete(void*) jumps to operator delete[](void*), which calls free() when the pointer is not NULL. The
        # name gives both the placeholder return type void, and mbed::FileLike::~FileLike() does not use the result.
        delete_array, delete_one, dtor = 0x8000A0D, 0x8000A15, 0x800266D
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            delete_array,
            extra_func_addrs=(delete_one, dtor),
            expand_call_tree=False,
            window=0x100,
            project_kwargs={"auto_load_libs": False},
        )
        for addr in (delete_array, delete_one):
            proto = proj.kb.functions[addr].prototype
            assert proto is not None
            assert len(proto.args) == 1
            assert isinstance(proto.returnty, angr.sim_type.SimTypeBottom)

        func = proj.kb.functions[delete_array]
        assert func.demangled_name == "operator delete[](void*)"
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert re.search(r"^void operator delete\[\]\(", text, re.MULTILINE) is not None
        assert re.search(r"\breturn \w", text) is None

    def test_declared_arguments_survive_decompilation(self):
        bin_path = os.path.join(test_location, "i386", "cpp_regression_test_ch25")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x804898D, include_plt=True, project_kwargs={"auto_load_libs": False}
        )
        func = proj.kb.functions["_Z5ploufSsSs"]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        # plouf(std::string, std::string) takes two strings, and the decompiler does not infer other types for them
        assert re.search(r"^void plouf\(std::string \w+, std::string \w+\)$", dec.codegen.text, re.MULTILINE)
        proto = proj.kb.functions["_Z5ploufSsSs"].prototype
        assert proto is not None
        assert [str(arg) for arg in proto.args] == ["class std::string", "class std::string"]


if __name__ == "__main__":
    unittest.main()
