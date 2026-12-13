#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestCppPlaceholderReturnType(unittest.TestCase):
    def test_itanium_name_does_not_state_the_return_type(self):
        from angr.sim_type import cpp_decl_states_return_type  # pylint:disable=import-outside-toplevel

        assert not cpp_decl_states_return_type("std::string::length() const")
        assert not cpp_decl_states_return_type("plouf(std::string, std::string)")
        assert not cpp_decl_states_return_type("operator new(unsigned long)")
        # a template function, a constructor, and a Microsoft name
        assert cpp_decl_states_return_type("bool std::operator==<char>(std::string const&, char const*)")
        assert cpp_decl_states_return_type("std::ios_base::Init::Init()")
        assert cpp_decl_states_return_type("public: void __thiscall A::bar(int)")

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


if __name__ == "__main__":
    unittest.main()
