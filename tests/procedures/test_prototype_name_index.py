from __future__ import annotations

import unittest

from angr.procedures.definitions import (
    SIM_LIBRARIES,
    SimLibrary,
    SimSyscallLibrary,
    libraries_with_prototype_name,
)
from angr.sim_type import SimTypeFunction, SimTypeInt


def _libraries_with_prototype(func_name: str) -> list[SimLibrary]:
    libs: list[SimLibrary] = []
    seen: set[int] = set()
    for lib_name in sorted(SIM_LIBRARIES):
        for lib in SIM_LIBRARIES[lib_name]:
            if id(lib) not in seen and not isinstance(lib, SimSyscallLibrary):
                seen.add(id(lib))
                if lib.has_prototype(func_name):
                    libs.append(lib)
    return libs


class TestPrototypeNameIndex(unittest.TestCase):
    def test_index_finds_every_library_with_a_prototype(self):
        for func_name in ("strlen", "malloc", "_ZNSt6vectorIiSaIiEE9push_backEOi", "read", "no_such_function_"):
            expected = _libraries_with_prototype(func_name)
            found = [lib for lib in libraries_with_prototype_name(func_name) if lib.has_prototype(func_name)]
            assert [id(lib) for lib in found] == [id(lib) for lib in expected]
        assert _libraries_with_prototype("strlen")

    def test_index_sees_new_libraries_and_new_prototypes(self):
        lib_name = "prototype_name_index_test.so"
        proto = SimTypeFunction([SimTypeInt()], SimTypeInt())

        lib = SimLibrary()
        assert lib not in libraries_with_prototype_name("prototype_name_index_func_a")

        lib.set_prototype("prototype_name_index_func_a", proto)
        lib.set_library_names(lib_name)
        try:
            assert lib in libraries_with_prototype_name("prototype_name_index_func_a")
            assert lib not in libraries_with_prototype_name("prototype_name_index_func_b")

            lib.set_prototype("prototype_name_index_func_b", proto)
            assert lib in libraries_with_prototype_name("prototype_name_index_func_b")
        finally:
            del SIM_LIBRARIES[lib_name]
        assert lib not in libraries_with_prototype_name("prototype_name_index_func_a")


if __name__ == "__main__":
    unittest.main()
