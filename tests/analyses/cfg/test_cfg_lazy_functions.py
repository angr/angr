#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestCFGFastLazyFunctions(unittest.TestCase):
    def test_stored_functions_equal_created_functions(self):
        """
        With a function manager that spills functions, CFGFast stores the functions as serialized records and a
        Function object is only created when the function is accessed. The functions must equal the functions that
        CFGFast creates as objects when the function manager does not spill functions.
        """
        path = os.path.join(test_location, "x86_64", "fauxware")
        created = angr.Project(path, auto_load_libs=False, cache_limits={"functions": None})
        created.analyses.CFGFast(normalize=True)
        stored = angr.Project(path, auto_load_libs=False, cache_limits={"functions": 1000})
        stored.analyses.CFGFast(normalize=True)

        created_fm = created.kb.functions
        stored_fm = stored.kb.functions
        assert created_fm.cache_limit is None
        # CFGFast did not access every function
        assert stored_fm.spilled_function_count > 0
        assert list(stored_fm) == list(created_fm)
        for addr in created_fm:
            func = created_fm[addr]
            assert stored_fm.get_func_name(addr) == func.name
            assert stored_fm.get_func_block_count(addr) == func.local_block_count()
            assert stored_fm.get_func_size(addr) == func.size
            assert stored_fm[addr].serialize() == func.serialize()
        assert stored_fm.spilled_function_count == 0


if __name__ == "__main__":
    unittest.main()
