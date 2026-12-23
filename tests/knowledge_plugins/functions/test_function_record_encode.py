#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.rustylib.function_core import encode_function_record  # pylint:disable=import-error,no-name-in-module
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestFunctionRecordEncode(unittest.TestCase):
    def test_plain_functions_match_function_serialize(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)

        encoded = 0
        for func in proj.kb.functions.values():
            if func.is_simprocedure or func.is_syscall or func.is_alignment or func.prototype is not None:
                continue
            record = encode_function_record(
                func.addr,
                func.name,
                func.is_default_name,
                func.is_plt,
                func.returning,
                func.binary_name,
                func.normalized,
                dict(func.info),
                func._graph,
            )
            assert record == func.serialize(), func
            encoded += 1
        # the labeled functions, the PLT stubs and the default-named functions of fauxware
        assert encoded > 20

        # info values that need JSON escapes, and a value that is not plain
        func = proj.kb.functions["main"]

        def encode() -> bytes | None:
            return encode_function_record(
                func.addr, func.name, False, False, True, func.binary_name, True, dict(func.info), func._graph
            )

        func.info = {"is_alloca_probe": True, "count": -5, "note": 'a "quoted" \\ \u00e9\n'}
        assert encode() == func.serialize()
        func.info["list"] = [1]
        assert encode() is None


if __name__ == "__main__":
    unittest.main()
