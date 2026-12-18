#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
"""
A function that is loaded with `meta_only=True` only has metadata. Its graph is not decoded, and reading
graph-derived data from the function raises AngrMetaOnlyFunctionError.
"""

from __future__ import annotations

import os
import pickle
import unittest

import angr
from angr.angrdb.v1 import AngrDbV1
from angr.errors import AngrMetaOnlyFunctionError
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.functions.function_manager import SpillingFunctionDict
from angr.protos import function_pb2
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestMetaOnlyFunction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # the function manager returns the cached full function for a meta-only request, so we force spilling
        cls.proj = angr.Project(
            os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False, cache_limits={"functions": 2}
        )
        cls.proj.analyses.CFGFast(normalize=True)

    def test_meta_only_load_does_not_decode_the_graph(self):
        fm = self.proj.kb.functions
        func_map = fm._function_map
        assert isinstance(func_map, SpillingFunctionDict)
        addr = fm["authenticate"].addr
        prototype = fm["authenticate"].prototype
        func_map.evict_all_cached()

        # replace the graph of the stored function with bytes that cannot be decoded
        record = next(blob for a, blob, _ in func_map.export_serialized() if a == addr)
        cmsg = function_pb2.Function()
        cmsg.ParseFromString(record)
        cmsg.graph_blob = b"\xff" * 16
        func_map.bulk_import_serialized([(addr, cmsg.SerializeToString())])

        meta = fm.get_by_addr(addr, meta_only=True)
        assert meta.meta_only is True and meta.dirty is False
        assert not func_map.is_cached(addr)
        with self.assertRaises(ValueError):
            fm.get_by_addr(addr)

        assert meta.addr == addr and meta.name == "authenticate"
        assert meta.is_plt is False and meta.is_simprocedure is False and meta.is_syscall is False
        assert meta.returning is True
        assert meta.binary_name == "fauxware"
        assert meta.prototype == prototype
        assert "meta-only" in str(meta) and "authenticate" in str(meta)
        assert repr(meta) == f"<Function authenticate ({addr:#x})>"

        for attr in ("block_addrs_set", "startpoint", "endpoints", "graph", "size", "cyclomatic_complexity"):
            with self.assertRaises(AngrMetaOnlyFunctionError, msg=attr):
                getattr(meta, attr)
        with self.assertRaises(AngrMetaOnlyFunctionError):
            meta.serialize()
        with self.assertRaises(AngrMetaOnlyFunctionError):
            meta.copy()
        with self.assertRaises(AngrMetaOnlyFunctionError):
            pickle.dumps(meta)

    def test_meta_only_load_of_legacy_record(self):
        fm = self.proj.kb.functions
        func = fm["main"]
        cmsg = AngrDbV1.serialize_function(func)
        assert not cmsg.graph_blob and cmsg.blocks

        meta = Function.parse_from_cmessage(cmsg, function_manager=fm, project=self.proj, meta_only=True)
        assert meta.meta_only is True and meta.dirty is False
        assert meta.name == "main" and meta.addr == func.addr
        with self.assertRaises(AngrMetaOnlyFunctionError):
            _ = meta.block_addrs_set


if __name__ == "__main__":
    unittest.main()
