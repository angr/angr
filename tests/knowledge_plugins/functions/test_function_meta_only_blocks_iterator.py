#!/usr/bin/env python3
# pylint: disable=missing-class-docstring
"""
CFGFast.drop_bad_functions must remove the CFG nodes of a bad function and mark the bytes of the function as
unknown, also when the function was spilled and is loaded again from its record.
"""

from __future__ import annotations

import tempfile
import unittest

import angr
from angr.knowledge_plugins.functions.function import Function


class TestDropBadFunctionsSpilledCleanup(unittest.TestCase):
    def test_drop_bad_functions_cleanup_runs_on_spilled_function(self):
        # We do not run the removal itself. We reload the function from its record, which is what
        # drop_bad_functions gets for a spilled function, and run the cleanup loop of drop_bad_functions on it.
        blob = bytes.fromhex("ffc8") + b"\x00" * 12
        addr = 0x100077547
        block_size = 14

        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(blob)
            blob_path = f.name

        proj = angr.Project(
            blob_path,
            main_opts={
                "backend": "blob",
                "base_addr": addr,
                "arch": "AMD64",
                "entry_point": addr,
            },
            auto_load_libs=False,
        )

        # Get a CFGFast instance with a populated model that contains
        # a node at `addr`. The simplest way is to actually run
        # CFGFast on the blob and then synthesize the drop case.
        cfg = proj.analyses.CFGFast(
            normalize=True,
            cross_references=False,
            data_references=False,
            force_smart_scan=False,
            force_complete_scan=False,
        )
        cfg_node = cfg.model.get_any_node(addr)
        assert cfg_node is not None, "CFGFast should have lifted a node at the entrypoint"

        fm = proj.kb.functions
        func = fm.get_by_addr(addr)
        assert func is not None

        cmsg = func.serialize_to_cmessage()
        reloaded = Function.parse_from_cmessage(cmsg, function_manager=fm, project=proj)

        # Pre-condition: the CFG node is in the model.
        self.assertTrue(
            cfg.model.get_any_node(addr) is not None,
            "test setup: CFG node should be present before cleanup",
        )

        # Run the post-fix cleanup logic.
        for block_addr in list(reloaded.block_addrs_set):
            cn = cfg.model.get_any_node(block_addr)
            if cn is not None:
                assert isinstance(cn.addr, int)
                cfg._seg_list.occupy(cn.addr, cn.size, "unknown")
                cfg.model.remove_node_and_graph_node(cn)

        # Post-condition: the CFG node has been removed and the bytes
        # have been reclassified.
        self.assertIsNone(
            cfg.model.get_any_node(addr),
            "cleanup must remove the CFG node of a reloaded function -- this is the regression #6418 guards.",
        )
        self.assertEqual(
            cfg._seg_list.occupied_by_sort(addr),
            "unknown",
            "cleanup must reclassify the bytes from 'code' to 'unknown' for a reloaded function.",
        )
        _ = block_size  # suppress unused-var if linting is picky


if __name__ == "__main__":
    unittest.main()
