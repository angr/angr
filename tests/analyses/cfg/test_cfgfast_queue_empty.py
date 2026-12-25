#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import random
import unittest

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.rustylib.cfg.jobs import set_union_order
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class ReferenceCFGFast(CFGFast):
    """
    A CFGFast that runs every queue-empty stage in Python.
    """

    def _job_queue_empty(self):
        super()._job_queue_empty()


class RecordingCFGFast(CFGFast):
    """
    A CFGFast that records memory data when the Rust block scan calls it.
    """

    def _discard_constant_propagations(self, func_addrs):
        for addr in self.model.memory_data:
            self.record_memory_data_addr(addr)
            break
        super()._discard_constant_propagations(func_addrs)


def _summary(proj: angr.Project, cfg: CFGFast):
    nodes = sorted((n.addr, n.size) for n in cfg.model.nodes())
    edges = sorted((s.addr, d.addr, data["jumpkind"]) for s, d, data in cfg.model.graph.edges(data=True))
    funcs = sorted((f.addr, f.returning, len(f.block_addrs_set)) for f in proj.kb.functions.values())
    return nodes, edges, funcs, sorted(cfg.model.memory_data)


class TestCFGFastQueueEmpty(unittest.TestCase):
    def test_union_order_matches_python_sets(self):
        """
        The Rust block scan visits newly returning functions in the order of a Python set that was built with
        `s |= set(batch)`, so we compare this order against real sets.
        """
        rng = random.Random(0)
        for _ in range(3000):
            batches = []
            for _ in range(rng.randrange(1, 6)):
                size = rng.choice((0, 1, 1, 2, 3, 5, 8, 20, 70, 300))
                base = rng.choice((0x1000, 0x40_0000, 0x1_4000_0000, 0x7FFF_0000_0000, 1 << 62))
                step = rng.choice((1, 4, 16, 0x1000))
                batch = [base + rng.randrange(0, 4096) * step for _ in range(size)]
                if batches and rng.random() < 0.2:
                    batch.extend(rng.sample(batches[-1], len(batches[-1]) // 2))
                batches.append(batch)
            expected: set[int] = set()
            for batch in batches:
                expected |= set(batch)
            assert set_union_order(batches) == list(expected)

    def test_rust_stages_match_python_stages(self):
        # the Rust block scan leaves the runtime.deferreturn call sites of langdetect_go.exe to Python
        for parts in (
            ("x86_64", "fauxware"),
            ("i386", "fauxware"),
            ("armel", "fauxware"),
            ("i386", "windows", "langdetect_go.exe"),
        ):
            path = os.path.join(test_location, *parts)
            proj = angr.Project(path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True)
            assert cfg._block_scan_stats is not None
            assert cfg._block_scan_stats["qe:calls"] > 0

            ref_proj = angr.Project(path, auto_load_libs=False)
            ref_cfg = ref_proj.analyses[ReferenceCFGFast].prep()(normalize=True)
            assert ref_cfg._block_scan_stats is not None
            assert "qe:calls" not in ref_cfg._block_scan_stats

            assert _summary(proj, cfg) == _summary(ref_proj, ref_cfg)

    def test_callback_records_memory_data(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses[RecordingCFGFast].prep()(normalize=True)
        assert cfg._block_scan_stats is not None
        assert cfg._block_scan_stats["qe:B.newly_completed"] > 0


if __name__ == "__main__":
    unittest.main()
