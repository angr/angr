#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

KERNEL_BASE = 0xFFFFFFFF80000000


def _cfg(name: str, **main_opts) -> CFGFast:
    proj = angr.Project(os.path.join(test_location, name), auto_load_libs=False, main_opts=main_opts)
    return proj.analyses.CFGFast(normalize=True)


def _main_object_nodes(cfg: CFGFast) -> set[tuple[int, int]]:
    obj = cfg.project.loader.main_object
    return {
        (n.addr - obj.mapped_base, n.size)
        for n in cfg.model.nodes()
        if isinstance(n.addr, int) and obj.min_addr <= n.addr <= obj.max_addr
    }


def _segment_sorts(cfg: CFGFast) -> set[str | None]:
    return {cfg._seg_list[i].sort for i in range(len(cfg._seg_list))}


class TestCFGFastHighAddresses(unittest.TestCase):
    """
    CFGFast recovers the same CFG when a binary is loaded at or above 2^63, where addresses do not fit in an i64.
    """

    def _blob_digest(self, base: int):
        cfg = _cfg("x86_64/true", backend="blob", arch="amd64", base_addr=base, entry_point=base + 0x15C0)
        obj = cfg.project.loader.main_object

        def rel(node) -> int | str:
            # the extern object, which only has the unresolvable-target nodes, moves with the base
            return node.addr - base if obj.min_addr <= node.addr <= obj.max_addr else node.name

        nodes = sorted(_main_object_nodes(cfg))
        edges = sorted(
            (str(rel(src)), str(rel(dst)), data["jumpkind"]) for src, dst, data in cfg.model.graph.edges(data=True)
        )
        functions = sorted(addr - base for addr in cfg.kb.functions if obj.min_addr <= addr <= obj.max_addr)
        jump_tables = []
        for addr, table in cfg.model.jump_tables.items():
            assert table.jumptable_addr is not None and table.jumptable_entries is not None
            entries = tuple(entry - base for entry in table.jumptable_entries)
            jump_tables.append((addr - base, table.jumptable_addr - base, entries))
        return nodes, edges, functions, sorted(jump_tables)

    def test_blob_below_and_above_2_63(self):
        low = self._blob_digest(0x400000)
        assert len(low[3]) == 4
        # the image crosses 2^63 with the first base
        for base in (0x7FFFFFFFFFFFF000, KERNEL_BASE):
            high = self._blob_digest(base)
            for name, a, b in zip(("nodes", "edges", "functions", "jump tables"), low, high, strict=True):
                assert a == b, (hex(base), name)

    def test_elf_at_kernel_base(self):
        low = _cfg("x86_64/switch_0", base_addr=0x400000)
        high = _cfg("x86_64/switch_0", base_addr=KERNEL_BASE)
        assert high.project.loader.main_object.mapped_base == KERNEL_BASE
        assert _main_object_nodes(high) == _main_object_nodes(low)
        assert len(high.model.jump_tables) == len(low.model.jump_tables) == 1
        assert "skip" not in _segment_sorts(high)

    def test_absolute_symbol_in_pie(self):
        # At base zero the full unsigned address is also the offset from the image base.
        path = os.path.join(test_location, "x86_64", "absolute_symbol")
        project = angr.Project(path, auto_load_libs=False, main_opts={"base_addr": 0})
        cfg = project.analyses.CFGFast(normalize=True)
        self.assertEqual(cfg.kb.functions[project.entry].name, "add_one")

        snapshot = project.loader_snapshot()
        maximum = 0xFFFFFFFFFFFFFFFF
        self.assertEqual(snapshot.symbol_at(maximum), (maximum, 0, False, "max_value"))
        entry = (project.entry, 4, True, "add_one")
        self.assertEqual(snapshot.floor_symbol(project.entry + 1), entry)
        self.assertEqual(snapshot.ceiling_symbol(project.entry), entry)


if __name__ == "__main__":
    unittest.main()
