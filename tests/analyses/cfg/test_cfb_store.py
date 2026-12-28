#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
"""The CFBlanket that CFGFast fills during the scan: event batches, intervals and CFBlanket.finalize."""

from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import pickle
import unittest

import angr
from angr.analyses.cfg.cfb import CFBlanket, CFBObjectBatch, Unknown
from angr.block import Block
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.cfg.memory_data import MemoryData
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


def _row(addr, obj) -> list:
    if isinstance(obj, Block):
        return [addr, "Block", obj.addr, obj.size, obj.thumb]
    if isinstance(obj, Unknown):
        return [addr, "Unknown", obj.addr, obj.size, id(obj.object), id(obj.section), obj._loader is None, obj._bytes]
    if isinstance(obj, MemoryData):
        return [addr, "MemoryData", obj.addr, obj.size, obj.sort, obj.reference_size, obj.max_size, obj.content]
    return [addr, repr(obj)]


def _rows(cfb) -> list:
    return [_row(a, o) for a, o in cfb._blanket.items()]


def _brief(addr, obj) -> tuple:
    # comparable across projects
    return addr, type(obj).__name__, obj.size, getattr(obj, "thumb", None), obj.addr


class TestCfbScan(unittest.TestCase):
    """The CFG scan feeds the store directly; on_objects_added gets lazy batches."""

    def _run(self, binary: str, batch: bool, patch: bool = False):
        proj = angr.Project(os.path.join(test_location, binary), auto_load_libs=False)
        if patch:
            proj.kb.patches.add_patch(proj.entry & ~1, b"\x00")
        events: list = []
        if batch:
            cfb = proj.analyses[CFBlanket].prep(kb=KnowledgeBase(proj))(
                exclude_region_types={"kernel", "tls"}, on_objects_added=events.append
            )
        else:
            cfb = proj.analyses[CFBlanket].prep(kb=KnowledgeBase(proj))(
                exclude_region_types={"kernel", "tls"}, on_object_added=lambda a, o: events.append((a, o))
            )
        cfg = proj.analyses.CFGFast(normalize=True, cfb=cfb)
        return proj, cfg, cfb, events

    def test_batches(self):
        for binary in ("x86_64/fauxware", "armel/fauxware"):
            _, _, _, single = self._run(binary, False)
            _, _, cfb_b, batches = self._run(binary, True)
            flat = [e for b in batches for e in b]
            assert [_brief(*e) for e in flat] == [_brief(*e) for e in single], binary
            assert [i for b in batches for i in b.intervals()] == [CFBlanket._interval(a, o) for a, o in flat]
            big = max(batches, key=len)
            assert big[-1] is big[len(big) - 1] and big[0] is next(iter(big))
            assert [_row(*e) for e in big[1:5]] == [_row(*e) for e in list(big)[1:5]]
            with self.assertRaises(IndexError):
                _ = big[len(big)]
            # a current event object is the blanket's object
            blanket = cfb_b._blanket
            assert any(blanket.get(a) is o for a, o in big)

    def test_finalize_matches_fresh_build(self):
        for binary in ("x86_64/fauxware", "armel/fauxware"):
            for batch in (False, True):
                proj, cfg, cfb, events = self._run(binary, batch)
                old_events = [_brief(*e) for e in (e for b in events for e in b)] if batch else None
                final = cfb.finalize(kb=cfg.kb)
                assert final is cfb
                assert cfb._on_object_added_callback is None and cfb._on_objects_added_callback is None
                fresh = proj.analyses[CFBlanket].prep(kb=cfg.kb)(exclude_region_types={"kernel", "tls"})
                assert _rows(cfb) == _rows(fresh), (binary, batch)
                assert cfb.intervals() == fresh.intervals()
                assert [r.addr for r in cfb.regions] == [r.addr for r in fresh.regions]
                if batch:
                    # batches taken before finalize still read what was added
                    assert [_brief(*e) for b in events for e in b] == old_events
                    joined = CFBObjectBatch.concat(events)
                    assert len(joined) == sum(len(b) for b in events)
                    assert joined.intervals() == [i for b in events for i in b.intervals()]

    def test_intervals_class_filter(self):
        _, cfg, cfb, events = self._run("x86_64/fauxware", True)
        wanted = (CFBlanket.CLASS_BLOCK, CFBlanket.CLASS_MD)
        for batch in events:
            assert batch.intervals(classes=wanted) == [i for i in batch.intervals() if i[2] in wanted]
            assert batch.intervals(classes=()) == []
        cfb.finalize(kb=cfg.kb)
        assert cfb.intervals(classes=wanted) == [i for i in cfb.intervals() if i[2] in wanted]
        assert cfb.intervals(classes=[CFBlanket.CLASS_UNKNOWN])
        assert all(i[2] == CFBlanket.CLASS_UNKNOWN for i in cfb.intervals(classes=[CFBlanket.CLASS_UNKNOWN]))
        # plain-list parts are filtered too
        mixed = CFBObjectBatch(cfb, [cfb.items()[:20]])
        assert mixed.intervals(classes=wanted) == [i for i in mixed.intervals() if i[2] in wanted]


class TestHugeUnknown(unittest.TestCase):
    def test_unknown_larger_than_half_of_the_address_space(self):
        base = 0xFFFF_FFFF_FFFF_0000
        proj = angr.Project(
            os.path.join(test_location, "x86_64/fauxware"),
            main_opts={"backend": "blob", "arch": "amd64", "base_addr": base, "entry_point": base},
            auto_load_libs=False,
        )
        proj.analyses.CFGFast(normalize=True, data_references=True)
        cfb = proj.analyses.CFB()
        addr, unknown = cfb.floor_item(0x1000)
        assert isinstance(unknown, Unknown)
        assert unknown.size > 2**63 and addr + unknown.size == base

        # Both parts of a split Unknown keep their sizes
        cfb.add_obj(0x1000, MemoryData(0x1000, 8, "integer"))
        assert cfb.floor_item(0xFFF)[1].size == 0x1000 - addr
        cfb = pickle.loads(pickle.dumps(cfb))
        rest_addr, rest = cfb.floor_item(2**63)
        assert rest_addr == 0x1008 and isinstance(rest, Unknown)
        assert rest.size == base - 0x1008


if __name__ == "__main__":
    unittest.main()
