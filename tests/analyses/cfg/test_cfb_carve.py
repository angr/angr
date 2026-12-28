#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
"""The batched on_objects_added notifications of CFBlanket."""

from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import random
import unittest

import angr
from angr.analyses.cfg.cfb import CFBlanket, Unknown
from angr.block import Block
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataSort
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class _Opaque:
    """
    An object the blanket cannot trim: no integer size.
    """

    size = None

    def __init__(self, name: str):
        self.name = name


class TestCFBlanketCarve(unittest.TestCase):
    def _random_objs(self, proj, rng: random.Random, base: int, span: int, n: int) -> list:
        objs = []
        for _ in range(n):
            addr = base + rng.randrange(span)
            size = rng.choice((1, 2, 3, 4, 7, 8, 16, 33, 64, 200))
            kind = rng.randrange(5)
            if kind == 0:
                objs.append((addr, proj.factory.block(addr, size=size)))
            elif kind == 1:
                objs.append((addr, MemoryData(addr, size, MemoryDataSort.Integer, reference_size=4)))
            elif kind == 2:
                objs.append((addr, Unknown(addr, size, loader=proj.loader)))
            elif kind == 3:
                # neighboring adds: the common sequential CFG pattern
                prev = objs[-1][0] if objs else addr
                objs.append((prev + 4, proj.factory.block(prev + 4, size=size)))
            else:
                # objects without an integer size occupy one byte and are never trimmed
                objs.append((addr, _Opaque(f"obj_{addr:x}")))
        return objs

    def test_batch_callback(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        base = proj.loader.main_object.sections_map[".text"].vaddr
        single: list = []
        batches: list = []
        cfb = proj.analyses[CFBlanket].prep(kb=KnowledgeBase(proj))(
            on_object_added=lambda a, o: single.append((a, o)), on_objects_added=batches.append
        )
        # the initial build is one batch
        assert len(batches) == 1 and list(batches[0]) == single
        rng = random.Random(1)
        objs = self._random_objs(proj, rng, base, 0x300, 100)
        # add_obj: one batch per call
        for addr, obj in objs[:50]:
            n = len(single)
            cfb.add_obj(addr, obj)
            assert list(batches[-1]) == single[n:]
        # add_objs: one batch per call
        n, n_batches = len(single), len(batches)
        cfb.add_objs(objs[50:])
        assert len(batches) == n_batches + 1 and list(batches[-1]) == single[n:]
        # remove_obj reports its filler
        key = next(k for k, o in cfb._blanket.items() if isinstance(o, Block))
        n = len(single)
        cfb.remove_obj(key)
        assert list(batches[-1]) == single[n:] and isinstance(single[-1][1], Unknown)
        assert [e for b in batches for e in b] == single


if __name__ == "__main__":
    unittest.main()
