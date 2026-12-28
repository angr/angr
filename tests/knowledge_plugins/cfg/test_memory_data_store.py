#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
"""MemoryData views over the Rust MemoryDataStore and the SortedDict API of CFGModel.memory_data."""

from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.cfg"  # pylint:disable=redefined-builtin

import unittest
from typing import Any

from angr.knowledge_plugins.cfg import MemoryData, MemoryDataSort
from angr.knowledge_plugins.cfg.memory_data import MemoryDataDict


class TestMemoryDataDict(unittest.TestCase):
    def test_sorted_dict_api(self):
        d = MemoryDataDict()
        for a in (0x30, 0x10, 0x20, 0x40):
            d[a] = MemoryData(a, 1, MemoryDataSort.Unknown)
        assert list(d) == d.keys() == [0x10, 0x20, 0x30, 0x40]
        assert [md.addr for md in d.values()] == [0x10, 0x20, 0x30, 0x40]
        assert list(d.irange(0x11)) == [0x20, 0x30, 0x40]
        assert list(d.irange(minimum=0x20, maximum=0x30)) == [0x20, 0x30]
        assert list(d.irange(0x20, 0x30, inclusive=(False, False))) == []
        assert list(d.irange(0x10, 0x30, reverse=True)) == [0x30, 0x20, 0x10]
        assert d.bisect_left(0x20) == 1 and d.bisect_right(0x20) == 2
        assert d.peekitem(-1)[0] == 0x40
        not_an_addr: Any = "x"
        assert d.get(0x99) is None and d.get(not_an_addr) is None and not_an_addr not in d
        assert d.pop(0x40).addr == 0x40 and d.pop(0x40, None) is None
        assert d.setdefault(0x50, MemoryData(0x50, 2, None)).size == 2


if __name__ == "__main__":
    unittest.main()
