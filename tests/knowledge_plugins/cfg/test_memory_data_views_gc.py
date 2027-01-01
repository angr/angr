from __future__ import annotations

import gc
import unittest

from angr.knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataDict


class TestMemoryDataViewsGC(unittest.TestCase):
    def test_memory_data_views_are_not_kept(self):
        d = MemoryDataDict()
        d[0x10] = MemoryData(0x10, 4, "integer")
        view = d[0x10]
        assert d[0x10] is view
        view.size = 8
        del view
        gc.collect()
        assert len(d._views) == 0
        assert d[0x10].size == 8


if __name__ == "__main__":
    unittest.main()
