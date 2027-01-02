#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,no-name-in-module,import-error
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import sys
import threading
import time
import unittest

from angr.analyses.cfg.cfb import Unknown
from angr.block import Block
from angr.knowledge_plugins.cfg.memory_data import MemoryData
from angr.rustylib.cfb import CfbStore


class TestGilRelease(unittest.TestCase):
    def test_other_threads_run_during_a_native_loop(self):
        count = 300_000
        store = CfbStore(Block, MemoryData, Unknown, False)
        store.add_objs([(i * 16, Unknown(i * 16, 8)) for i in range(count)], False)

        ticks = []
        stop = threading.Event()

        def tick():
            while not stop.is_set():
                ticks.append(time.perf_counter())
                time.sleep(0.0005)

        old_interval = sys.getswitchinterval()
        sys.setswitchinterval(0.0005)
        thread = threading.Thread(target=tick)
        thread.start()
        try:
            while not ticks:
                time.sleep(0.001)
            start = time.perf_counter()
            # this native loop takes tens of milliseconds
            store.mark_unknowns([(0, count * 16, 0)], False)
            end = time.perf_counter()
        finally:
            stop.set()
            thread.join()
            sys.setswitchinterval(old_interval)

        assert len(store) == 2 * count
        assert sum(start < t < end for t in ticks) >= 5


if __name__ == "__main__":
    unittest.main()
