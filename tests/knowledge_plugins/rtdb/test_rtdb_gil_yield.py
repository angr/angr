#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from angr.knowledge_plugins.rtdb.rtdb import GIL_CHECK_INTERVAL, RuntimeDb


class FakeKB:
    pass


@unittest.skipUnless(sys.platform == "linux", "Other platforms do not check the main thread")
class TestRuntimeDbGilYield(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()  # pylint:disable=consider-using-with
        self.rtdb = RuntimeDb(FakeKB(), lmdb_path=self._dir.name)  # type: ignore[arg-type]
        self.db = self.rtdb.open_db("testdb")
        with self.rtdb.begin_txn(self.db, write=True) as txn:
            txn.put(b"k", b"v")

    def tearDown(self):
        self.rtdb.cleanup()
        self._dir.cleanup()

    def _read_for(self, seconds: float) -> None:
        end = time.perf_counter() + seconds
        while time.perf_counter() < end:
            with self.rtdb.begin_txn(self.db) as txn:
                assert txn.get(b"k") == b"v"

    def _sleeps_of_worker(self, cpu_times) -> int:
        with (
            mock.patch("angr.knowledge_plugins.rtdb.rtdb.time.sleep") as sleep,
            mock.patch("angr.knowledge_plugins.rtdb.rtdb.time.clock_gettime", side_effect=cpu_times),
        ):
            thread = threading.Thread(target=self._read_for, args=(0.05,))
            thread.start()
            thread.join()
        return sleep.call_count

    def test_worker_sleeps_while_the_main_thread_uses_cpu_time(self):
        calls = iter(range(1, 10**6))
        sleeps = self._sleeps_of_worker(lambda _: float(next(calls)))
        assert 1 <= sleeps <= 0.06 / GIL_CHECK_INTERVAL

    def test_worker_does_not_sleep_while_the_main_thread_is_idle(self):
        assert self._sleeps_of_worker(lambda _: 1.0) == 1

    def test_main_thread_does_not_sleep(self):
        with mock.patch("angr.knowledge_plugins.rtdb.rtdb.time.sleep") as sleep:
            self._read_for(0.02)
        sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
