#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import signal
import tempfile
import threading
import unittest

import lmdb

from angr.knowledge_plugins.rtdb.rtdb import RuntimeDb


class FakeKB:
    pass


class TestRuntimeDbMapResize(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()  # pylint:disable=consider-using-with
        self.rtdb = RuntimeDb(FakeKB(), lmdb_path=self._dir.name)  # type: ignore[arg-type]
        self.db = self.rtdb.open_db("testdb")
        with self.rtdb.begin_txn(self.db, write=True) as txn:
            txn.put(b"k", b"v")

    def tearDown(self):
        self.rtdb.cleanup()
        self._dir.cleanup()

    def _reader(self, opened: threading.Event, close: threading.Event) -> threading.Thread:
        def read():
            with self.rtdb.begin_txn(self.db) as txn:
                opened.set()
                close.wait()
                assert txn.get(b"k") == b"v"

        thread = threading.Thread(target=read)
        thread.start()
        return thread

    def test_resize_waits_for_open_transactions(self):
        opened, close, grown = threading.Event(), threading.Event(), threading.Event()
        reader = self._reader(opened, close)
        assert opened.wait(5)

        env = self.rtdb._lmdb_env
        assert env is not None
        mapsize = env.info()["map_size"]

        def grow():
            assert self.rtdb.increase_lmdb_map_size()
            # the reader's transaction was closed before the map changed
            assert not self.rtdb._open_txns_by_thread
            grown.set()

        grower = threading.Thread(target=grow)
        grower.start()
        assert not grown.wait(0.05)
        assert env.info()["map_size"] == mapsize

        close.set()
        assert grown.wait(5)
        reader.join()
        grower.join()
        assert env.info()["map_size"] > mapsize

    def test_new_transactions_wait_for_a_pending_resize(self):
        opened, close, grown, read = threading.Event(), threading.Event(), threading.Event(), threading.Event()
        reader = self._reader(opened, close)
        assert opened.wait(5)

        def grow():
            assert self.rtdb.increase_lmdb_map_size()
            grown.set()

        def read_later():
            with self.rtdb.begin_txn(self.db) as txn:
                # the pending resize went first
                assert grown.is_set()
                assert txn.get(b"k") == b"v"
            read.set()

        grower = threading.Thread(target=grow)
        grower.start()
        while not self.rtdb._resizing:
            pass
        late_reader = threading.Thread(target=read_later)
        late_reader.start()
        assert not read.wait(0.05)
        # a pending resize does not release mapped pages
        assert not self.rtdb.release_mapped_pages()

        close.set()
        assert read.wait(5)
        for thread in (reader, grower, late_reader):
            thread.join()

    def test_no_resize_inside_own_transaction(self):
        with self.rtdb.begin_txn(self.db) as txn:
            with self.assertRaises(RuntimeError):
                self.rtdb.increase_lmdb_map_size()
            # a nested transaction of the same thread does not wait
            with self.rtdb.begin_txn(self.db) as nested:
                assert nested.get(b"k") == b"v"
            assert txn.get(b"k") == b"v"
        assert self.rtdb.increase_lmdb_map_size()

    def test_interrupted_wait_for_the_write_lock_is_not_counted(self):
        class InterruptedLock:
            def acquire(self):
                raise KeyboardInterrupt

        write_lock = self.rtdb._write_lock
        self.rtdb._write_lock = InterruptedLock()  # type: ignore[assignment]
        try:
            with self.assertRaises(KeyboardInterrupt):
                self.rtdb.begin_txn(self.db, write=True)
            with self.assertRaises(KeyboardInterrupt):
                self.rtdb.open_db("otherdb")
        finally:
            self.rtdb._write_lock = write_lock
        assert not self.rtdb._open_txns_by_thread
        assert self.rtdb.increase_lmdb_map_size()

    def test_cleanup_waits_for_a_write_transaction(self):
        opened, close, cleaned = threading.Event(), threading.Event(), threading.Event()
        errors = []

        def write():
            try:
                with self.rtdb.begin_txn(self.db, write=True) as txn:
                    opened.set()
                    close.wait()
                    txn.put(b"k2", b"v2")
                # the environment is closed by now
                self.rtdb.drop_db(self.db)
            except lmdb.Error as ex:
                errors.append(ex)

        def cleanup():
            self.rtdb.cleanup()
            cleaned.set()

        writer = threading.Thread(target=write)
        writer.start()
        opened.wait()
        cleaner = threading.Thread(target=cleanup)
        cleaner.start()
        assert not cleaned.wait(0.05)
        close.set()
        writer.join()
        cleaner.join()
        assert cleaned.is_set() and not errors

    @unittest.skipUnless(hasattr(os, "fork"), "requires os.fork")
    def test_forked_child_does_not_wait_for_the_transactions_of_the_parent(self):
        opened, close = threading.Event(), threading.Event()
        reader = self._reader(opened, close)
        opened.wait()
        pid = os.fork()
        if pid == 0:
            # The reader thread does not exist in the child process, so we exit instead of waiting for the reader thread
            signal.alarm(5)
            os._exit(0 if self.rtdb.increase_lmdb_map_size() else 1)
        _, status = os.waitpid(pid, 0)
        close.set()
        reader.join()
        assert os.waitstatus_to_exitcode(status) == 0

    def test_threads_writing_to_different_databases_grow_the_map(self):
        env = self.rtdb._lmdb_env
        assert env is not None
        mapsize = env.info()["map_size"]
        value = b"x" * 0x10000
        count = 3 * mapsize // len(value) // 4
        errors: list[BaseException] = []

        def write(db: str):
            try:
                for i in range(count):
                    while True:
                        try:
                            with self.rtdb.begin_txn(db, write=True) as txn:
                                txn.put(str(i).encode(), value)
                            break
                        except lmdb.MapFullError:
                            assert self.rtdb.increase_lmdb_map_size()
            except BaseException as ex:  # pylint:disable=broad-exception-caught
                errors.append(ex)

        writers = [threading.Thread(target=write, args=(self.rtdb.open_db(f"db{i}"),), daemon=True) for i in range(4)]
        for writer in writers:
            writer.start()
        for writer in writers:
            writer.join(20)
        assert not any(writer.is_alive() for writer in writers)
        assert not errors
        assert env.info()["map_size"] > mapsize
        for i in range(4):
            with self.rtdb.begin_txn(f"db{i}") as txn:
                assert txn.stat()["entries"] == count


if __name__ == "__main__":
    unittest.main()
