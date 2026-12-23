#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import sys
import tempfile
import unittest
from unittest import mock

from angr.knowledge_plugins.rtdb.rtdb import RuntimeDb


class FakeKB:
    pass


@unittest.skipIf(sys.platform == "win32", "RuntimeDb does not release mapped pages on Windows")
class TestRuntimeDbReleaseMappedPages(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()  # pylint:disable=consider-using-with
        self.rtdb = RuntimeDb(FakeKB(), lmdb_path=self._dir.name)  # type: ignore[arg-type]
        self.db = self.rtdb.open_db("testdb")
        with self.rtdb.begin_txn(self.db, write=True) as txn:
            for i in range(200):
                txn.put(str(i).encode(), bytes([i]) * 4096)

    def tearDown(self):
        self.rtdb.cleanup()
        self._dir.cleanup()

    def _check_data(self):
        with self.rtdb.begin_txn(self.db) as txn:
            for i in range(200):
                assert txn.get(str(i).encode()) == bytes([i]) * 4096

    def test_data_stays_after_release(self):
        self._check_data()
        assert self.rtdb.release_mapped_pages()
        self._check_data()
        with self.rtdb.begin_txn(self.db, write=True) as txn:
            txn.put(b"new", b"value")
        assert self.rtdb.release_mapped_pages()
        with self.rtdb.begin_txn(self.db) as txn:
            assert txn.get(b"new") == b"value"
        # a database that is opened after a release works as well
        other = self.rtdb.open_db("otherdb")
        with self.rtdb.begin_txn(other, write=True) as txn:
            txn.put(b"k", b"v")
        self._check_data()

    def test_no_release_with_an_open_transaction(self):
        for write in (False, True):
            with self.rtdb.begin_txn(self.db, write=write) as txn:
                assert not self.rtdb.release_mapped_pages()
                cursor = txn.cursor()
                assert cursor.first()
                assert not self.rtdb.release_mapped_pages()
                assert cursor.value() == bytes([0]) * 4096
            assert self.rtdb.release_mapped_pages()
        # a transaction that was begun and never entered counts as open
        begun = self.rtdb.begin_txn(self.db)
        assert not self.rtdb.release_mapped_pages()
        with begun:
            pass
        assert self.rtdb.release_mapped_pages()

    def test_failed_transactions_are_closed(self):
        with self.assertRaises(KeyError):
            self.rtdb.begin_txn("no such db")
        with self.assertRaises(ValueError), self.rtdb.begin_txn(self.db, write=True) as txn:
            txn.put(b"k", b"v")
            raise ValueError
        assert self.rtdb.release_mapped_pages()
        with self.rtdb.begin_txn(self.db) as txn:
            assert txn.get(b"k") is None


class TestRuntimeDbReleaseMappedPagesOnWindows(unittest.TestCase):
    def test_no_release_on_windows(self):
        with tempfile.TemporaryDirectory() as lmdb_path:
            rtdb = RuntimeDb(FakeKB(), lmdb_path=lmdb_path)  # type: ignore[arg-type]
            rtdb.open_db("testdb")
            with mock.patch.object(sys, "platform", "win32"):
                assert not rtdb.release_mapped_pages()
            rtdb.cleanup()


if __name__ == "__main__":
    unittest.main()
