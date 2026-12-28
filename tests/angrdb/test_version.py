#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import tempfile
import unittest

import angr
from angr.angrdb import AngrDB
from angr.angrdb.models import DbInformation
from angr.errors import AngrIncompatibleDBError
from tests.common import bin_location

FAUXWARE = os.path.join(bin_location, "tests", "x86_64", "fauxware")


class TestAngrDbVersion(unittest.TestCase):
    def _set_version(self, db: AngrDB, path: str, version: str) -> None:
        with db.open_db(f"sqlite:///{path}") as Session, db.session_scope(Session) as session:
            session.query(DbInformation).filter_by(key="version").update({"value": version})
        db.invalidate()

    def test_database_version(self):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "fauxware.adb")
            db = AngrDB(proj)
            db.dump(path)
            with db.open_db(f"sqlite:///{path}") as Session, db.session_scope(Session) as session:
                assert db.get_info(session, "version") == "4"
            db.invalidate()

            # Databases of version 3 still load
            self._set_version(db, path, "3")
            assert set(AngrDB().load(path).kb.functions) == set(proj.kb.functions)

            self._set_version(db, path, "5")
            with self.assertRaises(AngrIncompatibleDBError):
                AngrDB().load(path)


if __name__ == "__main__":
    unittest.main()
