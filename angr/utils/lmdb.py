"""
This module provides `lmdb` on platforms with LMDB, and a placeholder class on Emscripten.
Callers must check `lmdb_available` before they spill data to LMDB.
"""

from __future__ import annotations

import sys

if sys.platform != "emscripten":
    import lmdb

    lmdb_available = True
else:

    class lmdb:  # pylint:disable=missing-class-docstring
        class Error(Exception):
            pass

        class MapFullError(Error):
            pass

    lmdb_available = False

__all__ = ("lmdb", "lmdb_available")
