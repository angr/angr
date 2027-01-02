"""Recognize arithmetic from the *contents* of indexed MOV loads.

For binary operations the first load selects a row and the second a column.
Follow the row pointers, including padded, shared and out-of-order rows.
An addition table uses overlapping rows so the whole proof is linear in
the size of the storage, not quadratic in the size of its index domain.
"""

from __future__ import annotations

import operator
import struct
from bisect import bisect_left
from functools import lru_cache


class Unsupported(ValueError):
    """The native program exceeded the supported semantics or an analysis bound."""


_BYTE_OPS = {"^": operator.xor, "|": operator.or_, "&": operator.and_, "==": operator.eq, "!=": operator.ne}


@lru_cache(maxsize=len(_BYTE_OPS))
def _matrix(op):
    apply = _BYTE_OPS[op]
    return tuple(bytes(apply(i, j) for j in range(256)) for i in range(256))


def _words(values):
    return struct.pack(f"<{len(values)}I", *values)


def byte_matrix(memory, address, width=4, endness="Iend_LE"):
    """Return the operator and storage addresses only for a complete matrix."""
    if width not in (4, 8) or endness not in {"Iend_LE", "Iend_BE"}:
        return None
    fmt = ("<" if endness == "Iend_LE" else ">") + ("256I" if width == 4 else "256Q")
    try:
        pointers = memory.load(address, 256 * width)
        if len(pointers) != 256 * width:
            return None
        rows = struct.unpack(fmt, pointers)
        candidates = list(_BYTE_OPS)
        for index, ptr in enumerate(rows):
            if ptr + 256 > 1 << (8 * width):
                return None
            data = memory.load(ptr, 256)
            candidates = [name for name in candidates if data == _matrix(name)[index]]
            if not candidates:
                return None
    except KeyError:
        return None
    return candidates[0], rows


class Tables:
    """Classify indexed immutable regions of an i386 image, before interpreting writes."""

    def __init__(self, memory):
        self.memory = memory
        self.operations = {}
        self.regions = []
        self._starts = []

    def _load(self, address, size):
        try:
            return self.memory.load(address, size)
        except KeyError:
            return b""

    def _binary(self, address):
        start = self._load(address, 8)
        if len(start) != 8:
            return None
        first, second = struct.unpack("<2I", start)
        # sum[i][j] == i+j. The intermediate result can itself index
        # a second row to add the carry from the preceding half word.
        count = 1 << 17
        if (
            second == first + 4
            and self._load(first, 12) == _words((0, 1, 2))
            and first + count * 4 <= 1 << 32
            and self._load(first, count * 4) == _words(range(count))
            and (self._load(address, count * 4) == _words(range(first, first + count * 4, 4)))
        ):
            self.regions.extend(((address, address + count * 4), (first, first + count * 4)))
            return "sum"
        match = byte_matrix(self.memory, address)
        if match is None:
            return None
        name, rows = match
        self.regions.append((address, address + 1024))
        self.regions.extend((ptr, ptr + 256) for ptr in rows)
        return name

    def classify(self, address, size):
        if (address, size) in self.operations:
            return
        if len(self.operations) >= 128:
            raise Unsupported("too many table candidates")
        name = None
        extent = size * 256
        if size == 4:
            data = self._load(address, extent)
            if data == _words([i if i < 128 else i - 256 + (1 << 32) for i in range(256)]):
                name = "signed"
            elif data == _words([0] * 128 + [1] * 128):
                name = "sign"
            elif data[:8] == _words((1, 0)):
                name, extent = "not", 8
            else:
                name, extent = self._binary(address), 0
        elif size == 2:
            extent = 2 << 16
            if self._load(address, 4) == b"\xff\xff\xfe\xff" and self._load(address, extent) == struct.pack(
                "<65536H", *range(65535, -1, -1)
            ):
                name = "invert"
        elif size == 1:
            if self._load(address, 257) == b"\0" + b"\1" * 256:
                name, extent = "nonzero", 257
            elif self._load(address, 2) == b"\1\0":
                name, extent = "not", 2
        if name and extent:
            self.regions.append((address, address + extent))
        self.operations[address, size] = name

    def seal(self):
        """Coalesce adjacent ranges, so guarding stores is cheap even for many rows."""
        merged = []
        for start, end in sorted(self.regions):
            if merged and start <= merged[-1][1]:
                merged[-1] = merged[-1][0], max(end, merged[-1][1])
            else:
                merged.append((start, end))
        self.regions = merged
        self._starts = [start for start, _ in merged]

    def check_store(self, address, size):
        i = bisect_left(self._starts, address + size)
        if i and self.regions[i - 1][1] > address:
            raise Unsupported("write aliases a lookup table")
