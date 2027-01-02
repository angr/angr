"""Sparse overlay for an image with unaligned scratch slots and register-sized stores."""

from __future__ import annotations

from copy import copy

from .tables import Unsupported
from .values import MASK, Expr, bound, combine, invert, is_op, part


class Fork(Exception):
    """A symbolic destination requires exploring both outcomes of its predicate."""


class Memory:
    """Path-local writes and input facts over a shared, read-only image."""

    def __init__(self, image, tables, writable):
        self.image = image
        self.writable = writable
        self.tables = tables
        self._image_values = {}
        self.cells = {}
        self.inputs = {}
        self.names = {}
        self.partial_strings = {}
        self.facts = {}

    def copy(self):
        # Only reads from the original image can be cached across branches.
        result = copy(self)
        result.cells = self.cells.copy()
        result.inputs = self.inputs.copy()
        result.names = self.names.copy()
        result.partial_strings = self.partial_strings.copy()
        result.facts = self.facts.copy()
        return result

    def resolve(self, value):
        if not isinstance(value, int) and bound(value) == 1:
            return self.facts.get(value, value)
        return value

    def store(self, address, size, value):
        self.tables.check_store(address, size)
        if not any(start <= address and address + size <= end for start, end in self.writable):
            raise Unsupported("write outside private data")
        # Branches copy this overlay. Bound its size independently of the instruction budget.
        if len(self.cells) + size > 128 * 1024 and any(address + i not in self.cells for i in range(size)):
            raise Unsupported("private memory budget")
        # Reusing a stack slot invalidates its string summary. Retain the
        # byte definitions so partial writes cannot revive an old string.
        if self.inputs:
            for a, (limit, _) in tuple(self.inputs.items()):
                if a < address + size and address < a + limit:
                    del self.inputs[a]
        # Preserve the width and value of the last definition at each byte.
        for i in range(size):
            self.cells[address + i] = (value, i, size)

    def input_name(self, prefix):
        if sum(self.names.values()) >= 16:
            raise Unsupported("input count")
        index = self.names[prefix] = self.names.get(prefix, 0) + 1
        return prefix if index == 1 else f"{prefix}_{index}"

    def input_bytes(self, dest, size, var, *, terminated):
        if not 1 + int(terminated) <= size <= 4096:
            raise Unsupported("input capacity")
        if (terminated or size > 1) and any(self.load(dest + i, 1) != 0 for i in range(size)):
            raise Unsupported("short read can expose earlier data")
        for i in range(size):
            self.store(dest + i, 1, Expr("byte", var, i) if i < size - int(terminated) else 0)
        if terminated or self.load(dest + size, 1) == 0:
            self.inputs[dest] = size + int(not terminated), var

    def trim(self, start, name, limit):
        if name.endswith("_trimmed"):
            raise Unsupported("repeated string truncation")
        new = name + "_trimmed"
        self.inputs[start] = (limit, new)
        for i in range(limit - 1):
            self.cells[start + i] = (Expr("byte", new, i), 0, 1)

    def load(self, address, size):
        if is_op(address, "choice"):
            no, yes = address.pair
            return self.choice(address.left, self.load(no, size), self.load(yes, size))
        if size == 1 and is_op(address, "+") and is_op(address.left, "size") and isinstance(address.right, int):
            count = address.left
            start = address.right + 1
            if (
                isinstance(count.right, int)
                and self.facts.get(Expr("positive", count)) == 1
                and self.inputs.get(start) == (count.right + 1, count.left)
            ):
                # inputs is invalidated by any overlapping write or trim.
                return Expr("last_byte", count.left, count)
        if not isinstance(address, int) or not 0 <= address <= MASK - size + 1:
            raise Unsupported("symbolic or wrapped memory read")
        slots = [self.cells.get(address + i) for i in range(size)]
        if not any(slots):
            # Forks share only the immutable backing image. Even a one-byte
            # overlap above must take precedence over a cached full word.
            key = address, size
            if key in self._image_values:
                return self._image_values[key]
            data = self.image.load(address, size)
            if len(data) != size:
                raise Unsupported("short image read")
            value = int.from_bytes(data, "little")
            if len(self._image_values) < 4096:
                self._image_values[key] = value
            return value
        first = slots[0]
        if first is not None:
            value, offset, width = first
            if offset + size <= width and all(t and t[0] == value and t[1] == i + offset for i, t in enumerate(slots)):
                return self.resolve(part(value, offset, size))
        if size > 1 and all(t and t[2] == 1 for t in slots):
            lanes = tuple(t[0] for t in slots if t is not None)
            if any(is_op(v, "byte") for v in lanes):
                # A speculative stack pop can span several independent bytes.
                # Keep their positions even if the active path discards them.
                return Expr("packed", lanes)
            if size == 4:
                return self.resolve(combine(lanes))
        # A half-word carry can occupy the low two bytes of a wider,
        # previously cleared slot. The same holds for byte-sized flags.
        half = size // 2
        lo, hi = self.load(address, half), self.load(address + half, half)
        if hi == 0 and bound(lo) < 1 << (8 * half):
            return lo
        if isinstance(lo, int) and isinstance(hi, int):
            return lo | (hi << (8 * half))
        if size == 4:
            return combine((lo, hi))
        raise Unsupported("inconsistent partial write")

    def choice(self, test, no, yes):
        test = self.resolve(test)
        if isinstance(test, int):
            return yes if test else no
        if no == yes:
            return yes
        if no == 0 and yes == 1:
            return test
        if no == 1 and yes == 0:
            return invert(test)
        if no == 0 and bound(yes) == 1:
            return Expr("bool&", test, yes)
        if yes == 1 and bound(no) == 1:
            return Expr("bool|", test, no)
        return Expr("choice", test, (no, yes))

    def select(self, address, index, size):
        """Read through a 2-way selector. Only fork if the choice has an effect."""
        if is_op(address, "choice"):
            no, yes = address.pair
            return self.choice(address.left, self.select(no, index, size), self.select(yes, index, size))
        if not isinstance(address, int):
            raise Unsupported("symbolic selector base")
        if isinstance(index, int):
            return self.load(address + index * size, size)
        if bound(index) > 1:
            raise Unsupported("unbounded indexed read")
        return self.choice(index, self.load(address, size), self.load(address + size, size))

    def destination(self, address):
        if is_op(address, "choice"):
            test = self.resolve(address.left)
            if isinstance(test, int):
                return self.destination(address.pair[test])
            raise Fork(test)
        return address
