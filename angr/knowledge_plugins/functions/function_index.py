"""
Address indexes of function maps and FunctionManager caches.

Integer-keyed function maps use the Rust FunctionIndex. PyFunctionIndex implements the same interface for other key
types (SootMethodDescriptor).
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from collections.abc import Hashable, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING, Any, Protocol

from sortedcontainers import SortedList

from angr.rustylib.function_core import (  # pylint:disable=import-error,no-name-in-module
    FunctionIndex,
    new_change_epoch,
)

if TYPE_CHECKING:
    from .function_manager import FunctionManager

# (epoch, position) in an address change log
ChangeCursor = tuple[int, int]

# function flags that a function index records
FLAG_SYSCALL = 1
FLAG_SIMPROCEDURE = 2
FLAG_ALIGNMENT = 4
FLAG_PLT = 8


def function_flags(is_syscall: bool, is_simprocedure: bool, is_alignment: bool, is_plt: bool) -> int:
    return (
        (FLAG_SYSCALL if is_syscall else 0)
        | (FLAG_SIMPROCEDURE if is_simprocedure else 0)
        | (FLAG_ALIGNMENT if is_alignment else 0)
        | (FLAG_PLT if is_plt else 0)
    )


def _net_changes(entries: list[tuple[Any, bool]]) -> tuple[list, list]:
    """
    The net (added, removed), sorted, of a sequence of successful insertions (True) and removals (False).
    """
    net: dict[Any, list[bool]] = {}
    for addr, added in entries:
        e = net.get(addr)
        if e is None:
            net[addr] = [added, added]
        else:
            e[1] = added
    added_ = sorted(a for a, (first, last) in net.items() if first and last)
    removed = sorted(a for a, (first, last) in net.items() if not first and not last)
    return added_, removed


class PyFunctionIndex:
    """
    FunctionIndex for keys that are not integers. The key-function, binary-name and PLT caches are integer-address
    caches and are kept only for interface compatibility.
    """

    def __init__(self):
        self._addrs = SortedList()
        self._nonreturning: set = set()
        self._unknown_returning: set = set()
        self._block_counts: dict = {}
        self._names: dict = {}
        self._name_to_addrs: defaultdict[str, dict] = defaultdict(dict)
        self._old_name_to_addrs: defaultdict[str, dict] = defaultdict(dict)
        self._from_signature: dict = {}
        self._flags: dict = {}
        self._size_info: dict = {}
        self._key_funcs: defaultdict[str, dict] = defaultdict(dict)
        self._binnames: list[tuple[int, int, str | None]] = []
        self._plt_ranges: list[tuple[int, int]] = []
        self._plt_addrs: set[int] = set()
        self._reset_changes()

    def _reset_changes(self) -> None:
        # None until the first cursor: nothing is logged without a consumer
        self._changes_epoch: int = new_change_epoch()
        self._changes: list[tuple[Any, bool]] | None = None

    def copy(self) -> PyFunctionIndex:
        o = PyFunctionIndex()
        o._addrs = SortedList(self._addrs)
        o._nonreturning = set(self._nonreturning)
        o._unknown_returning = set(self._unknown_returning)
        o._block_counts = dict(self._block_counts)
        o._names = dict(self._names)
        o._name_to_addrs = defaultdict(dict, {k: dict(v) for k, v in self._name_to_addrs.items()})
        o._old_name_to_addrs = defaultdict(dict, {k: dict(v) for k, v in self._old_name_to_addrs.items()})
        o._from_signature = dict(self._from_signature)
        o._flags = dict(self._flags)
        o._size_info = dict(self._size_info)
        o._key_funcs = defaultdict(dict, {k: dict(v) for k, v in self._key_funcs.items()})
        o._binnames = list(self._binnames)
        o._plt_ranges = list(self._plt_ranges)
        o._plt_addrs = set(self._plt_addrs)
        return o

    # ordered addresses

    def add(self, addr) -> bool:
        if addr in self._addrs:
            return False
        self._addrs.add(addr)
        if self._changes is not None:
            self._changes.append((addr, True))
        return True

    def discard(self, addr) -> bool:
        if addr in self._addrs:
            self._addrs.remove(addr)
            if self._changes is not None:
                self._changes.append((addr, False))
            return True
        return False

    def clear_addrs(self) -> None:
        self._addrs.clear()
        self._reset_changes()

    def changes_cursor(self) -> ChangeCursor:
        if self._changes is None:
            self._changes = []
        return self._changes_epoch, len(self._changes)

    def changes_since(self, cursor: ChangeCursor) -> tuple[list, list, ChangeCursor] | None:
        epoch, pos = cursor
        if epoch != self._changes_epoch or self._changes is None or pos > len(self._changes):
            return None
        added, removed = _net_changes(self._changes[pos:])
        return added, removed, (epoch, len(self._changes))

    def __contains__(self, addr) -> bool:
        return addr in self._addrs

    def __len__(self) -> int:
        return len(self._addrs)

    def addrs(self) -> list:
        return list(self._addrs)

    def next_addr(self, addr=None):
        i = 0 if addr is None else self._addrs.bisect_right(addr)
        return self._addrs[i] if i < len(self._addrs) else None

    def floor(self, addr):
        i = self._addrs.bisect_right(addr)
        return self._addrs[i - 1] if i > 0 else None

    def ceiling(self, addr):
        i = self._addrs.bisect_left(addr)
        return self._addrs[i] if i < len(self._addrs) else None

    def irange(self, minimum=None, maximum=None, inclusive=(True, True), reverse=False) -> list:
        return list(self._addrs.irange(minimum, maximum, inclusive=inclusive, reverse=reverse))

    # returning status

    def set_returning(self, addr, v: bool | None) -> None:
        if v is False:
            self._nonreturning.add(addr)
            self._unknown_returning.discard(addr)
        elif v is True:
            self._nonreturning.discard(addr)
            self._unknown_returning.discard(addr)
        else:
            self._unknown_returning.add(addr)
            self._nonreturning.discard(addr)

    def is_nonreturning(self, addr) -> bool:
        return addr in self._nonreturning

    def is_returning_unknown(self, addr) -> bool:
        return addr in self._unknown_returning

    def nonreturning_addrs(self) -> list:
        return list(self._nonreturning)

    def unknown_returning_addrs(self) -> list:
        return list(self._unknown_returning)

    # block counts

    def set_block_count(self, addr, count: int) -> None:
        self._block_counts[addr] = count

    def block_count(self, addr) -> int | None:
        return self._block_counts.get(addr)

    def block_counts(self) -> dict:
        return dict(self._block_counts)

    def addrs_with_block_count(self, count: int) -> set:
        return {a for a, c in self._block_counts.items() if c == count}

    # names

    def name_changed(self, addr, old_name: str | None, new_name: str) -> None:
        if old_name is not None:
            addrs = self._name_to_addrs.get(old_name)
            if addrs is not None:
                addrs.pop(addr, None)
                if not addrs:
                    del self._name_to_addrs[old_name]
            self._old_name_to_addrs[old_name][addr] = None
        self._name_to_addrs[new_name][addr] = None
        self._names[addr] = new_name

    def add_name_addr(self, name: str, addr) -> None:
        self._name_to_addrs[name][addr] = None

    def add_old_name_addr(self, name: str, addr) -> None:
        self._old_name_to_addrs[name][addr] = None

    def name(self, addr) -> str | None:
        return self._names.get(addr)

    def addrs_by_name(self, name: str, check_previous_names: bool = False) -> list:
        addrs = dict(self._name_to_addrs.get(name, {}))
        if check_previous_names:
            addrs.update(self._old_name_to_addrs.get(name, {}))
        out = list(addrs)
        if all(isinstance(a, int) for a in out):
            out.sort()
        return out

    def addrs_by_name_set(self, name: str, check_previous_names: bool = False) -> set:
        addrs = list(self._name_to_addrs.get(name, {}))
        if check_previous_names:
            addrs = list(self._old_name_to_addrs.get(name, {})) + addrs
        s = set()
        for a in addrs:
            s.add(a)
        return s

    # signature sources

    def set_from_signature(self, addr, from_signature: str | None) -> None:
        self._from_signature[addr] = from_signature

    def from_signature(self, addr) -> str | None:
        return self._from_signature.get(addr)

    def addrs_from_signature(self, from_signature: str) -> set:
        return {a for a, s in self._from_signature.items() if s == from_signature}

    # key functions

    def add_key_func(self, func_type: str, addr) -> None:
        self._key_funcs[func_type][addr] = None

    def key_func_addrs(self, func_type: str) -> set:
        return set(self._key_funcs.get(func_type, {}))

    def key_funcs(self) -> dict[str, set]:
        return {t: set(addrs) for t, addrs in self._key_funcs.items()}

    def index_info(self, addr, info: Mapping[str, Any]) -> None:
        for key, value in info.items():
            if key.startswith("is_") and value is True:
                self.add_key_func(key[3:], addr)

    # flags

    def flags(self, addr) -> int | None:
        return self._flags.get(addr)

    def set_flags(self, addr, flags: int) -> None:
        self._flags[addr] = flags

    def set_flag(self, addr, flag: int, v: bool) -> None:
        flags = self._flags.get(addr)
        if flags is not None:
            self._flags[addr] = flags | flag if v else flags & ~flag

    # sizes

    def size_info(self, addr) -> tuple[int, int] | None:
        return self._size_info.get(addr)

    def set_size_info(self, addr, size: int, complexity: int) -> None:
        self._size_info[addr] = (size, complexity)

    def discard_size_info(self, addr) -> None:
        self._size_info.pop(addr, None)

    # function addition and removal

    def function_added(
        self, addr, returning, block_count: int, from_signature: str | None, name: str, flags: int
    ) -> None:
        self._flags[addr] = flags
        self.set_returning(addr, returning)
        self._block_counts[addr] = block_count
        self._from_signature[addr] = from_signature
        self.name_changed(addr, None, name)

    def function_removed(self, addr, previous_names: list[str]) -> None:
        self._nonreturning.discard(addr)
        self._unknown_returning.discard(addr)
        self._block_counts.pop(addr, None)
        name = self._names.pop(addr, None)
        if name is not None:
            addrs = self._name_to_addrs.get(name)
            if addrs is not None:
                addrs.pop(addr, None)
                if not addrs:
                    del self._name_to_addrs[name]
        self._from_signature.pop(addr, None)
        self._flags.pop(addr, None)
        self._size_info.pop(addr, None)
        for old_name in previous_names:
            self._old_name_to_addrs.get(old_name, {}).pop(addr, None)
        for addrs in self._key_funcs.values():
            addrs.pop(addr, None)

    def clear_caches(self) -> None:
        addrs, epoch, changes = self._addrs, self._changes_epoch, self._changes
        self.__init__()
        self._addrs, self._changes_epoch, self._changes = addrs, epoch, changes

    # binary names and PLT stubs

    def binary_name_cached(self, addr: int) -> tuple[bool, str | None]:
        i = bisect.bisect_right(self._binnames, addr, key=lambda e: e[0])
        if i > 0 and addr < self._binnames[i - 1][1]:
            return True, self._binnames[i - 1][2]
        return False, None

    def cache_binary_name(self, min_addr: int, max_addr: int, name: str | None) -> None:
        i = bisect.bisect_left(self._binnames, min_addr, key=lambda e: e[0])
        if i < len(self._binnames) and self._binnames[i][0] == min_addr:
            self._binnames[i] = (min_addr, max_addr, name)
        else:
            self._binnames.insert(i, (min_addr, max_addr, name))

    def plt_cached(self, addr: int) -> bool | None:
        i = bisect.bisect_right(self._plt_ranges, addr, key=lambda e: e[0])
        if i > 0 and addr < self._plt_ranges[i - 1][1]:
            return addr in self._plt_addrs
        return None

    def is_plt_addr(self, addr: int) -> bool:
        return addr in self._plt_addrs

    def cache_plt_range(self, min_addr: int, max_addr: int, plt_addrs: list[int] | None = None) -> None:
        i = bisect.bisect_left(self._plt_ranges, min_addr, key=lambda e: e[0])
        if not (i < len(self._plt_ranges) and self._plt_ranges[i][0] == min_addr):
            self._plt_ranges.insert(i, (min_addr, max_addr))
        if plt_addrs is not None:
            self._plt_addrs.update(plt_addrs)


class AnyFunctionIndex[K](Protocol):
    """
    The interface of FunctionIndex and PyFunctionIndex for function addresses of type K.
    """

    def copy(self) -> AnyFunctionIndex[K]: ...
    def add(self, addr: K) -> bool: ...
    def discard(self, addr: K) -> bool: ...
    def clear_addrs(self) -> None: ...
    def changes_cursor(self) -> ChangeCursor: ...
    def changes_since(self, cursor: ChangeCursor) -> tuple[list[K], list[K], ChangeCursor] | None: ...
    def __contains__(self, addr: object) -> bool: ...
    def __len__(self) -> int: ...
    def addrs(self) -> list[K]: ...
    def next_addr(self, addr: K | None = None) -> K | None: ...
    def floor(self, addr: K | int) -> K | None: ...
    def ceiling(self, addr: K | int) -> K | None: ...
    def irange(
        self,
        minimum: K | int | None = None,
        maximum: K | int | None = None,
        inclusive: tuple[bool, bool] = (True, True),
        reverse: bool = False,
    ) -> list[K]: ...
    def set_returning(self, addr: K, v: bool | None) -> None: ...
    def is_nonreturning(self, addr: K) -> bool: ...
    def is_returning_unknown(self, addr: K) -> bool: ...
    def nonreturning_addrs(self) -> list[K]: ...
    def unknown_returning_addrs(self) -> list[K]: ...
    def set_block_count(self, addr: K, count: int) -> None: ...
    def block_count(self, addr: K) -> int | None: ...
    def block_counts(self) -> dict[K, int]: ...
    def addrs_with_block_count(self, count: int) -> set[K]: ...
    def name_changed(self, addr: K, old_name: str | None, new_name: str) -> None: ...
    def add_name_addr(self, name: str, addr: K) -> None: ...
    def add_old_name_addr(self, name: str, addr: K) -> None: ...
    def name(self, addr: K) -> str | None: ...
    def addrs_by_name(self, name: str, check_previous_names: bool = False) -> list[K]: ...
    def addrs_by_name_set(self, name: str, check_previous_names: bool = False) -> set[K]: ...
    def set_from_signature(self, addr: K, from_signature: str | None) -> None: ...
    def from_signature(self, addr: K) -> str | None: ...
    def addrs_from_signature(self, from_signature: str) -> set[K]: ...
    def add_key_func(self, func_type: str, addr: K) -> None: ...
    def key_func_addrs(self, func_type: str) -> set[K]: ...
    def key_funcs(self) -> dict[str, set[K]]: ...
    def index_info(self, addr: K, info: dict[str, Any]) -> None: ...
    def flags(self, addr: K) -> int | None: ...
    def set_flags(self, addr: K, flags: int) -> None: ...
    def set_flag(self, addr: K, flag: int, v: bool) -> None: ...
    def size_info(self, addr: K) -> tuple[int, int] | None: ...
    def set_size_info(self, addr: K, size: int, complexity: int) -> None: ...
    def discard_size_info(self, addr: K) -> None: ...
    def function_added(
        self, addr: K, returning: bool | None, block_count: int, from_signature: str | None, name: str, flags: int
    ) -> None: ...
    def function_removed(self, addr: K, previous_names: list[str]) -> None: ...
    def clear_caches(self) -> None: ...
    def binary_name_cached(self, addr: int) -> tuple[bool, str | None]: ...
    def cache_binary_name(self, min_addr: int, max_addr: int, name: str | None) -> None: ...
    def plt_cached(self, addr: int) -> bool | None: ...
    def is_plt_addr(self, addr: int) -> bool: ...
    def cache_plt_range(self, min_addr: int, max_addr: int, plt_addrs: list[int] | None = None) -> None: ...


def make_function_index(key_types: type | tuple[type, ...]) -> AnyFunctionIndex[Any]:
    """
    The index for a function map whose keys are of the given type(s).
    """
    if key_types is int or key_types == (int,):
        return FunctionIndex()
    return PyFunctionIndex()


def make_function_index_for_keys(keys: Iterable[Hashable]) -> AnyFunctionIndex[Any]:
    if all(type(k) is int for k in keys):  # pylint:disable=unidiomatic-typecheck
        return FunctionIndex()
    return PyFunctionIndex()


class FunctionAddrsView(AbstractSet):
    """
    ``FunctionManager.function_addrs_set``: a read-only set view of the function addresses.
    """

    __slots__ = ("_fm",)

    def __init__(self, fm: FunctionManager):
        self._fm = fm

    def __contains__(self, addr) -> bool:
        return self._fm.contains_addr(addr)

    def __len__(self) -> int:
        return len(self._fm)

    def __iter__(self) -> Iterator:
        return iter(self._fm)

    @classmethod
    def _from_iterable(cls, it) -> set:
        return set(it)

    def copy(self) -> set:
        return set(self._fm)

    def __repr__(self) -> str:
        return f"FunctionAddrsView({set(self._fm)!r})"


__all__ = (
    "AnyFunctionIndex",
    "ChangeCursor",
    "FunctionAddrsView",
    "FunctionIndex",
    "PyFunctionIndex",
    "make_function_index",
    "make_function_index_for_keys",
)
