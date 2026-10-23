# pylint:disable=raise-missing-from,protected-access
from __future__ import annotations

import bisect
import collections.abc
import logging
import os
import re
import threading
import weakref
from collections import OrderedDict, UserDict, defaultdict
from collections.abc import Generator
from typing import TYPE_CHECKING, TypeVar, cast, overload

import cle
import lmdb
import networkx
from archinfo.arch_arm import is_arm_arch
from archinfo.arch_soot import SootMethodDescriptor
from cachetools import LRUCache
from sortedcontainers import SortedDict, SortedItemsView, SortedKeysView, SortedList, SortedValuesView

from angr.codenode import BlockNode, CodeNode, FuncNode, HookNode, SyscallNode
from angr.errors import SimEngineError
from angr.knowledge_plugins.plugin import KnowledgeBasePlugin
from angr.protos import function_pb2
from angr.rustylib.function_graph import NodeKind
from angr.utils.smart_cache import SmartLRUCache

from .function import Function
from .soot_function import SootFunction

if TYPE_CHECKING:
    from angr import KnowledgeBase
    from angr.knowledge_plugins.rtdb import RuntimeDb

K = TypeVar("K", int, SootMethodDescriptor)

QUERY_PATTERN = re.compile(r"^(::(.+?))?::(.+)$")
ADDR_PATTERN = re.compile(r"^(0x[\dA-Fa-f]+)|(\d+)$")

l = logging.getLogger(name=__name__)
_missing = object()

# a global flag to disable SpillingFunctionDict usage; mainly for testing purposes
USE_SPILLING_FUNCTION_DICT = os.environ.get("USE_SPILLING_FUNCTION_DICT", "True").lower() not in ("0", "false", "no")


class FunctionDictBase[K: (int, SootMethodDescriptor)]:
    """
    Base class for FunctionDict and SpillingFunctionDict.
    """

    def __init__(self, backref: FunctionManager[K] | None, key_types: type = int):
        self._backref = (
            cast(FunctionManager[K], backref if isinstance(backref, weakref.ProxyType) else weakref.proxy(backref))
            if backref is not None
            else None
        )
        self._key_types = key_types

    def _getitem_create_new_function(self, addr: K) -> Function:
        # Create a new function
        if isinstance(addr, SootMethodDescriptor):
            t = SootFunction(self._backref, addr)
        else:
            t = Function(self._backref, addr)
        self[addr] = t
        if self._backref is not None:
            self._backref._function_added(t)
        return t

    def floor_addr(self, addr: K):
        try:
            return next(self.irange(maximum=addr, reverse=True))
        except StopIteration as err:
            raise KeyError(addr) from err

    def ceiling_addr(self, addr):
        try:
            return next(self.irange(minimum=addr, reverse=False))
        except StopIteration as err:
            raise KeyError(addr) from err

    def __setstate__(self, state):
        for k, v in state.items():
            self[k] = v

    def __getstate__(self):
        return dict(self.items())

    def __setitem__(self, addr: K, value: Function):
        raise NotImplementedError

    def __getitem__(self, addr: K) -> Function:
        raise NotImplementedError

    def __delitem__(self, key: K) -> None:
        raise NotImplementedError

    def items(self):
        raise NotImplementedError

    @overload
    def get(self, key: K, default: None = None, /, meta_only: bool = False, read_only: bool = False) -> Function: ...
    @overload
    def get(self, key: K, default: Function, /, meta_only: bool = False, read_only: bool = False) -> Function: ...
    @overload
    def get[T](self, key: K, default: T, /, meta_only: bool = False, read_only: bool = False) -> Function | T: ...

    def get(self, addr: K, default=_missing, /, meta_only: bool = False, read_only: bool = False):
        raise NotImplementedError

    def irange(self, minimum=None, maximum=None, inclusive=(True, True), reverse=False):
        raise NotImplementedError


class FunctionDict(SortedDict[K, Function], FunctionDictBase[K]):
    """
    FunctionDict is a dict where the keys are function starting addresses and map to the associated :class:`Function`.
    """

    def __init__(self, backref: FunctionManager[K] | None, *args, key_types: type = int, **kwargs):
        SortedDict.__init__(self, *args, **kwargs)
        FunctionDictBase.__init__(self, backref, key_types=key_types)

    def copy(self) -> FunctionDict[K]:
        return FunctionDict(self._backref, self, key_types=self._key_types)

    def __getitem__(self, addr: K) -> Function:
        try:
            return super().__getitem__(addr)
        except KeyError as ex:
            if not isinstance(addr, self._key_types):
                raise TypeError(f"FunctionDict only supports {self._key_types} as key type") from ex
            return self._getitem_create_new_function(addr)

    @overload
    def get(self, key: K, default: None = None, /, meta_only: bool = False, read_only: bool = False) -> Function: ...
    @overload
    def get(self, key: K, default: Function, /, meta_only: bool = False, read_only: bool = False) -> Function: ...  # type: ignore
    @overload
    def get[T](self, key: K, default: T, /, meta_only: bool = False, read_only: bool = False) -> Function | T: ...  # type: ignore

    def get(self, addr: K, default=_missing, /, meta_only: bool = False, read_only: bool = False):  # type: ignore
        try:
            func = super().__getitem__(addr)
        except KeyError:
            if default is _missing:
                raise
            return default
        if meta_only or read_only:
            return func.read_only_copy(meta_only=meta_only)
        return func

    def floor_addr(self, addr: K):
        try:
            return next(self.irange(maximum=addr, reverse=True))
        except StopIteration as err:
            raise KeyError(addr) from err

    def ceiling_addr(self, addr):
        try:
            return next(self.irange(minimum=addr, reverse=False))
        except StopIteration as err:
            raise KeyError(addr) from err

    def __setstate__(self, state):
        for v, k in state.items():
            self[k] = v

    def __getstate__(self):
        return dict(self.items())


class SpillingFunctionDict(UserDict[K, Function], FunctionDictBase[K]):
    """
    SpillingFunctionDict extends FunctionDict with LRU caching and LMDB spilling. This class keeps only the most
    recently accessed N functions in memory, spilling others to an LMDB database on disk.

    The Function objects in the cache are the editable instances. There is one editable instance per function, and
    every accessor returns the editable instance unless the caller asks for a read-only copy or a meta-only copy.
    A Function instance becomes "dirty" (Function.dirty) if it has been modified since it was loaded from LMDB.
    Dirty functions are saved back to LMDB when they are evicted, while clean functions are skipped.

    An eviction saves a dirty function and removes the function from the cache.
    An evicted function that is still referenced remains the function of its address. A lookup returns the same
    object, and a modification puts the evicted function back into the cache.
    An evicted function that is not referenced is freed, and the function is parsed from LMDB at the next lookup.

    A read-only copy is a copy of the editable instance at the time of the call. Getting a read-only copy is a normal
    cache access, which may load the function and evict other functions.
    A meta-only copy is a read-only copy without the graph. Getting a meta-only copy of a function that is not in the
    cache does not load the function.

    One re-entrant lock guards the cache. Cache hits do not take the lock.

    SpillingFunctionDict._load_from_lmdb() does not support reentry. If a function being loaded from LMDB triggers
    another load from LMDB, the inner load will raise a RuntimeError.

    :ivar cache_limit:          The maximum number of functions to keep in memory.
    :ivar rtdb:                 A reference to the RuntimeDb knowledge base plugin.
    :ivar _lru_order:           An OrderedDict tracking the eviction order of cached functions.
    :ivar _spilled_keys:        A set of function addresses that have been spilled to LMDB.
    :ivar _db_batch_size:       The number of functions that are evicted in a single batch.
    :ivar _meta_func_cache:     An LRU cache for meta-only Function objects.
    :ivar _alive:               A dict of function addresses -> weak references to the editable Function objects.
    :ivar _eviction_enabled:    A flag indicating whether eviction is currently enabled or not.
    """

    def __init__(
        self,
        backref: FunctionManager[K] | None,
        rtdb: RuntimeDb,
        /,
        key_types: type = int,
        cache_limit: int = 1000,
        db_batch_size: int = 100,
        **kwargs,
    ):
        UserDict.__init__(self, **kwargs)
        FunctionDictBase.__init__(self, backref, key_types=key_types)

        self._cache_limit: int = cache_limit
        self.rtdb: RuntimeDb = rtdb
        self._lru_order: OrderedDict[K, None] = OrderedDict()
        self._spilled_keys: set[K] = set()
        self._list = SortedList()  # a sorted list of all keys (cached + spilled)
        self.irange = self._list.irange

        self._meta_func_cache: LRUCache[K, Function] = SmartLRUCache(
            maxsize=cache_limit, evict=self._meta_func_cache_evicted
        )
        self._funcsdb: str | None = None
        self._db_batch_size: int = db_batch_size
        self._eviction_enabled: bool = True
        self._loading_from_lmdb: bool = False
        self._lock = threading.RLock()
        self._alive: dict[K, weakref.ref[Function]] = {}

    def __del__(self):
        self._cleanup_lmdb()

    def __getitem__(self, addr: K) -> Function:
        func = self.data.get(addr)
        if func is not None:
            self._touch(addr)
            return func

        # not found in memory
        if not isinstance(addr, self._key_types):
            raise TypeError(f"SpillingFunctionDict only supports {self._key_types} as key type")

        with self._lock:
            func = self._get_uncached(addr)
            if func is not None:
                return func
            return self._getitem_create_new_function(addr)

    def __setitem__(self, key: K, value: Function) -> None:
        with self._lock:
            if key not in self:
                self._list.add(key)
            value.evicted = False
            # The previous editable instance is no longer the function of this address
            self._alive[key] = weakref.ref(value)
            # insert before clearing the spilled flag so that concurrent readers always find the function somewhere
            super().__setitem__(key, value)
            self._spilled_keys.discard(key)
            self._on_function_stored(key)

    def __delitem__(self, key: K) -> None:
        with self._lock:
            self._alive.pop(key, None)
            # Remove from in-memory map if present
            if self.is_cached(key):
                super().__delitem__(key)
            # Remove from spilled set if present; don't remove it from lmdb to save time
            if key in self._spilled_keys:
                self._spilled_keys.discard(key)
            # Remove from LRU order
            if key in self._lru_order:
                del self._lru_order[key]
            # Remove from sorted list
            self._list.remove(key)

    def __setstate__(self, state: dict):
        self._cache_limit = state["cache_limit"]
        self._db_batch_size = state["db_batch_size"]
        self.data = {}
        self._backref = None
        self._key_types = state.get("key_types", int)
        self.rtdb = None  # type: ignore
        self._lru_order = OrderedDict()
        self._spilled_keys = set()
        self._list = SortedList()
        self.irange = self._list.irange

        self._meta_func_cache = SmartLRUCache(maxsize=self._cache_limit, evict=self._meta_func_cache_evicted)
        self._funcsdb = None
        self._eviction_enabled = True
        self._loading_from_lmdb = False
        self._lock = threading.RLock()
        self._alive = {}

        for k, v in state["items"].items():
            # Functions restored from a pickle have no LMDB backing store behind them; mark them dirty so that
            # they will be written out if they are ever evicted again.
            v.mark_dirty()
            v.evicted = False
            self[k] = v

    def __getstate__(self):
        self.load_all_spilled()
        return {
            "cache_limit": self._cache_limit,
            "db_batch_size": self._db_batch_size,
            "key_types": self._key_types,
            "items": dict(self.items()),
        }

    def copy(self) -> SpillingFunctionDict[K]:
        new_dict = SpillingFunctionDict(
            self._backref,
            self.rtdb,
            key_types=self._key_types,
            cache_limit=self._cache_limit,
        )
        # Temporarily disable eviction during copy
        new_dict._eviction_enabled = False
        with self._lock:
            # iterate over in-memory functions and copy them
            for address, function in self.data.items():
                new_function = function.copy()
                new_dict._list.add(address)
                super(SpillingFunctionDict, new_dict).__setitem__(address, new_function)
                new_dict._alive[address] = weakref.ref(new_function)
                new_dict._lru_order[address] = None

            # Copy any remaining spilled addresses and their LMDB data
            if self._spilled_keys and self._funcsdb is not None:
                new_dict._init_lmdb()
                with (
                    self.rtdb.begin_txn(self._funcsdb) as src_txn,
                    self.rtdb.begin_txn(new_dict._funcsdb, write=True) as dst_txn,
                ):
                    for addr in self._spilled_keys:
                        key = str(addr).encode("utf-8")
                        value = src_txn.get(key)
                        if value is not None:
                            dst_txn.put(key, value)
                            new_dict._spilled_keys.add(addr)
                            new_dict._list.add(addr)

        new_dict._eviction_enabled = True
        return new_dict

    def clear(self) -> None:
        """
        Clear all functions from memory and spilled storage.
        """
        with self._lock:
            super().clear()
            self._alive.clear()
            self._lru_order.clear()
            self._spilled_keys.clear()
            self._cleanup_lmdb()

    def __contains__(self, item) -> bool:
        # Check both in-memory and spilled
        return super().__contains__(item) or item in self._spilled_keys

    def __len__(self) -> int:
        # Total count includes both in-memory and spilled functions
        return self.cached_count + len(self._spilled_keys)

    def __iter__(self):
        # Iterate over all function addresses (cached + spilled)
        return self._list.__iter__()

    @overload
    def get(self, key: K, default: None = None, /, meta_only: bool = False, read_only: bool = False) -> Function: ...
    @overload
    def get(self, key: K, default: Function, /, meta_only: bool = False, read_only: bool = False) -> Function: ...  # type: ignore
    @overload
    def get[T](self, key: K, default: T, /, meta_only: bool = False, read_only: bool = False) -> Function | T: ...  # type: ignore

    def get(self, addr, default=_missing, /, meta_only: bool = False, read_only: bool = False):  # type: ignore
        """
        Get a function.

        :param meta_only:   True to get a read-only copy of the function without its graph.
        :param read_only:   True to get a read-only copy of the function.
        """
        func = self.data.get(addr)
        if func is not None:
            self._touch(addr)
        else:
            with self._lock:
                if meta_only and addr in self._spilled_keys and not self.is_cached(addr):
                    func = self._get_spilled_meta(addr)
                    if func is not None:
                        return func
                func = self._get_uncached(addr)

        if func is None:
            if default is _missing:
                raise KeyError(addr)
            return default
        if meta_only or read_only:
            return func.read_only_copy(meta_only=meta_only)
        return func

    def _get_uncached(self, addr: K) -> Function | None:
        """
        Get a function that is not in the cache. The caller must hold the lock.

        :return: The function. None if there is no such function.
        """
        func = self.data.get(addr)
        if func is not None:
            # another thread loaded it while we were waiting for the lock
            self._touch(addr)
            return func
        if addr not in self._spilled_keys:
            return None
        func = self._alive_function(addr)
        if func is not None:
            # An evicted function that is still referenced remains the function of its address
            self._readopt(func)
            return func
        return self._load_from_lmdb(addr)

    def _alive_function(self, addr: K) -> Function | None:
        """
        Get the editable instance of a function if the editable instance is still in memory.
        """
        ref = self._alive.get(addr)
        if ref is None:
            return None
        func = ref()
        if func is None:
            del self._alive[addr]
        return func

    def _get_spilled_meta(self, addr: K) -> Function | None:
        """
        Get the meta-only copy of a function that is not in the cache. The caller must hold the lock.
        """
        func = self._meta_func_cache.get(addr)
        if func is None:
            func = self._load_from_lmdb(addr, meta_only=True)
        return func

    def _readopt(self, func: Function) -> None:
        """
        Put an evicted function that is still referenced back into the cache. The caller must hold the lock.
        """
        addr = func.addr
        if not func.evicted or addr not in self._spilled_keys or self._alive_function(addr) is not func:
            # The function is in the cache, or the function was deleted or replaced
            return
        func.evicted = False
        super().__setitem__(addr, func)
        self._spilled_keys.discard(addr)
        self._on_function_stored(addr)

    def readopt_modified(self, func: Function) -> None:
        """
        Put a function that was modified after its eviction back into the cache, so that the modification is saved
        at its next eviction.
        """
        with self._lock:
            # An eviction may have cleared the dirty flag after the modification
            func._dirty = True
            self._readopt(func)

    def keys(self):
        return SortedKeysView(self)

    def items(self):
        return SortedItemsView(self)

    def values(self):
        return SortedValuesView(self)

    @staticmethod
    def _meta_func_cache_evicted(addr: K, func: Function) -> None:  # pylint: disable=unused-argument
        """
        Callback when a meta-only function is evicted from the meta function cache.
        """
        func.evicted = True

    #
    # Properties
    #

    @property
    def cached_keys(self) -> Generator[K]:
        yield from self._list

    @property
    def cache_limit(self) -> int:
        """
        Get the maximum number of functions to keep in memory.
        """
        return self._cache_limit

    @cache_limit.setter
    def cache_limit(self, value: int) -> None:
        """
        Set the maximum number of functions to keep in memory.
        """
        self._cache_limit = value
        if self.cached_count > value:
            self._evict_lru()

    @property
    def cached_count(self) -> int:
        """Return the number of functions currently in memory."""
        return len(self.data)

    @property
    def spilled_count(self) -> int:
        """Return the number of functions currently spilled to LMDB."""
        return len(self._spilled_keys)

    @property
    def total_count(self) -> int:
        """Return the total number of functions (in memory + spilled)."""
        return super().__len__() + len(self._spilled_keys)

    def is_cached(self, addr: K) -> bool:
        return super().__contains__(addr)

    #
    # LRU Cache Management
    #

    def _touch(self, addr: K) -> None:
        """
        Update the LRU order for a function (move to end = most recently used).
        """
        try:
            self._lru_order.move_to_end(addr)
        except KeyError:
            # not tracked, or popped by a concurrent eviction; (re-)insert as most recently used
            self._lru_order[addr] = None
        if addr in self._meta_func_cache:
            del self._meta_func_cache[addr]

    def _on_function_stored(self, addr: K) -> None:
        self._touch(addr)

        # Check if we need to evict (but not during loading)
        if self._eviction_enabled and self._cache_limit is not None and self.cached_count > self._cache_limit:
            self._evict_lru()

    def _evict_lru(self) -> bool:
        """
        Evict functions until we're back under the cache limit.

        :return: True if at least one function was successfully evicted, False otherwise.
        """
        with self._lock:
            evicted_any = False
            while self.cached_count > self._cache_limit:
                # We evict in batches and keep the most recently used half of the cache
                n = min(self._db_batch_size, max(1, self.cached_count // 2))
                if self._evict_n(n) == 0:
                    break
                evicted_any = True
            return evicted_any

    def _evict_n(self, n: int) -> int:
        """
        Evict n least recently used functions to LMDB. The caller must hold the lock.

        :return: The number of functions that were successfully evicted.
        """
        if self.rtdb is None:
            # without a RuntimeDb we cannot persist evicted functions; evicting anyway would silently lose
            # data (this happens e.g. while unpickling, before an rtdb is re-attached via set_kb()).
            return 0
        if not self._lru_order:
            return 0

        records: list[tuple[bytes, bytes]] = []
        evicting = []
        saving = []
        error: Exception | None = None
        # pop from the LRU front instead of iterating: no snapshot of _lru_order is needed, and a concurrent reader
        # that touches the LRU in the meantime cannot invalidate an iterator we no longer hold
        while len(evicting) < n:
            try:
                lru_addr, _ = self._lru_order.popitem(last=False)
            except KeyError:
                break  # emptied concurrently
            func = self.data.get(lru_addr)
            if func is None:
                # stale LRU entry: the function is not in memory
                continue
            # We must set `evicted` before we serialize the function. A modification that the serialization misses then
            # puts the function back into the cache.
            func.evicted = True
            if func.dirty:
                func._dirty = False
                try:
                    record = func.serialize_to_cmessage().SerializeToString()
                except Exception as ex:  # pylint:disable=broad-exception-caught
                    # The function stays in the cache
                    func._dirty = True
                    func.evicted = False
                    self._lru_order[lru_addr] = None
                    if isinstance(ex, RuntimeError):
                        # Another thread is modifying the function
                        continue
                    # We raise the exception after we evict the functions before this function
                    error = ex
                    break
                records.append((str(lru_addr).encode("utf-8"), record))
                saving.append(func)
            evicting.append(lru_addr)

        # persist first, then drop from memory: a concurrent reader always finds a function either cached or
        # (spilled and present in LMDB), never in between
        if records:
            try:
                self._save_to_lmdb(records)
            except BaseException:
                # No function was saved, so all functions stay in the cache
                for func in saving:
                    func._dirty = True
                for lru_addr in reversed(evicting):
                    func = self.data.get(lru_addr)
                    if func is not None:
                        func.evicted = False
                        self._lru_order[lru_addr] = None
                        self._lru_order.move_to_end(lru_addr, last=False)
                raise
        # We must drop our references so that they do not keep a function alive
        func = None
        saving.clear()
        for lru_addr in evicting:
            self._spilled_keys.add(lru_addr)
            # The function is freed here if nothing else refers to the function
            self.data.pop(lru_addr, None)
            # We remove the weak reference if the function was freed
            self._alive_function(lru_addr)

        if error is not None:
            raise error
        return len(evicting)

    #
    # LMDB Management
    #

    def _init_lmdb(self) -> None:
        """
        Lazily initialize the LMDB database for spilling functions.
        """
        if self._funcsdb is None:
            self._funcsdb = self.rtdb.open_db("functions")
        l.debug("Initialized LRU cache LMDB.")

    def _cleanup_lmdb(self):
        """
        Clean up LMDB resources.
        """
        if self._funcsdb is not None:
            self.rtdb.drop_db(self._funcsdb)
            self._funcsdb = None

    def _save_to_lmdb(self, records: list[tuple[bytes, bytes]]) -> None:
        """
        Save the serialized records of multiple functions to LMDB.

        :param records: A list of tuples of keys and serialized functions.
        """
        self._init_lmdb()
        assert self._funcsdb is not None

        while True:
            try:
                with self.rtdb.begin_txn(self._funcsdb, write=True) as txn:
                    for key, value in records:
                        txn.put(key, value)
                break
            except lmdb.MapFullError:
                # Increase map size and retry
                if not self.rtdb.increase_lmdb_map_size():
                    raise

    def _delete_from_lmdb(self, addr: K) -> None:
        """
        Delete a function from LMDB.
        """
        if self._funcsdb is None:
            return

        key = str(addr).encode("utf-8")

        with self.rtdb.begin_txn(self._funcsdb, write=True) as txn:
            txn.delete(key)

    def _load_from_lmdb(self, addr: K, meta_only: bool = False) -> Function | None:
        """
        Load a function from LMDB and bring it back into memory.
        """
        if self._funcsdb is None:
            return None

        with self._lock:
            return self._load_from_lmdb_core(addr, meta_only=meta_only)

    def _load_from_lmdb_core(self, addr: K, meta_only: bool = False) -> Function | None:
        if self._loading_from_lmdb:
            raise RuntimeError("Recursive loading from LMDB detected. This is a bug.")

        if not meta_only and self.is_cached(addr):
            # another thread loaded it while we were waiting for the lock
            func = self.data.get(addr)
            if func is not None:
                self._touch(addr)
                return func

        self._loading_from_lmdb = True

        try:
            key = str(addr).encode("utf-8")

            with self.rtdb.begin_txn(self._funcsdb) as txn:
                value = txn.get(key)
                if value is not None:
                    # The buffer is only valid inside the transaction
                    value = bytes(value)
            if value is None:
                return None

            cmsg = function_pb2.Function()  # type: ignore  # pylint:disable=no-member
            cmsg.ParseFromString(value)

            # We must reconstruct the function after the transaction is closed
            func = Function.parse_from_cmessage(
                cmsg,
                function_manager=self._backref,
                project=self._backref.kb.project,
                meta_only=meta_only,
            )

            if meta_only:
                self._meta_func_cache[addr] = func
            else:
                self._alive[addr] = weakref.ref(func)
                # insert before clearing the spilled flag so that concurrent readers always find the function somewhere
                super().__setitem__(addr, func)
                self._spilled_keys.discard(addr)
                self._on_function_stored(addr)

            # l.debug("Loaded function %s from LMDB", hex(addr) if isinstance(addr, int) else addr)
            return func
        finally:
            self._loading_from_lmdb = False

            # After loading is complete (and we're back to not loading), evict if needed
            if self._eviction_enabled and self._cache_limit is not None and self.cached_count > self._cache_limit:
                self._evict_lru()

    def bulk_import_serialized(self, items: list[tuple[K, bytes]]) -> None:
        """
        Bulk-import already-serialized functions directly into the LMDB backing store and register them as spilled,
        without deserializing them. The serialized bytes must be serialized function_pb2.Function messages, i.e., the
        exact format that _save_to_lmdb() writes.

        Imported functions are deserialized lazily upon first access, through the regular _load_from_lmdb() path.

        :param items:   A list of (address, serialized function bytes) tuples.
        """

        if not items:
            return

        self._init_lmdb()
        assert self._funcsdb is not None

        with self._lock:
            while True:
                try:
                    with self.rtdb.begin_txn(self._funcsdb, write=True) as txn:
                        for addr, blob in items:
                            txn.put(str(addr).encode("utf-8"), blob)
                    break
                except lmdb.MapFullError:
                    # Increase map size and retry
                    if not self.rtdb.increase_lmdb_map_size():
                        raise

            for addr, _ in items:
                if addr not in self:
                    self._list.add(addr)
                self._spilled_keys.add(addr)
                # drop the stale in-memory copy; LMDB now holds the authoritative data
                self._alive.pop(addr, None)
                if self.is_cached(addr):
                    self._lru_order.pop(addr, None)
                    self.data.pop(addr, None)
                if addr in self._meta_func_cache:
                    del self._meta_func_cache[addr]

    def export_serialized(self) -> list[tuple[K, bytes, bool]]:
        """
        Export all functions as serialized bytes, e.g., for dumping into an angr database.

        Functions whose LMDB records are guaranteed to be current are copied directly from the LMDB backing store
        (in a single read transaction) without being deserialized and re-serialized. This applies to all spilled
        functions and to cached functions that are clean: a Function instance is only ever clean if it was
        deserialized from serialized bytes and has not been modified since (eviction relies on the same invariant
        to skip writing clean functions back to LMDB). Dirty functions, and functions whose LMDB record is missing,
        are serialized from their in-memory objects through the regular path.

        :return: A list of (address, serialized function bytes, copied_from_lmdb) tuples, ordered by address.
        """

        # determine which functions may be copied directly from LMDB
        copy_addrs = []
        for addr in self._list:
            func = self.data.get(addr)
            if func is None or not func.dirty:
                copy_addrs.append(addr)

        copied: dict[K, bytes] = {}
        if copy_addrs and self.rtdb is not None and self._funcsdb is not None:
            with self._lock, self.rtdb.begin_txn(self._funcsdb) as txn:
                for addr in copy_addrs:
                    value = txn.get(str(addr).encode("utf-8"))
                    if value is not None:
                        copied[addr] = value

        result: list[tuple[K, bytes, bool]] = []
        for addr in self._list:
            blob = copied.get(addr)
            if blob is not None:
                result.append((addr, blob, True))
            else:
                func = self.data.get(addr)
                if func is None:
                    # the function is spilled but its LMDB record is missing; fall back to the regular access path
                    func = self.get(addr)
                result.append((addr, func.serialize(), False))
        return result

    def load_all_spilled(self) -> None:
        """
        Load all spilled functions back into memory (disables eviction temporarily).
        """
        if not self._spilled_keys:
            return

        # Temporarily disable eviction
        old_eviction_state = self._eviction_enabled
        self._eviction_enabled = False

        try:
            with self._lock:
                # Make a copy of spilled_addrs since loading modifies it
                for addr in list(self._spilled_keys):
                    self._get_uncached(addr)
        finally:
            self._eviction_enabled = old_eviction_state

    def evict_all_cached(self) -> None:
        """
        Evict all cached functions to LMDB.
        """
        with self._lock:
            if self.cached_count != 0:
                self._evict_n(self.cached_count)


class FunctionManager[K: (int, SootMethodDescriptor)](KnowledgeBasePlugin, collections.abc.Mapping[K, Function]):
    """
    When cache_limit is set, the FunctionManager uses a SpillingFunctionDict
    that implements an LRU cache keeping only the most recently accessed N functions
    in memory, spilling others to an LMDB database on disk. This allows working with
    binaries that have more functions than can fit in memory.

    :param cache_limit: Maximum number of functions to keep in memory. None means unlimited (no eviction). Default is
                        None.
    """

    def __init__(self, kb: KnowledgeBase, cache_limit: int | None = None):
        super().__init__(kb=kb)
        self.function_address_types = self._kb.project.arch.function_address_types
        self.address_types = self._kb.project.arch.address_types

        if cache_limit is None and USE_SPILLING_FUNCTION_DICT:
            cache_limit = self.get_default_cache_limit()

        # Use SpillingFunctionDict when caching is enabled, otherwise plain FunctionDict
        if cache_limit is not None:
            self._function_map: FunctionDict[K] | SpillingFunctionDict[K] = SpillingFunctionDict(
                self, kb.rtdb, key_types=self.function_address_types, cache_limit=cache_limit
            )
        else:
            self._function_map = FunctionDict(self, key_types=self.function_address_types)

        self.function_addrs_set: set = set()
        self.callgraph: networkx.MultiDiGraph[int] = networkx.MultiDiGraph()

        # Registers used for passing arguments around
        self._arg_registers = kb.project.arch.argument_registers

        self._init_caches()

    def _init_caches(self) -> None:
        # local PLT dictionary cache
        self._rplt_cache_ranges: list[tuple[int, int]] | None = None
        self._rplt_cache: set[int] | None = None
        # local binary name cache: min_addr -> (max_addr, binary_name)
        self._binname_cache: SortedDict[int, tuple[int, str | None]] | None = None

        # non-returning functions cache
        self._non_returning_func_addrs: set[K] = set()
        self._unknown_returning_func_addrs: set[K] = set()
        # function number of blocks cache
        self._func_block_counts: dict[K, int] = {}
        # function name to address cache
        self._func_name_to_addrs: defaultdict[str, set[K]] = defaultdict(set)
        # function address to current name cache
        self._func_names: dict[K, str] = {}
        # function signature-source cache (function address to Function.from_signature)
        self._func_from_signature: dict[K, str | None] = {}
        # historical function name cache
        self._old_func_name_to_addrs: defaultdict[str, set[K]] = defaultdict(set)
        # key function addresses cache
        self._key_func_addrs: defaultdict[str, set[K]] = defaultdict(set)

    def __setstate__(self, state):
        self.function_address_types = state["function_address_types"]
        self.address_types = state["address_types"]
        self._function_map = state["_function_map"]
        self.callgraph = state["callgraph"]

        # Reinitialize cache state
        self._rplt_cache_ranges = None
        self._rplt_cache = None
        self._binname_cache = None
        self._non_returning_func_addrs = set()
        self._unknown_returning_func_addrs = set()
        self._func_block_counts = {}
        self._func_name_to_addrs = defaultdict(set)
        self._func_names = {}
        self._func_from_signature = {}
        self._old_func_name_to_addrs = defaultdict(set)
        self._key_func_addrs = defaultdict(set)
        self.function_addrs_set = set()

        self._function_map._backref = weakref.proxy(self)
        for func in self._function_map.values():
            func._function_manager = self
            if func.returning is None:
                self._unknown_returning_func_addrs.add(func.addr)
            elif func.returning is False:
                self._non_returning_func_addrs.add(func.addr)
            self._func_block_counts[func.addr] = len(func.block_addrs_set)
            self._func_name_to_addrs[func.name].add(func.addr)
            self._func_names[func.addr] = func.name
            self._func_from_signature[func.addr] = func.from_signature
            for old_name in func.previous_names:
                self._old_func_name_to_addrs[old_name].add(func.addr)
            self.index_key_func_addrs(func)
            self.function_addrs_set.add(func.addr)

    def set_kb(self, kb: KnowledgeBase):
        super().set_kb(kb)
        # If the unpickled function_map is a SpillingFunctionDict, set rtdb properly
        if isinstance(self._function_map, SpillingFunctionDict):
            self._function_map.rtdb = kb.rtdb

    def __getstate__(self):
        return {
            "function_address_types": self.function_address_types,
            "address_types": self.address_types,
            "_function_map": self._function_map,
            "callgraph": self.callgraph,
        }

    def copy(self):
        cache_limit = None
        if isinstance(self._function_map, SpillingFunctionDict):
            cache_limit = self._function_map.cache_limit

        fm = FunctionManager(self._kb, cache_limit=cache_limit)
        for k, v in self._function_map.items():
            # Note that we use shallow copy of Function instances and do not update Function._function_manager to point
            # to fm.
            fm._function_map[k] = v
        fm._function_map._backref = weakref.proxy(fm)
        fm.callgraph = networkx.MultiDiGraph(self.callgraph)
        fm._arg_registers = self._arg_registers.copy()
        fm.function_addrs_set = self.function_addrs_set.copy()

        # cache
        fm._non_returning_func_addrs = self._non_returning_func_addrs.copy()
        fm._unknown_returning_func_addrs = self._unknown_returning_func_addrs.copy()
        fm._func_block_counts = self._func_block_counts.copy()
        fm._func_name_to_addrs = defaultdict(set, {k: v.copy() for k, v in self._func_name_to_addrs.items()})
        fm._func_names = self._func_names.copy()
        fm._func_from_signature = self._func_from_signature.copy()
        fm._old_func_name_to_addrs = defaultdict(set, {k: v.copy() for k, v in self._old_func_name_to_addrs.items()})
        fm._key_func_addrs = defaultdict(set, {k: v.copy() for k, v in self._key_func_addrs.items()})

        return fm

    def clear(self):
        if isinstance(self._function_map, SpillingFunctionDict):
            cache_limit = self._function_map.cache_limit
            self._function_map.clear()
            self._function_map = SpillingFunctionDict(
                self, self._kb.rtdb, key_types=self.function_address_types, cache_limit=cache_limit
            )
        else:
            self._function_map = FunctionDict(self, key_types=self.function_address_types)

        self.callgraph = networkx.MultiDiGraph()
        self.function_addrs_set = set()
        # cache
        self._rplt_cache = None
        self._rplt_cache_ranges = None
        self._binname_cache = None
        self._non_returning_func_addrs = set()
        self._unknown_returning_func_addrs = set()
        self._func_block_counts = {}
        self._func_name_to_addrs = defaultdict(set)
        self._func_names = {}
        self._func_from_signature = {}
        self._old_func_name_to_addrs = defaultdict(set)
        self._key_func_addrs = defaultdict(set)

    @property
    def function_map(self) -> FunctionDict[K] | SpillingFunctionDict[K]:
        """The underlying mapping from function addresses to Function instances."""
        return self._function_map

    @property
    def arg_registers(self):
        """Offsets of the registers that the architecture uses for passing arguments."""
        return self._arg_registers

    def get_default_cache_limit(self, max_limit: int = 5000) -> int | None:
        """
        Get the default function cache limit based on the size of the binary.

        :return: The default cache limit; None means unlimited.
        """
        if self._kb is None or self._kb.project is None:
            return max_limit
        project = self._kb.project
        return project.get_function_cache_limit()

    def _generate_callmap_sif(self, filepath):
        """
        Generate a sif file from the call map.

        :param filepath:    Path of the sif file
        :return:            None
        """
        with open(filepath, "w", encoding="utf-8") as f:
            f.writelines(f"{src:#x}\tDirectEdge\t{dst:#x}\n" for src, dst in self.callgraph.edges())

    def _addr_in_plt_cached_ranges(self, addr: int) -> bool:
        if self._rplt_cache_ranges is None:
            return False
        pos = bisect.bisect_left(self._rplt_cache_ranges, addr, key=lambda x: x[0])
        return pos > 0 and self._rplt_cache_ranges[pos - 1][0] <= addr < self._rplt_cache_ranges[pos - 1][1]

    def is_plt_cached(self, addr: int) -> bool:
        # check if the addr is in the cache range
        if not self._addr_in_plt_cached_ranges(addr):
            # find the object containing this addr
            obj = self._kb.project.loader.find_object_containing(addr, membership_check=False)
            if obj is None:
                return False
            if self._rplt_cache_ranges is None:
                self._rplt_cache_ranges = []
            obj_range = obj.min_addr, obj.max_addr
            idx = bisect.bisect_left(self._rplt_cache_ranges, obj_range)
            if not (idx < len(self._rplt_cache_ranges) and self._rplt_cache_ranges[idx] == obj_range):
                self._rplt_cache_ranges.insert(idx, obj_range)
            if isinstance(obj, (cle.MetaELF, cle.MachO)):
                if self._rplt_cache is None:
                    self._rplt_cache = set()
                self._rplt_cache |= set(obj.reverse_plt)

        return addr in self._rplt_cache if self._rplt_cache is not None else False

    def _binname_cache_get_addr_base(self, addr: int) -> int | None:
        if self._binname_cache is None:
            return None
        try:
            base_addr = next(self._binname_cache.irange(maximum=addr, reverse=True))
        except StopIteration:
            return None
        return base_addr if base_addr <= addr < self._binname_cache[base_addr][0] else None

    def get_binary_name_cached(self, addr: int) -> str | None:
        base_addr = self._binname_cache_get_addr_base(addr)
        if base_addr is None:
            # not cached; cache it first
            obj = self._kb.project.loader.find_object_containing(addr, membership_check=False)
            if obj is None:
                return None
            if self._binname_cache is None:
                self._binname_cache = SortedDict()
            binary_basename = os.path.basename(obj.binary) if obj.binary else None
            self._binname_cache[obj.min_addr] = obj.max_addr, binary_basename
            base_addr = obj.min_addr
        return self._binname_cache[base_addr][1] if self._binname_cache is not None else None

    def function_name_changed(self, addr: K, old_name: str | None, new_name: str) -> None:
        """
        Notify the FunctionManager that a function's name has changed.

        :param addr:        Address of the function.
        :param old_name:    Old name of the function, or None if there is no old name.
        :param new_name:    New name of the function.
        """
        if old_name is not None:
            if old_name in self._func_name_to_addrs:
                self._func_name_to_addrs[old_name].discard(addr)
                if not self._func_name_to_addrs[old_name]:
                    del self._func_name_to_addrs[old_name]
            self._old_func_name_to_addrs[old_name].add(addr)
        self._func_name_to_addrs[new_name].add(addr)
        self._func_names[addr] = new_name

    def _node_from_spec(self, spec: tuple) -> CodeNode:
        """
        The CodeNode of a (kind, addr, size, thumb) node spec, which is what CFGFast's recovery helpers pass.
        """
        kind, addr, size, thumb = spec
        project = self._kb.project
        if kind == NodeKind.BLOCK:
            return BlockNode(addr, size, thumb=thumb)
        if kind == NodeKind.FUNC:
            return FuncNode(addr)
        if kind == NodeKind.HOOK:
            return HookNode(addr, size, project.hooked_by(addr), thumb=thumb)
        return SyscallNode(addr, size, project.simos.syscall_from_addr(addr), thumb=thumb)

    def add_node(self, function_addr, node, syscall=None, size=None):
        if type(node) is tuple:  # pylint:disable=unidiomatic-typecheck
            node = self._node_from_spec(node)
        elif isinstance(node, self.address_types):
            node = self._kb.project.factory.snippet(node, size=size)
        dst_func = self._function_map[function_addr]
        if syscall in (True, False):
            dst_func.is_syscall = syscall
        dst_func.register_node(True, node)

    def add_call_to(
        self,
        function_addr,
        from_node,
        to_addr,
        retn_node=None,
        syscall: bool = False,
        stmt_idx=None,
        ins_addr=None,
        return_to_outside: bool = False,
    ):
        """
        Add a call to a function.

        :param int function_addr:   Address of the current function where this call happens.
        :param from_node:           The source node.
        :param to_addr:             Address of the target function, or None if unknown.
        :param retn_node:           The node where the target function will return to if it returns.
        :param bool syscall:        If this is a call to a syscall or not.
        :param int stmt_idx:        ID of the statement where this call happens.
        :param int ins_addr:        Address of the instruction where this call happens.
        :param return_to_outside:  True if the return of the call is considered going to outside of the current
                                        function.
        :return:                    None
        """

        if type(from_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            from_node = self._node_from_spec(from_node)
        elif isinstance(from_node, self.address_types):
            from_node = self._kb.project.factory.snippet(from_node)
        if type(retn_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            retn_node = self._node_from_spec(retn_node)
        elif isinstance(retn_node, self.address_types):
            retn_node = self._kb.project.factory.snippet(retn_node)
        if to_addr is not None:
            # load or create the callee before fetching the caller: loading it may evict the caller, and a caller
            # fetched earlier would then be mutated after it was written out
            self.function(addr=to_addr, create=True, syscall=syscall)
        func = self._function_map[function_addr]
        func.add_call_site(from_node.addr, to_addr, retn_node.addr if retn_node is not None else None)

        if to_addr is not None:
            dest_func_node = FuncNode(to_addr)
            func.call_to(
                from_node,
                dest_func_node,
                retn_node,
                stmt_idx=stmt_idx,
                ins_addr=ins_addr,
                return_to_outside=return_to_outside,
                syscall=syscall,
            )

        if return_to_outside:
            func.add_retout_site(from_node)

        # is there any existing edge on the callgraph?
        edge_data = {"type": "call"}
        if to_addr is not None and (
            function_addr not in self.callgraph
            or to_addr not in self.callgraph[function_addr]
            or edge_data not in self.callgraph[function_addr][to_addr].values()
        ):
            self.callgraph.add_edge(function_addr, to_addr, **edge_data)

    def add_fakeret_to(
        self, function_addr, from_node, to_node, confirmed=None, syscall=None, to_outside=False, to_function_addr=None
    ):
        if type(from_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            from_node = self._node_from_spec(from_node)
        elif isinstance(from_node, self.address_types):
            from_node = self._kb.project.factory.snippet(from_node)
        if type(to_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            to_node = self._node_from_spec(to_node)
        elif isinstance(to_node, self.address_types):
            to_node = self._kb.project.factory.snippet(to_node)
        src_func = self._function_map[function_addr]

        if syscall in (True, False):
            src_func.is_syscall = syscall

        src_func.fakeret_to(from_node, to_node, confirmed=confirmed, to_outside=to_outside)

        if to_outside and to_function_addr is not None:
            # mark it on the callgraph
            edge_data = {"type": "fakeret"}
            if (
                function_addr not in self.callgraph
                or to_function_addr not in self.callgraph[function_addr]
                or edge_data not in self.callgraph[function_addr][to_function_addr].values()
            ):
                self.callgraph.add_edge(function_addr, to_function_addr, **edge_data)

    def _remove_fakeret(self, function_addr, from_node, to_node):
        if type(from_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            from_node = self._node_from_spec(from_node)
        elif type(from_node) is int:  # pylint: disable=unidiomatic-typecheck
            from_node = self._kb.project.factory.snippet(from_node)
        if type(to_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            to_node = self._node_from_spec(to_node)
        elif type(to_node) is int:  # pylint: disable=unidiomatic-typecheck
            to_node = self._kb.project.factory.snippet(to_node)
        self._function_map[function_addr].remove_fakeret(from_node, to_node)

    def add_return_from(self, function_addr, from_node, to_node=None):  # pylint:disable=unused-argument
        if type(from_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            from_node = self._node_from_spec(from_node)
        elif isinstance(from_node, self.address_types):  # pylint: disable=unidiomatic-typecheck
            from_node = self._kb.project.factory.snippet(from_node)
        self._function_map[function_addr].add_return_site(from_node)

    def add_transition_to(self, function_addr, from_node, to_node, ins_addr=None, stmt_idx=None, is_exception=False):
        if type(from_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            from_node = self._node_from_spec(from_node)
        elif isinstance(from_node, self.address_types):  # pylint: disable=unidiomatic-typecheck
            from_node = self._kb.project.factory.snippet(from_node)
        if type(to_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            to_node = self._node_from_spec(to_node)
        elif isinstance(to_node, self.address_types):  # pylint: disable=unidiomatic-typecheck
            to_node = self._kb.project.factory.snippet(to_node)
        self._function_map[function_addr].transit_to(
            from_node, to_node, ins_addr=ins_addr, stmt_idx=stmt_idx, is_exception=is_exception
        )

    def add_outside_transition_to(
        self, function_addr, from_node, to_node, to_function_addr=None, ins_addr=None, stmt_idx=None, is_exception=False
    ):
        if type(from_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            from_node = self._node_from_spec(from_node)
        elif type(from_node) is int:  # pylint: disable=unidiomatic-typecheck
            from_node = self._kb.project.factory.snippet(from_node)
        if type(to_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            to_node = self._node_from_spec(to_node)
        elif type(to_node) is int:  # pylint: disable=unidiomatic-typecheck
            try:
                to_node = self._kb.project.factory.snippet(to_node)
            except SimEngineError:
                # we cannot get the snippet, but we should at least tell the function that it's going to jump out here
                self._function_map[function_addr].add_jumpout_site(from_node)
                return
        self._function_map[function_addr].transit_to(
            from_node,
            to_node,
            outside=True,
            ins_addr=ins_addr,
            stmt_idx=stmt_idx,
            is_exception=is_exception,
        )

        if to_function_addr is not None:
            # mark it on the callgraph
            edge_data = {"type": "transition" if not is_exception else "exception"}
            if (
                function_addr not in self.callgraph
                or to_function_addr not in self.callgraph[function_addr]
                or edge_data not in self.callgraph[function_addr][to_function_addr].values()
            ):
                self.callgraph.add_edge(function_addr, to_function_addr, **edge_data)

    def add_return_from_call(self, function_addr, src_function_addr, to_node, to_outside=False):
        # Note that you will never return to a syscall

        if type(to_node) is tuple:  # pylint:disable=unidiomatic-typecheck
            to_node = self._node_from_spec(to_node)
        elif type(to_node) is int:  # pylint: disable=unidiomatic-typecheck
            to_node = self._kb.project.factory.snippet(to_node)
        func = self._function_map[function_addr]
        src_funcnode = FuncNode(src_function_addr)
        func.return_from_call(src_funcnode, to_node, to_outside=to_outside)

    #
    # Dict methods
    #

    def __contains__(self, item):
        if type(item) is int:
            # Delegate to _function_map (SpillingFunctionDict handles spilled addrs)
            return item in self._function_map

        try:
            _ = self[item]
            return True
        except (KeyError, TypeError):
            return False

    def __getitem__(self, k) -> Function:
        if isinstance(k, self.function_address_types):
            f = self.function(addr=k)
        elif type(k) is str:
            f = self.function(name=k) or self.function(name=k, check_previous_names=True)
        else:
            raise ValueError(f"FunctionManager.__getitem__ does not support keys of type {type(k)}")

        if f is None:
            raise KeyError(k)

        return f

    def __setitem__(self, k, v):
        if isinstance(k, self.function_address_types):
            self._function_map[k] = v
            self._function_added(v)
        else:
            raise TypeError("FunctionManager.__setitem__ keys must be an int")

    def __delitem__(self, k):
        if isinstance(k, self.function_address_types):
            func_meta = self._function_map.get(k, None, meta_only=True)
            if k in self._function_map:
                del self._function_map[k]
            if k in self.callgraph:
                self.callgraph.remove_node(k)
            self.function_addrs_set.discard(k)
            self._non_returning_func_addrs.discard(k)
            self._unknown_returning_func_addrs.discard(k)
            self._func_block_counts.pop(k, None)
            self._func_name_to_addrs.pop(k, None)
            self._func_names.pop(k, None)
            self._func_from_signature.pop(k, None)
            for addrs in self._key_func_addrs.values():
                addrs.discard(k)
            if func_meta is not None:
                for old_name in func_meta.previous_names:
                    self._old_func_name_to_addrs.get(old_name, set()).discard(k)
        else:
            raise TypeError(
                f"FunctionManager.__delitem__ only accepts the following address types: {self.function_address_types}"
            )

    def __len__(self):
        # Delegate to _function_map (SpillingFunctionDict includes spilled count)
        return len(self._function_map)

    def __iter__(self):
        # Delegate to _function_map (SpillingFunctionDict handles spilled addrs)
        yield from self._function_map

    def items(self, /, meta_only: bool = False, read_only: bool = False) -> Generator[tuple[K, Function]]:  # type: ignore
        """
        Iterate over the addresses and the functions. A function that is removed during the iteration is skipped.

        :param meta_only:   True to get read-only copies of the functions without their graphs.
        :param read_only:   True to get read-only copies of the functions.
        """
        for addr in list(self._function_map):
            func = self._function_map.get(addr, None, meta_only=meta_only, read_only=read_only)
            if func is not None:
                yield addr, func

    def values(self, /, meta_only: bool = False, read_only: bool = False) -> Generator[Function]:  # type: ignore
        """
        Iterate over the functions. A function that is removed during the iteration is skipped.

        :param meta_only:   True to get read-only copies of the functions without their graphs.
        :param read_only:   True to get read-only copies of the functions.
        """
        for addr in list(self._function_map):
            func = self._function_map.get(addr, None, meta_only=meta_only, read_only=read_only)
            if func is not None:
                yield func

    def get_by_addr(self, addr, meta_only: bool = False, read_only: bool = False) -> Function:
        """
        Get the function at an address.

        :param meta_only:   True to get a read-only copy of the function without its graph.
        :param read_only:   True to get a read-only copy of the function.
        """
        return self._function_map.get(addr, meta_only=meta_only, read_only=read_only)

    def _readopt_function(self, func: Function) -> None:
        """
        Put a function that was modified after its eviction back into the cache.
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            self._function_map.readopt_modified(func)

    def get_by_name(self, name: str, check_previous_names: bool = False) -> Generator[Function]:
        if not check_previous_names:
            addrs = self._func_name_to_addrs.get(name, set())
            if all(isinstance(a, int) for a in addrs):
                addrs = sorted(addrs)
            for addr in addrs:
                yield self._function_map.get(addr)
        else:
            addrs = self._old_func_name_to_addrs.get(name, set()) | self._func_name_to_addrs.get(name, set())
            if all(isinstance(a, int) for a in addrs):
                addrs = sorted(addrs)
            for addr in addrs:
                yield self._function_map.get(addr)

    def get_addrs_by_name(self, name: str, check_previous_names: bool = False) -> set[int]:
        if not check_previous_names:
            return self._func_name_to_addrs.get(name, set()).copy()
        return self._old_func_name_to_addrs.get(name, set()) | self._func_name_to_addrs.get(name, set())

    def _function_added(self, func: Function):
        """
        A callback method for adding a new function instance to the manager.

        :param func:   The Function instance being added.
        :return:       None
        """

        # Add the function address to the set of function addresses
        self.function_addrs_set.add(func.addr)

        # update the non-returning cache
        self.set_function_returning(func.addr, func.returning)

        # update the function block count cache
        self.set_func_block_count(func.addr, len(func.block_addrs_set))

        # update the signature-source cache
        self._func_from_signature[func.addr] = func.from_signature

        # update key function address cache
        self.index_key_func_addrs(func)

        # make sure all functions exist in the call graph
        self.callgraph.add_node(func.addr)

        # trigger function_name_changed to update function name caches
        self.function_name_changed(func.addr, None, func.name)

    def contains_addr(self, addr):
        """
        Decide if an address is handled by the function manager.

        Note: this function is non-conformant with python programming idioms, but its needed for performance reasons.

        :param int addr: Address of the function.
        """
        return addr in self._function_map

    def function_addr_containing(self, addr: int) -> int | None:
        """
        Find the address of the function that contains an address. This method does not load any function.

        A function contains an address if one of its blocks covers the address.
        A block with bytes covers the addresses in `[start, start + size)`.
        A block without bytes covers its own address only. The blocks of hooked functions, syscalls and extern
        functions do not have bytes, so only their start addresses resolve to these functions. An undecodable block
        inside an ordinary function does not have bytes either, and its address resolves to the function that owns it.
        On ARM, the bytes of a Thumb block start at the block address without the Thumb bit, and a Thumb block address
        resolves with or without the Thumb bit.

        When the blocks of several functions cover the address, we prefer a block that starts at the address, and then
        the block with the lowest start address. Blocks only overlap in CFGs that are not normalized.

        We read the block owners from the most accurate CFG model in the knowledge base. If the knowledge base does not
        have any CFG node, we scan the blocks of all functions instead, which loads every function.
        Functions that are edited by hand after CFG recovery are not reflected until the CFG is updated.
        During CFG recovery, the result is provisional and may change until the recovery finishes.

        This method does not raise exceptions for negative addresses, addresses beyond 64 bits, or non-integers.

        :param addr:    The address to look up.
        :return:        The address of the function, or None if no function contains the address.
        """

        if not isinstance(addr, int):
            return None
        model = self._kb.cfgs.get_most_accurate()
        if model is None or len(model.graph) == 0:
            return self._scan_function_addr_containing(addr)

        node = None
        if model.is_arm and not addr & 1:
            # the address of a Thumb block that starts at an even address has the Thumb bit
            node = model.get_any_node(addr, force_fastpath=True) or model.get_any_node(addr + 1, force_fastpath=True)
        if node is None:
            # get_any_node only returns a block without bytes when the block is at the address
            node = model.get_any_node(addr, anyaddr=True)
        if node is None:
            return None
        func_addr = node.function_address
        # the CFG node of a removed function keeps the address of the removed function
        if func_addr is None or not self.contains_addr(func_addr):
            return None
        return func_addr

    def function_containing(self, addr: int, meta_only: bool = False, read_only: bool = False) -> Function | None:
        """
        Find the function that contains an address. See `function_addr_containing` for the definition of containment.

        :param addr:        The address to look up.
        :param meta_only:   True to get a read-only copy of the function without its graph.
        :param read_only:   True to get a read-only copy of the function.
        :return:            The function, or None if no function contains the address.
        """

        func_addr = self.function_addr_containing(addr)
        if func_addr is None:
            return None
        return self._function_map.get(func_addr, meta_only=meta_only, read_only=read_only)

    def _scan_function_addr_containing(self, addr: int) -> int | None:
        """
        Find the address of the function that contains an address by scanning the blocks of all functions.
        """

        is_arm = is_arm_arch(self._kb.project.arch)
        best: tuple[bool, int, int] | None = None
        for func_addr in self._function_map:
            if not isinstance(func_addr, int):
                continue
            func = self._function_map.get(func_addr)
            for block_addr in func.block_addrs:
                start = block_addr & ~1 if is_arm else block_addr
                starts_at_addr = addr in (block_addr, start)
                if not starts_at_addr:
                    size = func.get_block_size(block_addr)
                    if not size or not start <= addr < start + size:
                        continue
                candidate = (not starts_at_addr, block_addr, func_addr)
                if best is None or candidate < best:
                    best = candidate
        return None if best is None else best[2]

    def ceiling_addr(self, addr: K) -> K | None:
        """
        Return the function who has the least address that is greater than or equal to `addr`.

        :param int addr: The address to query.
        :return:         A Function instance, or None if there is no other function after `addr`.
        """

        try:
            return self._function_map.ceiling_addr(addr)
        except KeyError:
            return None

    def ceiling_func(self, addr) -> Function | None:
        """
        Return the function who has the least address that is greater than or equal to `addr`.

        :param int addr: The address to query.
        :return:         A Function instance, or None if there is no other function after `addr`.
        """

        try:
            next_addr = self._function_map.ceiling_addr(addr)
            return self._function_map.get(next_addr)

        except KeyError:
            return None

    def floor_addr(self, addr: K) -> K | None:
        """
        Return the function who has the greatest address that is less than or equal to `addr`.

        :param int addr: The address to query.
        :return:         An address, or None if there is no other function before `addr`.
        """

        try:
            return self._function_map.floor_addr(addr)
        except KeyError:
            return None

    def floor_func(self, addr):
        """
        Return the function who has the greatest address that is less than or equal to `addr`.

        :param int addr: The address to query.
        :return:         A Function instance, or None if there is no other function before `addr`.
        :rtype:          Function or None
        """

        try:
            prev_addr = self._function_map.floor_addr(addr)
            return self._function_map.get(prev_addr)

        except KeyError:
            return None

    def query(self, query: str, check_previous_names: bool = False) -> Function | None:
        """
        Query for a function using selectors to disambiguate. Supported variations:

            ::<name>           Function <name> in the main object
            ::<addr>::<name>   Function <name> at <addr>
            ::<obj>::<name>    Function <name> in <obj>

        """
        # FIXME: Proper mangle handling
        matches = QUERY_PATTERN.match(query)
        if matches:
            selector = matches.group(2)
            name = matches.group(3)

            if selector is not None and ADDR_PATTERN.fullmatch(selector):
                addr = cast(K, int(matches.group(2), 0))
                try:
                    func = self._function_map.get(addr)
                    if func.name == name or (check_previous_names and name in func.previous_names):
                        return func
                except KeyError:
                    pass

            obj_name = selector or self._kb.project.loader.main_object.binary_basename
            for func in self.get_by_name(name, check_previous_names=check_previous_names):
                if func.binary_name == obj_name:
                    return func

        return None

    def function(
        self,
        addr: K | None = None,
        name: str | None = None,
        check_previous_names: bool = False,
        create: bool = False,
        syscall: bool = False,
        plt: bool | None = None,
    ) -> Function | None:
        """
        Get a function object from the function manager.

        Pass either `addr` or `name` with the appropriate values.

        :param addr: Address of the function.
        :param name: Name of the function.
        :param create: Whether to create the function or not if the function does not exist.
        :param syscall: True to create the function as a syscall, False otherwise.
        :param plt: True to find the PLT stub, False to find a non-PLT stub, None to disable this
                                 restriction.
        :return: The Function instance, or None if the function is not found and create is False.
        :rtype: Function or None
        """
        if name is not None and name.startswith("sub_"):
            # first check if a function with the specified name exists
            for func in self.get_by_name(name, check_previous_names=check_previous_names):
                if plt is None or func.is_plt == plt:
                    return func

            # then enter the syntactic sugar mode
            try:
                addr = cast(K, int(name.split("_")[-1], 16))
                name = None
            except ValueError:
                pass

        if addr is not None:
            try:
                f = self._function_map.get(addr)
                if plt is None or f.is_plt == plt:
                    return f
            except KeyError:
                if create:
                    # the function is not found
                    f = self._function_map[addr]
                    if name is not None:
                        f.name = name
                    if syscall:
                        f.is_syscall = True
                    return f
        elif name is not None:
            func = self.query(name, check_previous_names=check_previous_names)
            if func is not None:
                return func

            for func in self.get_by_name(name, check_previous_names=check_previous_names):
                if plt is None or func.is_plt == plt:
                    return func

        return None

    def dbg_draw(self, prefix="dbg_function_"):
        for func_addr, func in self._function_map.items():
            filename = f"{prefix}{func_addr:#08x}.png"
            func.dbg_draw(filename)

    def rebuild_callgraph(self):
        self.callgraph = networkx.MultiDiGraph()
        for func_addr in self._function_map:
            self.callgraph.add_node(func_addr)
        for func in self._function_map.values():
            if func.block_addrs_set:
                for target in func.outgoing_function_targets():
                    if self.contains_addr(target):
                        self.callgraph.add_edge(func.addr, target)

    #
    # Non-returning function cache
    #

    def set_function_returning(self, addr: K, v: bool | None) -> None:
        if v is False:
            self._non_returning_func_addrs.add(addr)
            self._unknown_returning_func_addrs.discard(addr)
        elif v is True:
            self._non_returning_func_addrs.discard(addr)
            self._unknown_returning_func_addrs.discard(addr)
        else:
            # v is None
            self._unknown_returning_func_addrs.add(addr)
            self._non_returning_func_addrs.discard(addr)

    def nonreturning_func_addrs(self) -> Generator[int]:
        """
        Yield all non-returning function addresses.
        """
        yield from self._non_returning_func_addrs

    def unknown_returning_func_addrs(self) -> Generator[int]:
        """
        Yield all function addresses with unknown returning status.
        """
        yield from self._unknown_returning_func_addrs

    def is_func_nonreturning(self, addr: K) -> bool:
        """
        Check if a function is non-returning.

        :param addr:    Address of the function.
        :return:        True if non-returning, False if returning or unknown.
        """
        return addr in self._non_returning_func_addrs

    def is_func_returning_unknown(self, addr: K) -> bool:
        """
        Check if a function's returning status is unknown.

        :param addr:    Address of the function.
        :return:        True if returning status is unknown, False otherwise.
        """
        return addr in self._unknown_returning_func_addrs

    #
    # Function block count cache
    #

    def get_func_block_count(self, addr: K) -> int | None:
        """
        Get the number of blocks in a function.

        :param addr:    Address of the function.
        :return:        Number of blocks, or None if unknown.
        """
        return self._func_block_counts.get(addr)

    def set_func_block_count(self, addr: K, count: int) -> None:
        """
        Set the number of blocks in a function.

        :param addr:    Address of the function.
        :param count:   Number of blocks.
        :return:        None
        """
        self._func_block_counts[addr] = count

    def get_func_addr_with_block_count(self, block_count: int) -> set[K]:
        """
        Get the addresses of all functions that have exactly ``block_count`` blocks.

        :param block_count: The number of blocks to match.
        :return:            The set of matching function addresses.
        """
        return {addr for addr, count in self._func_block_counts.items() if count == block_count}

    #
    # Function name / signature-source caches
    #

    def get_func_name(self, addr: K) -> str | None:
        """
        Get the name of a function without loading the (possibly spilled) Function object.

        :param addr:    Address of the function.
        :return:        The function's name, or None if unknown.
        """
        return self._func_names.get(addr)

    def get_from_signature(self, addr: K) -> str | None:
        """
        Get the ``from_signature`` value of a function without loading the (possibly spilled) Function
        object.

        :param addr:    Address of the function.
        :return:        The function's ``from_signature`` value (e.g. ``"flirt"``), or None.
        """
        return self._func_from_signature.get(addr)

    def set_from_signature(self, addr: K, from_signature: str | None) -> None:
        """
        Update the cached ``from_signature`` value for a function. Called by Function.from_signature's
        setter.

        :param addr:            Address of the function.
        :param from_signature:  The new ``from_signature`` value.
        :return:                None
        """
        self._func_from_signature[addr] = from_signature

    def get_all_funcaddrs_from_signature(self, from_signature: str = "flirt") -> set[K]:
        """
        Get the addresses of all functions whose ``from_signature`` matches, without loading any
        Function object.

        :param from_signature:  The ``from_signature`` value to match (default ``"flirt"``).
        :return:                The set of matching function addresses.
        """
        return {addr for addr, value in self._func_from_signature.items() if value == from_signature}

    #
    # Key functions
    #

    def get_key_func_addrs(self, func_type: str) -> set[K]:
        return self._key_func_addrs.get(func_type, set())

    def get_key_func_type_and_addrs(self) -> dict[str, set[K]]:
        """
        Get all cached key functions grouped by key-function type (e.g. ``"alloca_probe"``, ``"jmp_rax"``).

        :return:    A mapping from key-function type to the set of function addresses of that type.
        """
        return {func_type: set(addrs) for func_type, addrs in self._key_func_addrs.items()}

    def add_key_func_addr(self, func_type: str, addr: K) -> None:
        self._key_func_addrs[func_type].add(addr)

    def index_key_func_addrs(self, func: Function) -> None:
        """
        Record every key-function flag that ``func.info`` carries in the key-function address cache.
        """
        for key, value in func.info.data.items():
            if key.startswith("is_") and value is True:
                self.add_key_func_addr(key[3:], func.addr)

    #
    # LRU Cache Management (delegates to SpillingFunctionDict when available)
    #

    @property
    def cache_limit(self) -> int | None:
        """
        Get the maximum number of functions to keep in memory. None means unlimited (no eviction).
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            return self._function_map.cache_limit
        return None

    @cache_limit.setter
    def cache_limit(self, value: int) -> None:
        """
        Set the maximum number of functions to keep in memory.
        If the new limit is lower than the current number of cached functions, excess functions will be evicted to
        storage.
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            self._function_map.cache_limit = value
        else:
            # Need to convert FunctionDict to SpillingFunctionDict
            old_map = self._function_map
            new_map = SpillingFunctionDict(
                self, self._kb.rtdb, key_types=self.function_address_types, cache_limit=value
            )
            # Disable eviction during bulk copy
            new_map._eviction_enabled = False
            # Copy existing functions
            for addr, func in old_map.items():
                new_map[addr] = func
            # Re-enable eviction
            new_map._eviction_enabled = True
            self._function_map = new_map
            # Now trigger eviction if needed
            self._function_map._evict_lru()

    def cached_function(self, addr: K) -> Function | None:
        """
        Get a function only if the function is in memory. We do not load spilled functions.
        """
        function_map = self._function_map
        if isinstance(function_map, SpillingFunctionDict):
            return function_map.data.get(addr)
        return function_map[addr] if addr in function_map else None  # noqa:SIM401

    @property
    def cached_function_count(self) -> int:
        """
        Return the number of functions currently in memory.
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            return self._function_map.cached_count
        return len(self._function_map)

    @property
    def spilled_function_count(self) -> int:
        """
        Return the number of functions currently spilled to LMDB.
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            return self._function_map.spilled_count
        return 0

    @property
    def total_function_count(self) -> int:
        """
        Return the total number of functions (in memory + spilled).
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            return self._function_map.total_count
        return len(self._function_map)

    @property
    def _spilled_addrs(self) -> set:
        """
        Proxy for backward compatibility - access spilled addresses from SpillingFunctionDict.
        """
        if isinstance(self._function_map, SpillingFunctionDict):
            return self._function_map._spilled_keys
        return set()


KnowledgeBasePlugin.register_default("functions", FunctionManager)
