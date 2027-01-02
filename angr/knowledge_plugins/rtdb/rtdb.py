from __future__ import annotations

import atexit
import contextlib
import functools
import itertools
import logging
import os
import shutil
import sys
import tempfile
import threading
import time
import uuid
import weakref
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from angr.errors import AngrRuntimeDbError
from angr.knowledge_plugins.plugin import KnowledgeBasePlugin
from angr.utils.lmdb import lmdb, lmdb_available

if TYPE_CHECKING:
    from angr.knowledge_base import KnowledgeBase

# Name of the pin file inside each rtdb directory. Every process (and every RuntimeDb instance) that opens the
# directory holds a shared flock on this file; the process that acquires an exclusive lock during cleanup is the
# last process and can safely remove the directory.
PIN_FILENAME = "angr_rtdb.pin"
# The minimum number of seconds between two checks of `MainThreadGilYield`
GIL_CHECK_INTERVAL = 0.001
# All live RuntimeDb instances in this process.
_live_rtdbs: weakref.WeakValueDictionary[int, RuntimeDb] = weakref.WeakValueDictionary()
_rtdb_counter = itertools.count()


def _cleanup_all_rtdbs() -> None:
    for rtdb in list(_live_rtdbs.values()):
        with contextlib.suppress(Exception):
            rtdb.cleanup()


atexit.register(_cleanup_all_rtdbs)


l = logging.getLogger(__name__)


@functools.cache
def _is_windows_appcontainer() -> bool:
    """
    Detect whether the current process is running inside a Windows AppContainer.

    AppContainer processes cannot access the ``Global\\`` kernel namespace, so
    LMDB's ``CreateMutexA``-based cross-process locking fails with a misleading
    ``Input/output error`` (see angr/angr#6391). When this returns ``True`` the
    caller should pass ``lock=False`` (``MDB_NOLOCK``) to ``lmdb.open``.
    """
    if sys.platform != "win32":
        return False

    import ctypes  # pylint:disable=import-outside-toplevel
    from ctypes import wintypes  # pylint:disable=import-outside-toplevel

    TOKEN_QUERY = 0x0008
    TokenIsAppContainer = 29  # TOKEN_INFORMATION_CLASS

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    except OSError:
        return False

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        return False
    try:
        is_app_container = wintypes.DWORD(0)
        return_length = wintypes.DWORD(0)
        if not advapi32.GetTokenInformation(
            token,
            TokenIsAppContainer,
            ctypes.byref(is_app_container),
            ctypes.sizeof(is_app_container),
            ctypes.byref(return_length),
        ):
            return False
        return is_app_container.value != 0
    finally:
        kernel32.CloseHandle(token)


class RuntimeDbForkCondom:
    """
    A class that invokes RuntimeDb.reopen_lmdb() upon forking. This is necessary to ensure that lmdb does not raise
    ReaderFullError in forked child processes. The reopen_rtdb() method is not called on Windows because
    os.register_at_fork does not exist on Windows.
    """

    def __init__(self, rtdb: RuntimeDb):
        self.rtdb = weakref.proxy(rtdb)
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self.reopen_rtdb)

    def reopen_rtdb(self):
        if self.rtdb is None:
            return
        try:
            # The threads that held transactions or were growing the map do not exist in the child process
            self.rtdb._init_txn_gate()
            self.rtdb.reopen_lmdb()
        except ReferenceError:
            self.rtdb = None


class MainThreadGilYield:
    """
    Let the main thread take the GIL while another thread reads many records. py-lmdb releases the GIL for less than a
    microsecond in each read, and each release restarts the switch interval of a waiting thread, so the waiting thread
    may never ask for the GIL. We sleep briefly so that the main thread can take the GIL.

    We only sleep if the main thread has used CPU time since the last check to avoid sleeping while the main thread is
    idle. A thread that waits for the GIL uses CPU time because it wakes up at each release.
    """

    __slots__ = ("_checked_at", "_clock", "_cpu_time", "_main_tid")

    def __init__(self) -> None:
        main_tid = threading.main_thread().ident
        assert main_tid is not None
        self._main_tid = main_tid
        self._checked_at = 0.0
        self._cpu_time = 0.0
        # The CPU clock of the main thread. None if we cannot read the CPU time of another thread on this platform.
        self._clock: int | None = time.pthread_getcpuclockid(main_tid) if sys.platform == "linux" else None

    def check(self, tid: int) -> None:
        """
        Sleep briefly if the main thread has used CPU time since the last check.

        :param tid: The id of the calling thread.
        """
        now = time.perf_counter()
        if now - self._checked_at < GIL_CHECK_INTERVAL or tid == self._main_tid or self._clock is None:
            return
        self._checked_at = now
        if time.clock_gettime(self._clock) != self._cpu_time:
            time.sleep(0.000001)
            self._cpu_time = time.clock_gettime(self._clock)


class RuntimeDbTransaction:
    """
    A context manager of an LMDB transaction that tells its RuntimeDb when the transaction is closed.
    """

    __slots__ = ("_rtdb", "_tid", "_txn", "_write")

    def __init__(self, rtdb: RuntimeDb, txn: lmdb.Transaction[bytes], tid: int, write: bool):
        self._rtdb = rtdb
        self._txn = txn
        # The id of the thread that began the transaction
        self._tid = tid
        self._write = write

    def __enter__(self) -> lmdb.Transaction[bytes]:
        return self._txn.__enter__()

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return self._txn.__exit__(exc_type, exc_value, traceback)
        finally:
            # This is a copy of `_txn_closed()`. Remember to update both when you change one of them.
            rtdb = self._rtdb
            tid = self._tid
            counts = rtdb._open_txns_by_thread
            with rtdb._txn_lock:
                count = counts[tid] - 1
                if count:
                    counts[tid] = count
                else:
                    del counts[tid]
                if rtdb._resizing:
                    rtdb._txn_gate.notify_all()
            if self._write:
                rtdb._write_lock.release()
            rtdb._gil_yield.check(tid)


class RuntimeDb(KnowledgeBasePlugin):
    """
    External storage-backed database for angr knowledge base plugins.

    Every LMDB transaction must begin with `begin_txn()`. LMDB maps the file again when the map size changes, so
    `increase_lmdb_map_size()` waits until the transactions of other threads are closed.

    A thread must take the write lock before it begins a write transaction, because py-lmdb hangs when a write
    transaction runs out of space while another thread waits to become the writer.
    """

    def __init__(self, kb: KnowledgeBase, lmdb_path: str | None = None) -> None:
        super().__init__(kb)

        self._lmdb_path: str | None = lmdb_path
        self._lmdb_env: lmdb.Environment | None = None
        self._lmdb_mapsize: int = 1024 * 1024 * 10
        self._dbnames: defaultdict[str, int] = defaultdict(int)
        self._dbs: dict[str, Any] = {}
        self._condom = RuntimeDbForkCondom(self)
        self._pin_fd: int | None = None
        self._init_txn_gate()
        _live_rtdbs[next(_rtdb_counter)] = self

    def __del__(self):
        self.cleanup()

    def __getstate__(self):
        # We drop the following items:
        # - _lmdb_env, which is an unpicklable lmdb.Environment
        # - _dbs, which holds LMDB DB handles
        # - _condom, which holds a weakref.proxy and a registered fork callback
        # - _lmdb_path, which is the path for the currently opened LMDB
        # - _pin_fd, which is a process-local file descriptor
        # - the transaction gate, which holds a lock and the transaction counts of this process
        # - _gil_yield, which holds the CPU clock of the main thread of this process
        #
        # Spilling dicts flush their data to memory before pickling, so dropping the
        # live LMDB state is safe: a fresh environment will be created lazily on next use.
        state = self.__dict__.copy()
        for key in (
            "_lmdb_env",
            "_dbs",
            "_dbnames",
            "_condom",
            "_lmdb_path",
            "_pin_fd",
            "_open_txns_by_thread",
            "_txn_lock",
            "_txn_gate",
            "_resizing",
            "_write_lock",
            "_gil_yield",
        ):
            state.pop(key, None)
        return state

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._lmdb_path = None
        self._lmdb_env = None
        self._dbs = {}
        self._dbnames = defaultdict(int)
        self._condom = RuntimeDbForkCondom(self)
        self._pin_fd = None
        self._init_txn_gate()
        _live_rtdbs[next(_rtdb_counter)] = self

    def _init_txn_gate(self) -> None:
        # A dict of thread ids -> the numbers of open transactions of the threads
        self._open_txns_by_thread: dict[int, int] = {}
        # Guards the transaction counts and `_resizing`
        self._txn_lock = threading.Lock()
        # Notified when a transaction is closed during a pending growth, and when the map is grown
        self._txn_gate = threading.Condition(self._txn_lock)
        # True while a thread waits to grow the LMDB map or is growing it
        self._resizing = False
        # Held by the thread that has a write transaction
        self._write_lock = threading.RLock()
        # We create it again in a forked child process because the child process has its own main thread
        self._gil_yield = MainThreadGilYield()

    def _init_lmdb(self):
        if not lmdb_available:
            raise AngrRuntimeDbError("LMDB is not available on this platform.")

        if self._lmdb_env is not None:
            return

        if self._lmdb_path is not None:
            # may fail and raise exceptions
            self._lmdb_env = self._attempt_creating_lmdb(self._lmdb_path)
        else:
            r = self._init_lmdb_attempt_multiple_locations()
            if r is None:
                raise AngrRuntimeDbError("Failed to initialize the LMDB environment.")
            self._lmdb_path, self._lmdb_env = r

        self._pin_lmdb_dir()
        l.debug("Initialized LRU cache LMDB at %s", self._lmdb_path)

    def _init_lmdb_attempt_multiple_locations(self) -> tuple[str, lmdb.Environment] | None:
        if self._lmdb_env is not None:
            return None

        main_binary_path = self._kb.project.loader.main_object.binary
        basename = os.path.basename(main_binary_path) if isinstance(main_binary_path, str) else "angr_proj"

        basedir = os.environ.get("RTDB_BASE")
        if basedir is not None:
            try:
                os.makedirs(basedir, exist_ok=True)
            except OSError as ex:
                l.error("The directory %s cannot be created: %s. Falling back.", basedir, ex)
                basedir = None

        if basedir is not None:
            if not os.access(basedir, os.W_OK):
                l.error("The directory %s is not writable. Falling back.", basedir)
                basedir = None
            else:
                r = self._open_new_lmdb_under(basedir, basename)
                if r is not None:
                    return r
                basedir = None

        if basedir is None and isinstance(main_binary_path, str):
            # get the base directory of the project binary
            basedir = os.path.dirname(os.path.abspath(main_binary_path))
            # is the location writable?
            if not os.access(basedir, os.W_OK):
                l.error("The directory %s is not writable. Falling back to temporary directory.", basedir)
                basedir = None
            else:
                r = self._open_new_lmdb_under(basedir, basename)
                if r is not None:
                    return r
                basedir = None

        if basedir is None:
            basedir = tempfile.gettempdir()
            if not os.access(basedir, os.W_OK):
                raise OSError("No writable directory found for RTDB storage.")
            r = self._open_new_lmdb_under(basedir, basename)
            if r is not None:
                return r
            raise OSError("No writable directory found for RTDB storage.")

        return None

    def _open_new_lmdb_under(self, basedir: str, basename: str) -> tuple[str, lmdb.Environment] | None:
        """
        Reserve a directory under basedir and open an LMDB environment in it, giving the directory back if the
        environment cannot be opened.
        """
        lmdb_path = self._reserve_unique_db_dir(basedir, basename)
        lmdb_env = None
        try:
            lmdb_env = self._attempt_creating_lmdb(lmdb_path)
        finally:
            if lmdb_env is None:
                # rmdir refuses a directory that holds anything, so a database is never removed here
                with contextlib.suppress(OSError):
                    os.rmdir(lmdb_path)
        return None if lmdb_env is None else (lmdb_path, lmdb_env)

    def _attempt_creating_lmdb(self, lmdb_path: str):
        """
        Attempt to create the LMDB environment.
        """
        if self._lmdb_env is not None:
            return None

        kwargs: dict[str, Any] = {"sync": False, "map_size": self._lmdb_mapsize, "max_dbs": 10}
        if _is_windows_appcontainer():
            # AppContainer processes cannot access the ``Global\`` namespace used by LMDB's
            # cross-process mutex; ``MDB_NOLOCK`` is safe because RuntimeDb is single-process.
            kwargs["lock"] = False
        try:
            return lmdb.open(lmdb_path, **kwargs)
        except (PermissionError, OSError, lmdb.Error):
            return None

    @staticmethod
    def _reserve_unique_db_dir(basedir: str, basename: str) -> str:
        """
        Create a directory under basedir for this database and return its path. Creating it is what reserves it.
        """
        db_filename = basename + "_angr_rtdb"
        while True:
            db_path = os.path.join(basedir, db_filename)
            try:
                os.mkdir(db_path, 0o755)
                return db_path
            except FileExistsError:
                db_filename = basename + f"_angr_rtdb_{uuid.uuid4().hex}"
            except OSError:
                # basedir is unusable; the caller's lmdb.open() reports that and falls back
                return db_path

    def _pin_lmdb_dir(self) -> None:
        """
        Pin the rtdb directory by taking a shared flock on the pin file inside it. The same directory may be pinned
        by multiple RuntimeDb instances or multiple processes (e.g., forked workers); the directory is only removed
        by whoever releases the last pin (see _release_lmdb_dir).

        Forked children inherit the parent's pin file descriptor, and since flock locks belong to the open file
        description (shared across fork), the pin is naturally held until every related process has closed it.
        """
        if sys.platform == "win32" or self._pin_fd is not None or self._lmdb_path is None:
            return

        import fcntl  # pylint:disable=import-outside-toplevel

        try:
            fd = os.open(os.path.join(self._lmdb_path, PIN_FILENAME), os.O_RDWR | os.O_CREAT, 0o644)
        except OSError:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
        except OSError:
            os.close(fd)
            return
        self._pin_fd = fd

    def _release_lmdb_dir(self) -> None:
        """
        Release this instance's pin on the rtdb directory, and remove the directory if and only if no other pin
        remains (i.e., this is the last RuntimeDb instance across all processes that uses the directory).
        """
        assert self._lmdb_path is not None

        if sys.platform == "win32" or self._pin_fd is None:
            # On Windows, mandatory file locking on data.mdb makes rmtree fail while another process still has the
            # database open, so only the last process can remove the db directory.
            with contextlib.suppress(OSError):
                shutil.rmtree(self._lmdb_path)
            return

        # Linux/MacOS
        import fcntl  # pylint:disable=import-outside-toplevel

        # release our own pin first
        os.close(self._pin_fd)
        self._pin_fd = None

        # no O_CREAT; if the pin file is gone, another process has already removed the directory, and
        # recreating the file would race with its rmtree
        try:
            fd = os.open(os.path.join(self._lmdb_path, PIN_FILENAME), os.O_RDWR)
        except OSError:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            # another process (or instance) still pins the directory; it will handle removal
            os.close(fd)
            return
        try:
            with contextlib.suppress(OSError):
                shutil.rmtree(self._lmdb_path)
        finally:
            os.close(fd)

    def _cleanup_lmdb(self):
        """
        Clean up LMDB resources.
        """
        if self._lmdb_env is not None:
            # We take the write lock so that we do not close the environment during a write transaction of another
            # thread. We stop waiting after 5 seconds, because a thread may never finish its transaction.
            locked = self._write_lock.acquire(timeout=5)
            try:
                env = self._lmdb_env
                if env is not None:
                    self._lmdb_env = None
                    env.close()
            finally:
                if locked:
                    self._write_lock.release()

        if self._lmdb_path is not None:
            self._release_lmdb_dir()
            self._lmdb_path = None

    def _get_unique_dbname(self, base_name: str) -> str:
        count = self._dbnames[base_name]
        self._dbnames[base_name] += 1
        if count == 0:
            return base_name
        return f"{base_name}_{count}"

    def increase_lmdb_map_size(self) -> bool:
        """
        Increase the LMDB map size. Returns False when there is no environment to grow (callers must not retry).

        We wait until the transactions of other threads are closed. The calling thread must not have an open
        transaction. If another thread grows the map in the meantime, we do not grow it again.

        Note that the old database handle *may* no longer be valid after a map size increase. rhelmot could reproduce
        the error "Database handle belongs to another environment." in nix + CPython 3.13.13. Reopening all databases
        after increasing LMDB map size solves this issue.
        """
        if self._lmdb_env is None:
            return False

        with self._txn_gate:
            if self._open_txns_by_thread.get(threading.get_ident(), 0) != 0:
                raise RuntimeError("Cannot grow the LMDB map inside a transaction.")
            if self._resizing:
                while self._resizing:
                    self._txn_gate.wait()
                return True
            self._resizing = True
            try:
                while self._open_txns_by_thread:
                    self._txn_gate.wait()
                delta = min(self._lmdb_mapsize, 1024 * 1024 * 256)
                l.debug("Increasing LMDB map size by %d bytes", delta)
                self._lmdb_mapsize += delta
                self._lmdb_env.set_mapsize(self._lmdb_mapsize)
                self.reopen_lmdb_databases()
            finally:
                self._resizing = False
                self._txn_gate.notify_all()
        return True

    def reopen_lmdb(self):
        """
        Reopen the existing LMDB environment and all open databases in self._dbs.
        """

        if self._lmdb_path is None:
            # we've never opened any LMDB before
            return

        if self._lmdb_env is not None:
            self._lmdb_env.close()
            self._lmdb_env = None

        self._init_lmdb()
        self.reopen_lmdb_databases()

    def reopen_lmdb_databases(self):
        assert self._lmdb_env is not None
        for db_name in list(self._dbs):
            self._dbs[db_name] = self._lmdb_env.open_db(db_name.encode())

    def open_db(self, db_name: str, unique: bool = True) -> str:
        self._init_lmdb()
        assert self._lmdb_env is not None
        if unique:
            db_name = self._get_unique_dbname(db_name)
        if db_name in self._dbs:
            return db_name
        # Opening a database is a write transaction
        tid = self._txn_opening(True)
        try:
            db = self._lmdb_env.open_db(db_name.encode())
        finally:
            self._txn_closed(tid, True)
        self._dbs[db_name] = db
        return db_name

    def begin_txn(self, db_name: str, write: bool = False) -> RuntimeDbTransaction:
        """
        Begin an LMDB transaction on a database. Use the result in a `with` statement, which yields the
        `lmdb.Transaction` and closes the transaction at the end.

        Do not wait for a lock inside a transaction. A thread that grows the LMDB map waits for every open
        transaction while it holds its own locks.
        """
        assert self._lmdb_env is not None
        # This is a copy of `_txn_opening()`. Remember to update both when you change one of them.
        tid = threading.get_ident()
        counts = self._open_txns_by_thread
        with self._txn_lock:
            while self._resizing and tid not in counts:
                self._txn_gate.wait()
            counts[tid] = counts.get(tid, 0) + 1
        try:
            if write:
                self._write_lock.acquire()
        except BaseException:
            # We do not hold the write lock when the wait is interrupted
            self._txn_closed(tid, False)
            raise
        try:
            txn = self._lmdb_env.begin(db=self._dbs[db_name], write=write)
        except BaseException:
            self._txn_closed(tid, write)
            raise
        return RuntimeDbTransaction(self, txn, tid, write)

    def _txn_opening(self, write: bool) -> int:
        """
        Count a transaction that the calling thread is about to begin. This method waits while the LMDB map is growing,
        and it waits for the write transaction of another thread if `write` is True.

        :return: The id of the calling thread.
        """
        tid = threading.get_ident()
        counts = self._open_txns_by_thread
        with self._txn_lock:
            # A thread with an open transaction does not wait, because the growing thread is waiting for this thread
            while self._resizing and tid not in counts:
                self._txn_gate.wait()
            counts[tid] = counts.get(tid, 0) + 1
        if write:
            # We must take the write lock after we count the transaction. A thread that holds the write lock must not
            # wait for a growing thread, because the growing thread may wait for a thread that waits for the write lock.
            try:
                self._write_lock.acquire()
            except BaseException:
                # We do not hold the write lock when the wait is interrupted
                self._txn_closed(tid, False)
                raise
        return tid

    def _txn_closed(self, tid: int, write: bool) -> None:
        counts = self._open_txns_by_thread
        with self._txn_lock:
            count = counts[tid] - 1
            if count:
                counts[tid] = count
            else:
                del counts[tid]
            if self._resizing:
                self._txn_gate.notify_all()
        if write:
            self._write_lock.release()

    def release_mapped_pages(self) -> bool:
        """
        Map the LMDB file again, so that the pages that were read through the old map no longer count as resident
        memory of this process. We only map the file again when no transaction of begin_txn() is open, because an
        open transaction reads through the old map.

        This method does nothing on Windows, because mapping the file again is slow there.

        :return: True if the LMDB file was mapped again. False otherwise.
        """
        if sys.platform == "win32":
            return False
        with self._txn_gate:
            if self._lmdb_env is None or self._open_txns_by_thread or self._resizing:
                return False
            self._lmdb_env.set_mapsize(self._lmdb_mapsize)
            self.reopen_lmdb_databases()
        return True

    def drop_db(self, db_name: str) -> None:
        db = self._dbs[db_name]
        if self._lmdb_env is None:
            return
        tid = self._txn_opening(True)
        try:
            # Another thread may have closed the environment before we got the write lock
            env = self._lmdb_env
            if env is None:
                return
            with env.begin(write=True) as txn:
                txn.drop(db)
        finally:
            self._txn_closed(tid, True)
        del self._dbs[db_name]

    def cleanup(self):
        """
        Close the LMDB environment and remove the rtdb directory if this is the last user of it.
        This method may be invoked multiple times (e.g., once by the atexit hook and once more by __del__) and should
        not fail.
        """
        self._cleanup_lmdb()


KnowledgeBasePlugin.register_default("rtdb", RuntimeDb)
