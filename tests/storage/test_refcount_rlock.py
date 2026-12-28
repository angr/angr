# pylint: disable=missing-class-docstring
from __future__ import annotations

import gc
import pickle
import threading
import unittest

import angr
from angr import claripy
from angr.misc.picklable_lock import PicklableRLock


class TestRefcountRLock(unittest.TestCase):
    def test_reentrant_gc_finalizer_during_acquire_unique(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        base = proj.factory.blank_state(addr=0x400000)
        base.memory.store(0x500000, b"ABCD")

        pageno, _ = base.memory._divide_addr(0x500000)
        shared_page = base.memory._pages[pageno]
        self.assertIsInstance(shared_page.lock, PicklableRLock)

        gc.disable()
        try:
            live = base.copy()
            dead = base.copy()
            self.assertEqual(shared_page.refcount, 3)

            cycle: list[object] = [dead]
            cycle.append(cycle)
            del dead
            del cycle

            orig_copy = shared_page.copy

            def copy_triggering_gc(memo):
                # Simulate Python cyclic GC running on the same thread while acquire_unique()
                # holds shared_page.lock, triggering PagedMemoryMixin.__del__ -> release_shared().
                gc.collect()
                return orig_copy(memo)

            shared_page.copy = copy_triggering_gc
            live.memory.store(0x500000, b"WXYZ")
        finally:
            gc.enable()

        self.assertEqual(base.solver.eval(base.memory.load(0x500000, 4), cast_to=bytes), b"ABCD")
        self.assertEqual(live.solver.eval(live.memory.load(0x500000, 4), cast_to=bytes), b"WXYZ")
        self.assertEqual(shared_page.refcount, 1)

        # Unique fast-path (refcount == 1) returns the page in-place without copying.
        live_page = live.memory._pages[pageno]
        self.assertIs(live_page.acquire_unique(), live_page)

    def test_concurrent_acquire_unique_preserves_cow_isolation(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        state_a = proj.factory.blank_state(addr=0x400000)
        state_a.memory.store(0x500000, b"ORIG")
        state_b = state_a.copy()

        pageno, _ = state_a.memory._divide_addr(0x500000)
        shared_page = state_a.memory._pages[pageno]
        self.assertEqual(shared_page.refcount, 2)

        entered_copy = threading.Event()
        writer_started = threading.Event()
        orig_copy = shared_page.copy

        def delayed_copy(memo):
            entered_copy.set()
            writer_started.wait(timeout=1.0)
            # Yield briefly so a racing acquire_unique() would observe refcount == 1 and mutate
            # shared_page in-place if copy() were executed outside self.lock.
            threading.Event().wait(0.03)
            return orig_copy(memo)

        shared_page.copy = delayed_copy
        copied_holder: list[object] = []

        def reader_cow_worker():
            copied_holder.append(shared_page.acquire_unique())

        def writer_worker():
            entered_copy.wait(timeout=2.0)
            writer_started.set()
            unique_b = shared_page.acquire_unique()
            state_b.memory._pages[pageno] = unique_b
            state_b.memory.store(0x500000, claripy.BVV(b"MUT!"))

        t1 = threading.Thread(target=reader_cow_worker)
        t2 = threading.Thread(target=writer_worker)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        state_a.memory._pages[pageno] = copied_holder[0]

        self.assertEqual(state_a.solver.eval(state_a.memory.load(0x500000, 4), cast_to=bytes), b"ORIG")
        self.assertEqual(state_b.solver.eval(state_b.memory.load(0x500000, 4), cast_to=bytes), b"MUT!")

    def test_pickle_roundtrip_preserves_rlock_and_cow(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        state = proj.factory.blank_state(addr=0x400000)
        state.memory.store(0x500000, b"PKL!")

        restored = pickle.loads(pickle.dumps(state))
        forked = restored.copy()
        forked.memory.store(0x500000, b"NEW!")

        pageno, _ = restored.memory._divide_addr(0x500000)
        self.assertIsInstance(restored.memory._pages[pageno].lock, PicklableRLock)
        self.assertEqual(restored.solver.eval(restored.memory.load(0x500000, 4), cast_to=bytes), b"PKL!")
        self.assertEqual(forked.solver.eval(forked.memory.load(0x500000, 4), cast_to=bytes), b"NEW!")
