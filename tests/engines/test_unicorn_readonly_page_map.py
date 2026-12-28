# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import unicorn

import angr
from angr import sim_options as o
from angr.state_plugins import unicorn_engine


@unittest.skipUnless(unicorn_engine.unicornlib.available, "unicorn is not available")
class TestUnicornReadonlyPageMap(unittest.TestCase):
    def test_non_writable_and_readonly_backer_pages_use_copy_mapping(self):
        proj = angr.load_shellcode(b"\x90\xc3", arch="AMD64", load_address=0x400000)
        base = proj.factory.blank_state(addr=0x400000, add_options={o.ENABLE_NX})
        base.memory.store(0x500000, b"A" * 0x1000)
        base.memory.permissions(0x500000, 5)  # R | X (non-writable)
        forked = base.copy()

        calls: list[str] = []
        fake_uc = SimpleNamespace(
            mem_map=lambda addr, sz, perm: calls.append("mem_map"),
            mem_map_ptr=lambda addr, sz, perm, ptr: calls.append("mem_map_ptr"),
        )
        fake_uc_state = SimpleNamespace(
            mem_write=lambda addr, data: unicorn.UC_ERR_OK,
            activate_page=lambda *args: calls.append(f"activate_{len(args)}"),
        )
        forked.unicorn._uc_state = fake_uc_state
        forked.unicorn._mapped = 0

        # 1) Non-writable RX page (perm == 5) shared via CoW uses copy mapping, not mem_map_ptr
        with patch.object(type(forked.unicorn), "uc", new_callable=lambda: property(lambda _s: fake_uc)):
            forked.unicorn._map_one_page(0x500000)
        self.assertEqual(calls, ["mem_map", "activate_2"])

        # 2) Read-only data memoryview paired with writable bytearray bitmap also uses copy mapping
        #    instead of raising TypeError in ctypes.c_char.from_buffer(data)
        calls.clear()
        base.memory.permissions(0x500000, 7)
        ro_data = memoryview(b"B" * 0x1000)
        rw_bitmap = memoryview(bytearray(0x1000))
        with (
            patch.object(base.memory, "concrete_load", return_value=(ro_data, rw_bitmap)),
            patch.object(type(base.unicorn), "uc", new_callable=lambda: property(lambda _s: fake_uc)),
        ):
            base.unicorn._uc_state = fake_uc_state
            base.unicorn._mapped = 0
            base.unicorn._map_one_page(0x500000)
        self.assertEqual(calls, ["mem_map", "activate_2"])

        # 3) Writable page with writable buffers continues to use direct mem_map_ptr DMA mapping
        calls.clear()
        rw_state = proj.factory.blank_state(addr=0x400000, add_options={o.ENABLE_NX})
        rw_state.memory.store(0x600000, b"C" * 0x1000)
        rw_state.memory.permissions(0x600000, 7)
        rw_uc = MagicMock(side_effect=None)
        rw_uc.mem_map_ptr = lambda addr, sz, perm, ptr: calls.append("mem_map_ptr")
        rw_state.unicorn._uc_state = fake_uc_state
        rw_state.unicorn._mapped = 0
        with patch.object(type(rw_state.unicorn), "uc", new_callable=lambda: property(lambda _s: rw_uc)):
            rw_state.unicorn._map_one_page(0x600000)
        self.assertEqual(calls, ["mem_map_ptr", "activate_3"])
