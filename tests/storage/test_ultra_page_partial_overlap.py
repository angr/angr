# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr


class TestUltraPagePartialOverlapLoad(unittest.TestCase):
    def test_partial_overlap_load_into_uninitialized_tail_preserves_bit_width(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        opts = {
            angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
            angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
        }
        state = proj.factory.blank_state(addr=0x400000, add_options=opts)
        state.memory.map_region(0x900000, 0x1000, 3, init_zero=False)

        w2 = state.solver.BVS("w2", 16)
        state.memory.store(0x900000, w2, endness="Iend_LE")

        # Load 2 bytes (16 bits) starting 1 byte inside w2 and extending 1 byte into uninitialized memory
        le_loaded = state.memory.load(0x900001, 2, endness="Iend_LE")
        self.assertEqual(le_loaded.length, 16)
        self.assertTrue(state.solver.is_true(le_loaded[7:0] == w2[15:8]))

        # Same check in big-endian mode across a 4-byte symbolic write with a concrete hole
        d4 = state.solver.BVS("d4", 32)
        state.memory.store(0x900100, d4, endness="Iend_BE")
        state.memory.store(0x900101, b"\xaa")
        be_loaded = state.memory.load(0x900102, 3, endness="Iend_BE")
        self.assertEqual(be_loaded.length, 24)
        self.assertTrue(state.solver.is_true(be_loaded[23:8] == d4[15:0]))

        # CPU register storage also uses init_zero=False UltraPage
        reg_state = proj.factory.blank_state(addr=0x400000, add_options=opts)
        ax_sym = reg_state.solver.BVS("ax_sym", 16)
        rax_off, _ = proj.arch.registers["rax"]
        reg_state.registers.store(rax_off, ax_sym, size=2, endness="Iend_LE")
        reg_slice = reg_state.registers.load(rax_off + 1, 3, endness="Iend_LE")
        self.assertEqual(reg_slice.length, 24)
        self.assertTrue(reg_state.solver.is_true(reg_slice[7:0] == ax_sym[15:8]))

    def test_partial_overlap_load_across_32bit_address_wraparound(self):
        proj = angr.load_shellcode(b"\x90", arch="X86", load_address=0x10000)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY},
        )
        state.memory.map_region(0x0, 0x1000, 3, init_zero=False)
        state.memory.map_region(0xFFFFF000, 0x1000, 3, init_zero=False)

        d4 = state.solver.BVS("wrap_d4", 32)
        state.memory.store(0xFFFFFFFE, d4, endness="Iend_LE")

        # Byte 0x1 is the final byte (bits 31:24) of wrap_d4; byte 0x2 is uninitialized
        wrapped_tail = state.memory.load(0x1, 2, endness="Iend_LE")
        self.assertEqual(wrapped_tail.length, 16)
        self.assertTrue(state.solver.is_true(wrapped_tail[7:0] == d4[31:24]))
