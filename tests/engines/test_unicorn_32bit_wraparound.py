# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr import sim_options as o
from angr.state_plugins import unicorn_engine


@unittest.skipUnless(unicorn_engine.unicornlib.available, "unicorn is not available")
class TestUnicorn32BitWraparound(unittest.TestCase):
    def test_x86_32bit_wraparound_concrete_write(self):
        # 0x10000: mov dword ptr [0xfffffffe], 0x11223344 (10 bytes)
        # 0x1000a: jmp 0x1000c (2 bytes)
        # 0x1000c: nop
        code = b"\xc7\x05\xfe\xff\xff\xff\x44\x33\x22\x11\xeb\x00\x90"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x10000)

        def _make_state(use_unicorn: bool):
            opts = {o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS}
            if use_unicorn:
                opts |= o.unicorn - {o.UNICORN_ZEROPAGE_GUARD}
            st = proj.factory.blank_state(addr=0x10000, add_options=opts)
            st.memory.map_region(0x0, 0x1000, 7)
            st.memory.map_region(0xFFFFF000, 0x1000, 7)
            return st

        uc_succ = proj.factory.successors(_make_state(True), extra_stop_points={0x1000C})
        self.assertEqual(uc_succ.sort, "Unicorn")
        uc_out = uc_succ.flat_successors[0]
        self.assertEqual(uc_out.addr, 0x1000C)

        vex_out = proj.factory.successors(_make_state(False)).flat_successors[0]
        self.assertEqual(vex_out.addr, 0x1000C)

        self.assertEqual(uc_out.solver.eval(uc_out.memory.load(0xFFFFFFFE, 2), cast_to=bytes), b"\x44\x33")
        self.assertEqual(uc_out.solver.eval(uc_out.memory.load(0x0, 2), cast_to=bytes), b"\x22\x11")
        self.assertEqual(
            uc_out.solver.eval(uc_out.memory.load(0x0, 2), cast_to=bytes),
            vex_out.solver.eval(vex_out.memory.load(0x0, 2), cast_to=bytes),
        )

    def test_x86_32bit_wraparound_write_zeropage_guard(self):
        # Block 1 (0x10000): nop; jmp 0x10003
        # Block 2 (0x10003): mov dword ptr [0xfffffffe], 0x11223344
        code = b"\x90\xeb\x00\xc7\x05\xfe\xff\xff\xff\x44\x33\x22\x11\x90"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x10000)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn
            | {
                o.UNICORN_ZEROPAGE_GUARD,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state.memory.map_region(0x0, 0x1000, 7)
        state.memory.map_region(0xFFFFF000, 0x1000, 7)

        succ = proj.factory.successors(state)
        self.assertEqual(succ.sort, "Unicorn")
        self.assertIn("STOP_ZEROPAGE", succ.description)
        self.assertEqual(succ.flat_successors[0].addr, 0x10003)

    def test_x86_32bit_wraparound_partial_symbolic_read_and_concrete_overwrite(self):
        # Block 1 (0x10000): mov eax, dword ptr [0xfffffffe] (5 bytes); jmp 0x10007 (2 bytes)
        # Block 2 (0x10007): mov word ptr [0x0], 0x9988 (9 bytes); jmp 0x10012 (2 bytes)
        # Block 3 (0x10012): nop
        code = b"\xa1\xfe\xff\xff\xff\xeb\x00\x66\xc7\x05\x00\x00\x00\x00\x88\x99\xeb\x00\x90"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x10000)
        hi16 = claripy.BVS("hi16", 16)

        def _make_state(use_unicorn: bool):
            opts = {o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS}
            if use_unicorn:
                opts |= (o.unicorn - {o.UNICORN_ZEROPAGE_GUARD}) | {o.UNICORN_SYM_REGS_SUPPORT}
            st = proj.factory.blank_state(addr=0x10000, add_options=opts)
            st.memory.map_region(0x0, 0x1000, 7)
            st.memory.map_region(0xFFFFF000, 0x1000, 7)
            st.memory.store(0xFFFFFFFE, b"\x44\x33")
            st.memory.store(0x0, hi16)
            return st

        # Stop after Block 1 (no overwrite of page 0 yet: saved_taints == taint_map)
        uc_b1 = proj.factory.successors(_make_state(True), extra_stop_points={0x10007})
        self.assertEqual(uc_b1.sort, "Unicorn")
        vex_b1 = proj.factory.successors(_make_state(False)).flat_successors[0]
        self.assertTrue((uc_b1.flat_successors[0].regs.eax == vex_b1.regs.eax).is_true())

        # Stop after Block 2 (page 0 overwritten with concrete 0x9988: saved_taints != taint_map)
        uc_b2 = proj.factory.successors(_make_state(True), extra_stop_points={0x10012})
        self.assertEqual(uc_b2.sort, "Unicorn")
        uc_out = uc_b2.flat_successors[0]
        vex_b2 = proj.factory.successors(vex_b1).flat_successors[0]
        self.assertEqual(uc_out.addr, 0x10012)
        self.assertTrue((uc_out.regs.eax == vex_b2.regs.eax).is_true())
        self.assertEqual(uc_out.solver.eval(uc_out.memory.load(0x0, 2), cast_to=bytes), b"\x88\x99")

    def test_x86_32bit_wraparound_symbolic_write_then_read(self):
        # Block 1 (0x10000): mov dword ptr [0xfffffffe], eax (5 bytes); jmp 0x10007 (2 bytes)
        # Block 2 (0x10007): mov ecx, dword ptr [0xfffffffe] (6 bytes); jmp 0x1000f (2 bytes)
        # Block 3 (0x1000f): nop
        code = b"\xa3\xfe\xff\xff\xff\xeb\x00\x8b\x0d\xfe\xff\xff\xff\xeb\x00\x90"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x10000)
        sym_eax = claripy.BVS("sym_eax", 32)

        state = proj.factory.blank_state(
            addr=0x10000,
            add_options=(o.unicorn - {o.UNICORN_ZEROPAGE_GUARD})
            | {
                o.UNICORN_SYM_REGS_SUPPORT,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state.memory.map_region(0x0, 0x1000, 7)
        state.memory.map_region(0xFFFFF000, 0x1000, 7)
        state.regs.eax = sym_eax

        succ = proj.factory.successors(state, extra_stop_points={0x1000F})
        self.assertEqual(succ.sort, "Unicorn")
        out = succ.flat_successors[0]
        self.assertEqual(out.addr, 0x1000F)
        self.assertTrue((out.regs.ecx == sym_eax).is_true())


if __name__ == "__main__":
    unittest.main()
