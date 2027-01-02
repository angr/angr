# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr import sim_options as o
from angr.engines.unicorn import SimEngineUnicorn
from angr.state_plugins import unicorn_engine


@unittest.skipUnless(
    getattr(getattr(unicorn_engine, "unicornlib", None), "available", True),
    "unicorn is not available",
)
class TestUnicornStoppointCache(unittest.TestCase):
    def test_extra_stop_point_does_not_permanently_blacklist_block(self):
        # 0x400000: inc eax; jmp 0x400004 | 0x400003: nop | 0x400004: inc eax; jmp 0x400007 | 0x400007: hlt
        code = b"\x40\xeb\x01\x90\x40\xeb\x00\xf4"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x400000)
        state = proj.factory.blank_state(
            addr=0x400000,
            add_options=o.unicorn | {o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.regs.eax = 0

        succ1 = proj.factory.successors(state, extra_stop_points={0x400004})
        self.assertEqual(succ1.sort, "Unicorn")
        stopped = succ1.flat_successors[0]
        self.assertEqual(stopped.addr, 0x400004)
        engine = proj.factory.default_engine
        assert isinstance(engine, SimEngineUnicorn)
        self.assertNotIn(0x400004, engine._stop_block_addrs_cache)

        succ2 = proj.factory.successors(stopped, extra_stop_points={0x400007})
        self.assertEqual(succ2.sort, "Unicorn")
        resumed = succ2.flat_successors[0]
        self.assertEqual(resumed.addr, 0x400007)
        self.assertEqual(resumed.solver.eval(resumed.regs.eax), 2)

    def test_countdown_stop_point_defers_unicorn_and_still_checks_registers(self):
        # 0x400000: inc eax; jmp 0x400003 | 0x400003: inc eax; hlt
        code = b"\x40\xeb\x00\x40\xf4"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x400000)
        state = proj.factory.blank_state(
            addr=0x400000,
            add_options=o.unicorn | {o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
            remove_options={o.UNICORN_SYM_REGS_SUPPORT},
        )
        state.regs.eax = 0
        state.unicorn.countdown_stop_point = 2

        # After __countdown (2 -> 1 > 0), Unicorn must defer to VEX for 1 block
        succ_deferred = proj.factory.successors(state)
        self.assertNotEqual(succ_deferred.sort, "Unicorn")
        after_vex = succ_deferred.flat_successors[0]
        self.assertEqual(after_vex.unicorn.countdown_stop_point, 1)

        # Once countdown_stop_point reaches 0, symbolic register check still runs
        sym_state = after_vex.copy()
        sym_eax = claripy.BVS("sym_eax", 32)
        sym_state.unicorn.never_concretize.update(sym_eax.variables)
        sym_state.regs.eax = sym_eax
        succ_sym = proj.factory.successors(sym_state)
        self.assertNotEqual(succ_sym.sort, "Unicorn")


if __name__ == "__main__":
    unittest.main()
