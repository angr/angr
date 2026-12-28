# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr import sim_options as o
from angr.errors import SimUnicornError
from angr.state_plugins import unicorn_engine


@unittest.skipUnless(unicorn_engine.unicornlib.available, "unicorn is not available")
class TestUnicornX86Sync(unittest.TestCase):
    def test_x86_64_and_i386_hlt_rewinds_post_incremented_ip(self):
        # Unicorn 2.x advances RIP/EIP past the 1-byte hlt (0xF4) instruction before stopping
        # with STOP_NOSTART. Verify finish() detects 0xF4 at ip - 1, rewinds state.ip to the
        # hlt address, and classifies the stop as STOP_HLT rather than raising SimUnicornError.
        for arch in ("AMD64", "X86"):
            code = b"\xeb\x00\xf4\x90"  # 0x10000: jmp 0x10002; 0x10002: hlt; 0x10003: nop
            proj = angr.load_shellcode(code, arch=arch, load_address=0x10000)
            state = proj.factory.blank_state(
                addr=0x10000,
                add_options=o.unicorn
                | {
                    o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                    o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
                },
            )
            succ = proj.factory.successors(state)
            self.assertEqual(succ.sort, "Unicorn")
            self.assertIn("STOP_HLT", succ.description)
            self.assertEqual(len(succ.flat_successors), 1)
            out_state = succ.flat_successors[0]
            self.assertEqual(out_state.addr, 0x10002)

    def test_stop_nostart_without_hlt_still_raises_sim_unicorn_error(self):
        proj = angr.load_shellcode(b"\x90\x90\x90", arch="AMD64", load_address=0x10000)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn
            | {
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state.unicorn.setup()
        orig_uc_state = state.unicorn._uc_state
        try:
            # Force steps > 0 with STOP_NOSTART while neither [ip] nor [ip - 1] is 0xF4
            class _FakeStopDetails:
                stop_reason = unicorn_engine.StopReason.STOP_NOSTART
                block_addr = 0x10000
                block_size = 1

            class _FakeUcState:
                @staticmethod
                def step():
                    return 1

                @staticmethod
                def get_stop_details():
                    return _FakeStopDetails()

            state.unicorn._uc_state = _FakeUcState()  # type: ignore[assignment]
            state.unicorn.get_regs = lambda _s: setattr(state, "ip", 0x10001)  # type: ignore[method-assign]
            with self.assertRaises(SimUnicornError):
                state.unicorn.finish(None)

            # Also verify direct [ip] == 0xF4 path sets STOP_HLT without rewinding ip
            state.unicorn.time = 0.001
            state.memory.store(0x10001, b"\xf4")
            for fn_name in (
                "disable_symbolic_reg_tracking",
                "get_heap_base",
                "sync",
                "take_transmits",
                "get_concrete_writes_to_reexecute",
                "bbl_addrs",
                "stack_pointers",
                "syscall_count",
                "executed_pages",
            ):
                setattr(
                    _FakeUcState, fn_name, staticmethod(lambda fn=fn_name: 0 if "count" in fn or "base" in fn else [])
                )
            state.unicorn.finish(None)
            self.assertEqual(state.unicorn.stop_reason, unicorn_engine.StopReason.STOP_HLT)
            self.assertEqual(state.addr, 0x10001)
        finally:
            state.unicorn._uc_state = orig_uc_state
            state.unicorn.destroy(None)

    def test_direction_flag_roundtrip_vex_to_unicorn_and_back(self):
        # 1) Setting state.regs.d = -1 (DF=1, as VEX std does) must enter Unicorn with EFLAGS.DF=1
        #    so rep movsb copies backwards, and executing cld inside Unicorn must reset state.regs.d = +1.
        # 0x10000: rep movsb (f3 a4); cld (fc); cpuid (0f a2 -> forces stop after steps=1? use jmp + stoppoint)
        code = (
            b"\xf3\xa4"  # 0x10000: rep movsb
            b"\xfc"  # 0x10002: cld
            b"\xeb\x00"  # 0x10003: jmp 0x10005
            b"\x90"  # 0x10005: nop (stop point)
        )
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x10000)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn
            | {
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state.regs.d = claripy.BVV((1 << 64) - 1, 64)
        state.regs.rsi = 0x20003
        state.regs.rdi = 0x30003
        state.regs.rcx = 4
        state.memory.store(0x20000, b"ABCD")
        state.memory.store(0x30000, b"\x00" * 8)

        succ = proj.factory.successors(state, extra_stop_points={0x10005})
        self.assertEqual(succ.sort, "Unicorn")
        out_state = succ.flat_successors[0]
        copied = out_state.solver.eval(out_state.memory.load(0x30000, 4), cast_to=bytes)
        self.assertEqual(copied, b"ABCD")
        self.assertEqual(out_state.solver.eval(out_state.regs.d), 1)

        # 2) Executing std inside Unicorn must export state.regs.d = -1 (0xffffffffffffffff) back to VEX.
        code_std = b"\xfd\xeb\x00\x90"  # 0x10000: std; jmp 0x10003; 0x10003: nop
        proj_std = angr.load_shellcode(code_std, arch="AMD64", load_address=0x10000)
        state_std = proj_std.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn
            | {
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state_std.regs.d = 1
        succ_std = proj_std.factory.successors(state_std, extra_stop_points={0x10003})
        self.assertEqual(succ_std.sort, "Unicorn")
        out_std = succ_std.flat_successors[0]
        self.assertEqual(out_std.solver.eval(out_std.regs.d), (1 << 64) - 1)
        proj_std32 = angr.load_shellcode(code_std, arch="X86", load_address=0x10000)
        st_std32 = proj_std32.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn | {o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        st_std32.regs.d = 1
        out_std32 = proj_std32.factory.successors(st_std32, extra_stop_points={0x10003}).flat_successors[0]
        self.assertEqual(out_std32.solver.eval(out_std32.regs.d), (1 << 32) - 1)

    def test_symbolic_direction_flag_fallback_and_symreg_tracking(self):
        code = b"\x90\xeb\x00\x90"  # nop; jmp 0x10003; nop
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x10000)

        # Without UNICORN_SYM_REGS_SUPPORT, symbolic d must cleanly fall back to VEX (IRSB)
        state_no_sym = proj.factory.blank_state(
            addr=0x10000,
            add_options=(o.unicorn - {o.UNICORN_SYM_REGS_SUPPORT})
            | {
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state_no_sym.regs.d = claripy.BVS("sym_d", 64)
        succ_fallback = proj.factory.successors(state_no_sym, extra_stop_points={0x10003})
        self.assertEqual(succ_fallback.sort, "IRSB")

        # With UNICORN_SYM_REGS_SUPPORT, symbolic d must be tracked in _symbolic_offsets and preserved
        state_sym = proj.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn
            | {
                o.UNICORN_SYM_REGS_SUPPORT,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        sym_d = claripy.BVS("sym_d_tracked", 64)
        state_sym.regs.d = sym_d
        succ_sym = proj.factory.successors(state_sym, extra_stop_points={0x10003})
        self.assertEqual(succ_sym.sort, "Unicorn")
        self.assertTrue(succ_sym.flat_successors[0].regs.d.symbolic)
