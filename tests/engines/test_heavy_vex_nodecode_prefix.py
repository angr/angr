# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from unittest.mock import patch

import pyvex

import angr
from angr.engines import UberEngine
from angr.errors import SimIRSBNoDecodeError


class TestHeavyVexNoDecodePrefix(unittest.TestCase):
    def test_compound_block_executes_valid_prefix_and_reports_exact_nodecode_addr(self):
        # 0x1000: add rax, 5 (48 83 c0 05)
        # 0x1004: add rbx, 3 (48 83 c3 03)
        # 0x1008: 0x06 (push es - invalid in 64-bit mode, triggers Ijk_NoDecode)
        code = b"\x48\x83\xc0\x05\x48\x83\xc3\x03\x06\xc3"
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x1000)
        state = proj.factory.blank_state(addr=0x1000)
        state.regs.rax = 10
        state.regs.rbx = 20

        # Simulate libvex rolling back the compound IRSB to size=0, jumpkind=Ijk_NoDecode when lifting >2 instructions,
        # verifying _lift_decodable_prefix binary-searches both valid (mid=2) and invalid (mid=3) probes.
        engine = UberEngine(proj)
        orig_lift_vex = engine.lift_vex
        rollback_irsb = pyvex.lift(b"\x06", 0x1000, proj.arch, max_bytes=1, max_inst=1)
        self.assertEqual(rollback_irsb.size, 0)
        self.assertEqual(rollback_irsb.jumpkind, "Ijk_NoDecode")

        def lift_with_compound_rollback(*args, **kwargs):
            n = kwargs.get("num_inst")
            if kwargs.get("addr") == 0x1000 and (n is None or n > 2):
                return rollback_irsb
            return orig_lift_vex(*args, **kwargs)

        with patch.object(engine, "lift_vex", side_effect=lift_with_compound_rollback):
            succ1 = engine.process(state, num_inst=4)

        self.assertEqual(len(succ1.flat_successors), 1)
        mid_state = succ1.flat_successors[0]
        self.assertEqual(mid_state.addr, 0x1008)
        self.assertEqual(mid_state.solver.eval(mid_state.regs.rax), 15)
        self.assertEqual(mid_state.solver.eval(mid_state.regs.rbx), 23)

        with self.assertRaises(SimIRSBNoDecodeError) as ctx:
            proj.factory.successors(mid_state)
        self.assertIn("0x1008", str(ctx.exception))

        # Hooking the exact undecodable address announced in the error now works seamlessly
        proj.hook(0x1008, lambda s: setattr(s.regs, "rcx", 0x99), length=1)
        succ2 = proj.factory.successors(mid_state)
        after_hook = succ2.flat_successors[0]
        self.assertEqual(after_hook.addr, 0x1009)
        self.assertEqual(after_hook.solver.eval(after_hook.regs.rcx), 0x99)

    def test_first_instruction_nodecode_still_raises_immediately_and_respects_num_inst_bound(self):
        proj = angr.load_shellcode(b"\x06\x90", arch="AMD64", load_address=0x2000)
        state = proj.factory.blank_state(addr=0x2000)
        with self.assertRaises(SimIRSBNoDecodeError) as ctx:
            proj.factory.successors(state, num_inst=4)
        self.assertIn("0x2000", str(ctx.exception))
