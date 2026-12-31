# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from typing import cast

import angr
from angr.state_plugins.loop_data import SimStateLoopData


class TestLoopDataMerge(unittest.TestCase):
    def test_loop_data_state_merge_trip_counts_and_current_loops(self):
        # 0x400000: loop1 (jmp 0x400000)
        # 0x400010: loop2 (jmp 0x400010)
        code = b"\xeb\xfe" + b"\x90" * 14 + b"\xeb\xfe"
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x400000)
        proj.analyses.CFGFast(normalize=True)
        loops = sorted(proj.analyses.LoopFinder().loops, key=lambda lp: lp.entry.addr)
        self.assertEqual(len(loops), 2)
        loop1, loop2 = loops

        # 1) Merging identical loop_data instances succeeds and reports no plugin state change
        s_eq1 = proj.factory.blank_state(addr=0x400000)
        s_eq2 = proj.factory.blank_state(addr=0x400000)
        s_eq1.loop_data.header_trip_counts[0x400000] = [2]
        s_eq2.loop_data.header_trip_counts[0x400000] = [2]
        s_eq1.loop_data.current_loop = [(loop1, [0x400002])]
        s_eq2.loop_data.current_loop = [(loop1, [0x400002])]

        self.assertFalse(s_eq1.loop_data.merge([s_eq2.loop_data], None))
        merged_eq, _, _ = s_eq1.merge(s_eq2)
        self.assertEqual(merged_eq.loop_data.header_trip_counts[0x400000], [2])
        self.assertEqual(len(merged_eq.loop_data.current_loop), 1)

        # 2) Merging divergent trip counts (shorter, equal, and longer activation histories) and active loops
        s1 = proj.factory.blank_state(addr=0x400000)
        s2 = proj.factory.blank_state(addr=0x400000)

        s1.loop_data.back_edge_trip_counts[0x400000] = [5]
        s2.loop_data.back_edge_trip_counts[0x400000] = [4, 3]

        s1.loop_data.header_trip_counts[0x400000] = [6, 2]
        s2.loop_data.header_trip_counts[0x400000] = [5]
        s2.loop_data.header_trip_counts[0x400010] = [3]

        s1.loop_data.current_loop = [(loop1, [])]
        s2.loop_data.current_loop = [(loop1, []), (loop2, [])]

        merged, _, merge_occurred = s1.merge(s2)
        self.assertTrue(merge_occurred)
        self.assertEqual(merged.loop_data.back_edge_trip_counts[0x400000], [4, 5])
        self.assertEqual(merged.loop_data.header_trip_counts[0x400000], [6, 5])
        self.assertEqual(merged.loop_data.header_trip_counts[0x400010], [3])
        self.assertEqual([lp.entry.addr for lp, _ in merged.loop_data.current_loop], [0x400000, 0x400010])

    def test_loop_seer_with_simgr_merge(self):
        # Preheader + loop with an internal symbolic branch that reconverges before the back-edge:
        #   0x400000: nop                 (90)
        #   0x400001: test edi, edi       (85 ff)
        #   0x400003: jz   0x40000a       (74 05)
        #   0x400005: add  eax, 1         (83 c0 01)
        #   0x400008: jmp  0x40000d       (eb 03)
        #   0x40000a: add  eax, 2         (83 c0 02)
        #   0x40000d: sub  ecx, 1         (83 e9 01)
        #   0x400010: jnz  0x400001       (75 ef)
        #   0x400012: ret                 (c3)
        code = b"\x90\x85\xff\x74\x05\x83\xc0\x01\xeb\x03\x83\xc0\x02\x83\xe9\x01\x75\xef\xc3"
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True)

        state = proj.factory.blank_state(
            addr=0x400000,
            add_options={angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.regs.rax = 0
        state.regs.rcx = 5
        state.regs.edi = state.solver.BVS("flag", 32)

        simgr = proj.factory.simulation_manager(state)
        simgr.use_technique(angr.exploration_techniques.LoopSeer(cfg=cfg, bound=2))

        # Step preheader (0x400000 -> 0x400001), branch (0x400005 / 0x40000a), reconverge at 0x40000d
        simgr.step()
        simgr.step()
        simgr.step()
        self.assertEqual([s.addr for s in simgr.stashes["active"]], [0x40000D, 0x40000D])

        # Merging active states with LoopSeer enabled preserves active loop tracking and enforces bound=2
        simgr.merge(stash="active")
        self.assertEqual(len(simgr.stashes["active"]), 1)
        active_loop_data = cast(SimStateLoopData, simgr.stashes["active"][0].loop_data)
        self.assertIsInstance(active_loop_data, SimStateLoopData)
        self.assertEqual(len(active_loop_data.current_loop), 1)

        simgr.run()
        self.assertEqual(len(simgr.stashes["spinning"]), 2)
        self.assertEqual(len(simgr.stashes["deadended"]), 0)
