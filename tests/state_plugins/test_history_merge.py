# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr import sim_options as o
from angr.state_plugins.sim_action import SimActionConstraint, SimActionData
from angr.state_plugins.sim_event import SimEvent


class TestHistoryMerge(unittest.TestCase):
    def test_merge_flattens_recent_events_and_filters_branch_constraints(self):
        # 0x400000: mov rax, rbx; ret
        proj = angr.load_shellcode(b"\x48\x89\xd8\xc3", arch="AMD64", load_address=0x400000)
        base = proj.factory.blank_state(
            addr=0x400000,
            add_options={
                o.TRACK_REGISTER_ACTIONS,
                o.TRACK_CONSTRAINT_ACTIONS,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        sym_x = claripy.BVS("sym_x", 64)
        s1 = base.copy()
        s2 = base.copy()

        s1.regs.rbx = 0x11
        s2.regs.rbx = 0x22

        c1 = sym_x == 1
        c2 = sym_x == 2
        s1_next = proj.factory.successors(s1).flat_successors[0]
        s2_next = proj.factory.successors(s2).flat_successors[0]
        s1_next.add_constraints(c1)
        s2_next.add_constraints(c2)

        merged, _, merge_occurred = s1_next.merge(s2_next)
        self.assertTrue(merge_occurred)
        self.assertFalse(any(isinstance(ev, list) for ev in merged.history.recent_events))
        self.assertTrue(all(isinstance(ev, SimEvent) for ev in merged.history.recent_events))

        reg_actions = [a for a in merged.history.actions if isinstance(a, SimActionData) and a.type == "reg"]
        self.assertGreaterEqual(len(reg_actions), 2)

        raw_branch_constraints = [
            ev
            for ev in merged.history.recent_events
            if isinstance(ev, SimActionConstraint)
            and ev.constraint is not None
            and (ev.constraint.ast is c1 or ev.constraint.ast is c2)
        ]
        self.assertEqual(len(raw_branch_constraints), 0)
        all_constraints = [ev for ev in merged.history.recent_events if isinstance(ev, SimActionConstraint)]
        self.assertGreaterEqual(len(all_constraints), 1)
