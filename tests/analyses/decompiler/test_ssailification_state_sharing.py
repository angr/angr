#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest
from unittest import mock

import archinfo

import angr
from angr.ailment.expression import Register
from angr.analyses import Decompiler
from angr.analyses.decompiler.ssailification.traversal import TraversalAnalysis
from angr.analyses.decompiler.ssailification.traversal_state import TraversalState

# a counting loop with a diamond inside:
#   push rbx; mov ebx, edi; xor eax, eax
#   loop: test ebx, ebx; je end; test bl, 1; je even; add eax, ebx; jmp next
#   even: sub eax, 1
#   next: dec ebx; jmp loop
#   end:  pop rbx; ret
LOOP_DIAMOND = bytes.fromhex("5389fb31c085db7410f6c3017404 01d8eb0383e801ffcbebec5bc3".replace(" ", ""))


def _snapshot(state: TraversalState):
    return (
        dict(state.register_defs),
        dict(state.register_bases),
        dict(state.register_blackout),
        {k: frozenset(v) for k, v in state.live_registers.items()},
        frozenset(state.pending_ptr_defines_nonlocal_live),
    )


class TestSsailificationStateSharing(unittest.TestCase):
    def test_copy_is_independent(self):
        d0, d1, d2 = (Register(i, 16, 64) for i in range(3))
        state = TraversalState(archinfo.ArchAMD64(), None)
        state.register_defs[16] = frozenset({d0})
        state.register_bases[16] = (16, 8)
        state.register_blackout[24] = frozenset()
        state.live_registers[16] = {(None, 1)}
        before = _snapshot(state)

        copied = state.copy()
        copied.register_defs[16] |= {d1}
        copied.register_defs[32] = frozenset({d2})
        copied.register_bases[17] = (16, 1)
        copied.register_blackout.pop(24)
        copied.live_registers[40] = set()
        copied.pending_ptr_defines_nonlocal_live.add(-8)
        copied.merge(copied.copy())

        assert _snapshot(state) == before

    def test_recorded_start_states_are_not_mutated(self):
        recorded: list[tuple[TraversalState, tuple]] = []
        orig = TraversalAnalysis._record_start_state

        def record(self, node, state):
            r = orig(self, node, state)
            if r:
                recorded.append((state, _snapshot(state)))
            return r

        proj = angr.load_shellcode(LOOP_DIAMOND, "AMD64", load_address=0x400000, start_offset=0)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
        with mock.patch.object(TraversalAnalysis, "_record_start_state", record):
            dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x400000], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert recorded
        for state, snap in recorded:
            assert _snapshot(state) == snap

    def test_initial_state_of_a_looping_entry_is_not_mutated(self):
        initial: list[tuple[TraversalState, tuple]] = []
        orig = TraversalAnalysis._initial_abstract_state

        def init(self):
            state = orig(self)
            initial.append((state, _snapshot(state)))
            return state

        # loop: dec edi; jne loop; mov eax, edi; ret
        proj = angr.load_shellcode(bytes.fromhex("ffcf75fc89f8c3"), "AMD64", load_address=0x400000, start_offset=0)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
        with (
            mock.patch.object(TraversalAnalysis, "_initial_abstract_state", init),
            mock.patch.object(TraversalAnalysis, "_record_start_state", lambda self, node, state: False),
        ):
            proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x400000], cfg=cfg)
        assert initial
        for state, snap in initial:
            assert _snapshot(state) == snap


if __name__ == "__main__":
    unittest.main()
