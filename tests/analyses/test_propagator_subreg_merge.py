# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr.knowledge_plugins.propagations.states import PropagatorState, PropagatorVEXState
from angr.storage.memory_object import SimLabeledMemoryObject


class TestPropagatorSubregMergeAndITE(unittest.TestCase):
    def test_subregister_top_merge_reaches_fixed_point(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        rax_off, rax_sz = proj.arch.registers["rax"]
        eax_off, eax_sz = proj.arch.registers["eax"]

        s_top = PropagatorVEXState.initial_state(proj, store_tops=True)
        s_sub = PropagatorVEXState.initial_state(proj, store_tops=True)
        s_top.store_register(rax_off, rax_sz, s_top.top(64))
        s_sub.store_register(eax_off, eax_sz, claripy.BVV(0, 32))

        # Joining TOP_64 with sub-register BVV(0, 32) keeps s_top at TOP without reporting a false change
        j_from_top, changed_top = s_top.merge(s_sub)
        self.assertFalse(changed_top)
        self.assertTrue(PropagatorState.is_top(j_from_top.load_register(rax_off, rax_sz)))

        # Joining BVV(0, 32) with TOP_64 transitions non-TOP -> TOP once, then converges on subsequent merges
        j_from_sub, changed_first = s_sub.merge(s_top)
        self.assertTrue(changed_first)
        _, changed_retry_top = j_from_sub.merge(s_top)
        _, changed_retry_sub = j_from_sub.merge(s_sub)
        self.assertFalse(changed_retry_top)
        self.assertFalse(changed_retry_sub)

        # Stack local variable sub-slice TOP merge also converges cleanly
        s_top.store_local_variable(0x10, 8, s_top.top(64), proj.arch.memory_endness)
        s_sub.store_local_variable(0x10, 4, claripy.BVV(5, 32), proj.arch.memory_endness)
        j_stack, stack_changed = s_sub.merge(s_top)
        self.assertTrue(stack_changed)
        _, stack_retry = j_stack.merge(s_top)
        self.assertFalse(stack_retry)

    def test_vex_propagator_folds_constant_and_identical_ite(self):
        # 1) Constant true & false conditions via cmovz / cmovnz:
        #    xor eax, eax; mov ebx, 0x11; mov ecx, 0x22; cmovz edx, ebx; cmovnz esi, ebx; ret
        #    (with esi pre-initialized to 0x33)
        code_const = (
            b"\x31\xc0"  # xor eax, eax (ZF=1)
            b"\xbb\x11\x00\x00\x00"  # mov ebx, 0x11
            b"\xb9\x22\x00\x00\x00"  # mov ecx, 0x22
            b"\xba\x33\x00\x00\x00"  # mov edx, 0x33
            b"\xbe\x44\x00\x00\x00"  # mov esi, 0x44
            b"\x0f\x44\xd3"  # cmovz edx, ebx -> 0x11 (true branch)
            b"\x0f\x45\xf3"  # cmovnz esi, ebx -> 0x44 (false branch)
            b"\xc3"
        )
        proj1 = angr.load_shellcode(code_const, arch="AMD64", load_address=0x400000)
        cfg1 = proj1.analyses.CFGFast()
        func1 = cfg1.kb.functions[0x400000]
        prop1 = proj1.analyses.Propagator(func=func1, only_consts=False)
        assert prop1.model is not None and prop1.model.states
        final1 = next(iter(prop1.model.states.values()))
        rdx_off, rdx_sz = proj1.arch.registers["rdx"]
        rsi_off, rsi_sz = proj1.arch.registers["rsi"]
        self.assertEqual(final1.load_register(rdx_off, rdx_sz).concrete_value, 0x11)
        self.assertEqual(final1.load_register(rsi_off, rsi_sz).concrete_value, 0x44)

        # 2) Unknown condition (test edi, edi) with identical arms (mov ebx, 0x55; mov edx, 0x55; cmovz edx, ebx)
        #    folds to 0x55, whereas distinct arms (mov ecx, 0x66; cmovz ecx, ebx) widen to TOP.
        code_arms = (
            b"\x85\xff"  # test edi, edi (unknown ZF)
            b"\xbb\x55\x00\x00\x00"  # mov ebx, 0x55
            b"\xba\x55\x00\x00\x00"  # mov edx, 0x55
            b"\xb9\x66\x00\x00\x00"  # mov ecx, 0x66
            b"\x0f\x44\xd3"  # cmovz edx, ebx -> 0x55 == 0x55 -> 0x55
            b"\x0f\x44\xcb"  # cmovz ecx, ebx -> 0x55 != 0x66 -> TOP
            b"\xc3"
        )
        proj2 = angr.load_shellcode(code_arms, arch="AMD64", load_address=0x400000)
        cfg2 = proj2.analyses.CFGFast()
        func2 = cfg2.kb.functions[0x400000]
        prop2 = proj2.analyses.Propagator(func=func2, only_consts=False)
        assert prop2.model is not None and prop2.model.states
        final2 = next(iter(prop2.model.states.values()))
        rcx_off, rcx_sz = proj2.arch.registers["rcx"]
        self.assertEqual(final2.load_register(rdx_off, rdx_sz).concrete_value, 0x55)
        self.assertTrue(PropagatorState.is_top(final2.load_register(rcx_off, rcx_sz)))

    def test_labeled_top_mo_cmp_and_distinct_concrete_merge(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        mo_a = SimLabeledMemoryObject(PropagatorState.top(64), 0, endness="Iend_LE", label={"k": 1})
        mo_b = SimLabeledMemoryObject(PropagatorState.top(32), 0, endness="Iend_LE", label={"k": 1})
        mo_c = SimLabeledMemoryObject(PropagatorState.top(32), 0, endness="Iend_LE", label={"k": 2})
        self.assertTrue(PropagatorState._mo_cmp(mo_a, mo_b, 0, 4))
        self.assertFalse(PropagatorState._mo_cmp(mo_a, mo_c, 0, 4))
        s1 = PropagatorVEXState.initial_state(proj, store_tops=True)
        s2 = PropagatorVEXState.initial_state(proj, store_tops=True)
        s1._registers.store(16, PropagatorState.top(64), size=8, label={"k": 1})
        s2._registers.store(16, PropagatorState.top(64), size=8, label={"k": 2})
        _, changed_lbl = s1.merge(s2)
        self.assertTrue(changed_lbl)
