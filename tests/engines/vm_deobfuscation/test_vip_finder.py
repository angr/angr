#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.engines.vm_deobfuscation"  # pylint:disable=redefined-builtin

import unittest
from unittest import mock

import angr
from angr import claripy
from angr.analyses.vm_deobfuscation.vm_deobfuscation import AndingSimSolver
from angr.engines import UberEngine
from angr.engines.vm_deobfuscation import PushanUberEngine, VMPointerTrackingMixin
from angr.engines.vm_deobfuscation.context import vm_context
from angr.engines.vm_deobfuscation.vpc_labels import branch_arm_vpc, instance_vpc

BASE = 0x400000
STRIDE = 1 << 48
RSI = (64, 8)
RDI = (72, 8)


class TestVipHelpers(unittest.TestCase):
    def test_entropy(self):
        engine = angr.load_shellcode(
            b"\x90", "amd64", engine=PushanUberEngine, selfmodifying_code=True
        ).factory.default_engine
        assert engine._calc_entropy(b"") == 0
        assert engine._calc_entropy(b"\x00" * 16) == 0.0
        assert engine._calc_entropy(b"\x00\x01" * 8) == 1.0
        assert engine._calc_entropy(b"aabc") == 1.5
        assert engine._calc_entropy(bytes(range(256))) == 8.0
        # an explicit size replaces the length of the data
        assert engine._calc_entropy(b"abcd", 8) == 1.5

    def test_register_names_amd64(self):
        proj = angr.load_shellcode(b"\x90", "amd64", engine=PushanUberEngine, selfmodifying_code=True)
        engine = proj.factory.default_engine
        names = ["rsi", "esi", "si", "sil", "r11d", "ah", None]
        assert [engine._vip_canonical_reg_name(n) for n in names] == ["rsi", "rsi", "rsi", "rsi", "r11", "rax", None]
        assert engine._vip_reg_name_from_tup(proj.arch.registers["rsi"]) == "rsi"
        assert engine._vip_reg_name_from_tup(proj.arch.registers["esi"]) == "rsi"
        assert engine._vip_reg_name_from_tup((9999, 8)) is None

    def test_register_names_x86(self):
        proj = angr.load_shellcode(b"\x90", "x86", engine=PushanUberEngine, selfmodifying_code=True)
        engine = proj.factory.default_engine
        names = ["si", "AH", "ebp", "bpl"]
        assert [engine._vip_canonical_reg_name(n) for n in names] == ["esi", "eax", "ebp", "ebp"]
        assert engine._vip_reg_name_from_tup(proj.arch.registers["si"]) == "esi"

    def test_branch_arm_vpc(self):
        proj = angr.load_shellcode(b"\x90", "amd64", selfmodifying_code=True)
        taken = branch_arm_vpc(proj, 0x1000, True, 0x500)
        assert taken == STRIDE + 0x500
        assert branch_arm_vpc(proj, 0x1000, False, 0x500) == 2 * STRIDE + 0x500
        assert branch_arm_vpc(proj, 0x1000, True, 0x500) == taken
        assert branch_arm_vpc(proj, 0x1000, True, None) == STRIDE
        assert vm_context(proj).composite_vpc_values == {STRIDE, STRIDE + 0x500, 2 * STRIDE + 0x500}

    def test_instance_vpc(self):
        proj = angr.load_shellcode(b"\x90", "amd64", selfmodifying_code=True)
        label = instance_vpc(proj, 0x2000, {1, 2}, 0x500)
        assert label == STRIDE + 0x500
        # the order of the successors does not matter
        assert instance_vpc(proj, 0x2000, [2, 1], 0x500) == label
        assert instance_vpc(proj, 0x2000, {3}, 0x500) == 2 * STRIDE + 0x500
        assert instance_vpc(proj, 0x2000, {3}, 0x600) == STRIDE + 0x600
        # the stand-in VPCs of all kinds share the labels
        assert branch_arm_vpc(proj, 0x1000, True, 0x500) == 3 * STRIDE + 0x500

    def test_engine_without_the_mixin(self):
        engine = angr.load_shellcode(b"\x90", "amd64", selfmodifying_code=True).factory.default_engine
        assert type(engine) is UberEngine
        assert not hasattr(engine, "find_vip")
        assert not hasattr(engine, "find_ctf_vpc")

    def test_replaced_find_vip(self):
        # some evaluation scripts replace `VMPointerTrackingMixin.find_vip`
        proj = angr.load_shellcode(b"\x90\xc3", "amd64", engine=PushanUberEngine, selfmodifying_code=True)
        vm_context(proj).start_deobfuscation_immediately = True
        state = proj.factory.blank_state(addr=0)
        globals_ = {"vm_graph_exploration": True, "use_vip_finder": True, "start_deobfuscation": False}
        for key, value in {**globals_, "last_change_time": 0, "cur_bbl": proj.factory.block(0)}.items():
            state.globals[key] = value
        calls = []
        with mock.patch.object(VMPointerTrackingMixin, "find_vip", lambda self, **kwargs: calls.append(kwargs)):
            proj.factory.successors(state)
        assert len(calls) == 2
        assert set(calls[0]) == {"probe_stmt_idx"}
        assert calls[1] == {}


class TestFindVip(unittest.TestCase):
    def setUp(self):
        bytecode = bytes((i * 167 + 13) % 256 for i in range(0x400))
        self.proj = angr.load_shellcode(
            b"\x90" * 0x100 + bytecode + b"\x00" * 0x200,
            "amd64",
            load_address=BASE,
            engine=PushanUberEngine,
            selfmodifying_code=True,
        )
        vm_context(self.proj).byte_code_regions = [(BASE + 0x100, BASE + 0x4FF)]
        vm_context(self.proj).min_entropy_threshold = 5.0
        self.state = self.proj.factory.blank_state()
        self.solver = AndingSimSolver(claripy.SolverReplacement(auto_replace=False))
        self.state.register_plugin("partial_symbolic_constraint_solver", self.solver)
        for reg in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11"):
            setattr(self.state.regs, reg, 0)
        self.state.regs.rsp = 0x7FFFF000
        for key, value in {"cur_vm_reg": None, "cur_vm_vpc": None, "vpc": None, "prev_candidate_vips": {}}.items():
            self.state.globals[key] = value
        self.state.globals["last_change_time"] = 2
        self.engine = self.proj.factory.default_engine
        self.engine.state = self.state

    def _find_vip(self, **regs):
        for reg, value in regs.items():
            setattr(self.state.regs, reg, value)
        self.engine.find_vip()
        g = self.state.globals
        candidates = {reg: tuple(sorted(addrs)) for reg, addrs in g["prev_candidate_vips"].items()}
        return g["cur_vm_reg"], g["cur_vm_vpc"], g["vpc"], g["last_change_time"], candidates

    def test_single_candidate_is_followed(self):
        assert self._find_vip(rsi=BASE + 0x200) == (RSI, BASE + 0x200, BASE + 0x200, 2, {RSI: (BASE + 0x200,)})
        assert self._find_vip(rsi=BASE + 0x204) == (RSI, BASE + 0x204, BASE + 0x204, 2, {RSI: (BASE + 0x204,)})

    def test_current_register_wins_over_a_second_candidate(self):
        self._find_vip(rsi=BASE + 0x200)
        both = {RSI: (BASE + 0x200,), RDI: (BASE + 0x300,)}
        assert self._find_vip(rdi=BASE + 0x300) == (RSI, BASE + 0x200, BASE + 0x200, 2, both)
        both[RSI] = (BASE + 0x208,)
        assert self._find_vip(rsi=BASE + 0x208) == (RSI, BASE + 0x208, BASE + 0x208, 0, both)

    def test_two_valued_register_gets_a_composite_vpc(self):
        self._find_vip(rsi=BASE + 0x200)
        x = claripy.BVS("x", 64)
        self.solver.add(claripy.Or(x == BASE + 0x210, x == BASE + 0x310))
        # the first two-valued arrival has no two-valued predecessor, so the VPC stays
        assert self._find_vip(rsi=x) == (RSI, BASE + 0x200, BASE + 0x200, 2, {RSI: (BASE + 0x210, BASE + 0x310)})
        composite = 2 * BASE + 0x214 + 0x314
        pair = {RSI: (BASE + 0x214, BASE + 0x314)}
        assert self._find_vip(rsi=x + 4) == (RSI, composite, composite, 2, pair)
        assert composite in vm_context(self.proj).composite_vpc_values

    def test_value_outside_the_bytecode_is_not_a_candidate(self):
        self._find_vip(rsi=BASE + 0x200)
        assert self._find_vip(rsi=BASE + 0x5F0) == (RSI, BASE + 0x200, BASE + 0x200, 2, {})


if __name__ == "__main__":
    unittest.main()
