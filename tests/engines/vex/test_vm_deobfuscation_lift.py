#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from unittest import mock

import angr
from angr.analyses.vm_deobfuscation.engine_selection import vm_default_engine
from angr.engines import UberEngine
from angr.engines.vm_deobfuscation import PushanUberEngine
from angr.engines.vm_deobfuscation.context import vm_context

PLAIN = b"\x90\xeb\x00\x90"  # nop; jmp +0; nop
# nop; movzx ax, cx in the `66 0f b7` form that libVEX does not decode; nop; jmp +0; nop
NODECODE = b"\x90\x66\x0f\xb7\xc1\x90\xeb\x00\x90"


def _step(code: bytes, vm_deobfuscation: bool, engine=PushanUberEngine):
    proj = angr.load_shellcode(code, arch="amd64", load_address=0x1000, engine=engine, selfmodifying_code=True)
    vm_context(proj).active = vm_deobfuscation
    engine = proj.factory.default_engine
    state = proj.factory.blank_state(addr=0x1000)
    with mock.patch.object(engine, "lift_vex", wraps=engine.lift_vex) as lift_vex:
        succ = proj.factory.successors(state).all_successors[0]
    return succ, lift_vex.call_count


class TestBlockSizeLimit(unittest.TestCase):
    # 80 instructions of `mov rax, imm64`, 800 bytes
    CODE = b"\x48\xb8" + b"\x11" * 8

    def _block_size(self, engine, **kwargs):
        proj = angr.load_shellcode(
            self.CODE * 80, arch="amd64", load_address=0x1000, engine=engine, selfmodifying_code=True
        )
        return proj.factory.block(0x1000, **kwargs).vex.size

    def test_stock_engine_limits_blocks_to_400_bytes(self):
        assert self._block_size(UberEngine) == 400
        assert self._block_size(UberEngine, size=600) == 400

    def test_vm_engine_limits_blocks_to_700_bytes(self):
        assert self._block_size(PushanUberEngine) == 700
        assert self._block_size(PushanUberEngine, size=600) == 600

    def test_vm_analyses_lift_on_the_vm_engine(self):
        proj = angr.load_shellcode(self.CODE * 80, arch="amd64", load_address=0x1000, selfmodifying_code=True)
        with vm_default_engine(proj):
            assert proj.factory.block(0x1000).size == 700
        assert proj.factory.block(0x1000).size == 400


class TestVMDeobfuscationLift(unittest.TestCase):
    def test_stock_step_lifts_once(self):
        succ, lifts = _step(PLAIN, False)
        assert succ.addr == 0x1003
        assert "cur_bbl" not in succ.globals
        assert lifts == 1

    def test_stock_step_keeps_nodecode(self):
        succ, lifts = _step(NODECODE, False)
        assert succ.addr == 0x1001
        assert succ.history.jumpkind == "Ijk_NoDecode"
        assert "cur_bbl" not in succ.globals
        assert lifts == 1
        assert succ.solver.eval(succ.memory.load(0x1000, len(NODECODE)), cast_to=bytes) == NODECODE

    def test_engine_without_the_mixin(self):
        succ, lifts = _step(NODECODE, True, engine=UberEngine)
        assert succ.addr == 0x1001
        assert succ.history.jumpkind == "Ijk_NoDecode"
        assert "cur_bbl" not in succ.globals
        assert lifts == 1

    def test_vm_deobfuscation_sets_cur_bbl(self):
        succ, _ = _step(PLAIN, True)
        assert succ.addr == 0x1003
        assert succ.globals["cur_bbl"].addr == 0x1000

    def test_vm_deobfuscation_relifts_nodecode(self):
        succ, _ = _step(NODECODE, True)
        assert succ.addr == 0x1008
        assert succ.history.jumpkind == "Ijk_Boring"
        assert succ.globals["cur_bbl"].addr == 0x1000
        assert succ.solver.eval(succ.memory.load(0x1000, len(NODECODE)), cast_to=bytes) == NODECODE


if __name__ == "__main__":
    unittest.main()
