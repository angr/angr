#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import types
import unittest

import angr
from angr.engines.vm_deobfuscation import VMPointerTrackingMixin


class _Eng:
    pass


for _name in ("_vip_popped_regs", "_vip_block_reg_writes", "_vip_canonical_reg_name", "_ctf_canonical_reg_name"):
    setattr(_Eng, _name, getattr(VMPointerTrackingMixin, _name))


def _eng(arch, code, popped=()):
    proj = angr.load_shellcode(code, arch, load_address=0x1000, selfmodifying_code=True)
    eng = _Eng()
    eng.project = proj
    eng.state = types.SimpleNamespace(globals={"cur_bbl": proj.factory.block(0x1000), "vip_popped_regs": popped})
    return eng


class TestVipPoppedRegs(unittest.TestCase):
    def test_amd64_vm_exit(self):
        # pop rsi; pop rax; lea r8, [rax-1]; pop rbx; mov ebx, ecx; xchg r12d, ebp; pop rdx
        eng = _eng("amd64", bytes.fromhex("5e584c8d40ff5b89cb4487e55a"), popped=frozenset({"rbp", "rdi"}))
        assert eng._vip_popped_regs() == {"rsi", "rax", "rdi", "rdx"}
        # before the mov, rbx still holds its popped value
        assert eng._vip_popped_regs(0x1000 + 7) == {"rsi", "rax", "rbx", "rbp", "rdi"}
        assert eng._vip_popped_regs(0x1000) == {"rbp", "rdi"}

    def test_i386_partial_write(self):
        # pop esi; mov si, ax; pop edi; inc edi
        # a 16-bit write keeps most of the popped value
        eng = _eng("x86", bytes.fromhex("5e6689c65f47"))
        assert eng._vip_popped_regs() == {"esi"}
        assert eng._vip_popped_regs(0x1000 + 5) == {"esi", "edi"}

    def test_amd64_partial_write(self):
        # pop rcx; and cl, 5; dec ch; mov ecx, eax
        eng = _eng("amd64", bytes.fromhex("5980e105fecd89c1"))
        assert eng._vip_popped_regs(0x1000 + 6) == {"rcx"}
        assert eng._vip_popped_regs() == set()

    def test_amd64_jump_target(self):
        # In CNIC init_alloc_helper, `jmp rcx` dispatches to 0x4c070. `rol cx, cl` and `xadd cl, bh` keep that
        # handler address in rcx, so rcx never becomes the VIP. `lea rcx, [rax-1]` replaces the handler address.
        eng = _eng("amd64", bytes.fromhex("ffe1"))
        assert eng._vip_popped_regs() == {"rcx"}
        eng = _eng("amd64", bytes.fromhex("66d3c10fc0f9488d48ff"), popped=frozenset({"rcx"}))
        assert eng._vip_popped_regs(0x1000 + 6) == {"rcx"}
        assert eng._vip_popped_regs() == set()


if __name__ == "__main__":
    unittest.main()
