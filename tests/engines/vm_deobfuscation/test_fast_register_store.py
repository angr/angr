#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.engines.vm_deobfuscation"  # pylint:disable=redefined-builtin

import inspect
import random
import re
import unittest
from unittest import mock

import angr
from angr import claripy
from angr.engines import UberEngine
from angr.engines.vex.heavy import heavy as generic_heavy
from angr.engines.vm_deobfuscation import PushanUberEngine
from angr.engines.vm_deobfuscation import heavy as vm_heavy
from angr.engines.vm_deobfuscation.fast_register_store import NO_FAST_LOAD, fast_register_load, fast_register_store
from angr.state_plugins.inspect import BP_AFTER, BP_BEFORE
from angr.storage.memory_mixins import DefaultListPagesMemory

# mov rax, rdi; add rax, 5; mov ecx, eax; xor bh, bh; push rax; pop rdx; jmp +0
BLOCK = b"\x48\x89\xf8\x48\x83\xc0\x05\x89\xc1\x30\xff\x50\x5a\xeb\x00"


def _state():
    proj = angr.load_shellcode(b"\x90" * 16, arch="amd64", selfmodifying_code=True)
    plugins = {"registers": DefaultListPagesMemory(memory_id="reg", endness=proj.arch.register_endness)}
    return angr.SimState(project=proj, plugins=plugins)


def _norm(v):
    # fresh symbols for unset registers carry a global counter
    return re.sub(r"_\d+_(\d+)\b", r"_N_\1", str(v))


def _attrs(state, prefix):
    return {k: str(v) for k, v in vars(state.inspect.attrs).items() if k.startswith(prefix)}


class TestFastRegisterStore(unittest.TestCase):
    def test_same_as_store_stack(self):
        rng = random.Random(1)
        x = claripy.BVS("x", 64)
        slow, fast = _state(), _state()
        for i in range(300):
            off = rng.choice((16, 24, 32, 40, 184, 192))
            size = rng.choice((1, 2, 4, 8))
            data = (x + i)[size * 8 - 1 : 0] if i % 3 else claripy.BVV(i, size * 8)
            offset = claripy.BVV(off, 32) if i % 2 else off
            slow.registers.store(offset, data, action=None, inspect=True)
            assert fast_register_store(fast, offset, data, True)
            assert _attrs(slow, "reg_write") == _attrs(fast, "reg_write")
            r_slow = slow.registers.load(offset, size, action=None, inspect=True)
            r_fast = fast_register_load(fast, offset, size, True)
            assert r_fast is not NO_FAST_LOAD
            assert r_slow is r_fast or str(r_slow) == str(r_fast)
            assert _attrs(slow, "reg_read") == _attrs(fast, "reg_read")
        for off in (16, 24, 32, 40, 184, 192):
            assert _norm(slow.registers.load(off, 8, inspect=False)) == _norm(
                fast.registers.load(off, 8, inspect=False)
            )

    def test_falls_back(self):
        state = _state()
        hits = []
        state.inspect.b("reg_write", when=BP_BEFORE, action=lambda s: hits.append(1))
        assert not fast_register_store(state, 16, claripy.BVV(1, 64), True)
        state.inspect.b("reg_read", when=BP_AFTER, action=lambda s: hits.append(2))
        assert fast_register_load(state, 16, 8, True) is NO_FAST_LOAD
        # symbolic offsets and non-default memories take the normal path
        assert not fast_register_store(_state(), claripy.BVS("o", 32), claripy.BVV(1, 64), True)
        proj = angr.load_shellcode(b"\x90" * 16, arch="amd64", selfmodifying_code=True)
        assert not fast_register_store(proj.factory.blank_state(), 16, claripy.BVV(1, 64), True)


class TestEngines(unittest.TestCase):
    def _step(self, engine_cls):
        proj = angr.load_shellcode(BLOCK, "amd64", load_address=0x1000, selfmodifying_code=True)
        plugins = {"registers": DefaultListPagesMemory(memory_id="reg", endness=proj.arch.register_endness)}
        state = proj.factory.blank_state(addr=0x1000, plugins=plugins)
        assert type(state.registers) is DefaultListPagesMemory
        state.regs.rdi = claripy.BVS("arg", 64, explicit_name=True)
        state.regs.rbx = claripy.BVS("rbx", 64, explicit_name=True)
        loads, stores = [], []

        def load(*args):
            r = fast_register_load(*args)
            loads.append(r is not NO_FAST_LOAD)
            return r

        def store(*args):
            r = fast_register_store(*args)
            stores.append(r)
            return r

        with (
            mock.patch.object(vm_heavy, "fast_register_load", load),
            mock.patch.object(vm_heavy, "fast_register_store", store),
        ):
            (succ,) = engine_cls(proj).process(state).flat_successors
        regs = {name: str(succ.registers.load(name)) for name in ("rax", "rbx", "rcx", "rdx", "rsp", "rip", "cc_op")}
        return regs, loads, stores

    def test_uber_engine_gives_the_same_registers(self):
        slow, slow_loads, slow_stores = self._step(UberEngine)
        fast, fast_loads, fast_stores = self._step(PushanUberEngine)
        assert slow == fast
        assert slow["rdx"] == "<BV64 arg + 0x5>"
        assert not slow_loads and not slow_stores
        assert fast_loads and all(fast_loads)
        assert fast_stores and all(fast_stores)

    def test_generic_engine_does_not_know_the_shortcut(self):
        assert "fast_register" not in inspect.getsource(generic_heavy)


if __name__ == "__main__":
    unittest.main()
