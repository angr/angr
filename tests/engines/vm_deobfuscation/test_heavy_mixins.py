#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.engines.vm_deobfuscation"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy
from angr.engines import UberEngine
from angr.engines.vex.heavy import dirty
from angr.engines.vm_deobfuscation import PushanUberEngine
from angr.engines.vm_deobfuscation.context import vm_context
from angr.engines.vm_deobfuscation.dirty import VM_DIRTY_HELPERS
from angr.state_plugins.solver import SimSolver

HOOKED = 0x500000
TARGET = 0x3000

# (engine, `vm_context(project).active`, whether the step takes the VM deobfuscation branches)
CASES = [
    (UberEngine, False, False),
    (UberEngine, True, False),
    (PushanUberEngine, False, False),
    (PushanUberEngine, True, True),
]


def _step(code, arch, engine, flag, **regs):
    proj = angr.load_shellcode(code + b"\x90", arch, load_address=0x1000, engine=engine, selfmodifying_code=True)
    vm_context(proj).active = flag
    proj.hook(HOOKED, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
    state = proj.factory.blank_state(addr=0x1000)
    for reg, value in regs.items():
        setattr(state.regs, reg, value)
    x = regs.get("rdi")
    if x is not None:
        state.register_plugin("partial_symbolic_constraint_solver", SimSolver(claripy.SolverReplacement()))
        state.partial_symbolic_constraint_solver.add(x == TARGET)
    return proj.factory.successors(state, num_inst=1).flat_successors[0]


class TestVMHeavyMixins(unittest.TestCase):
    def test_rdtsc(self):
        for arch in ("amd64", "x86"):
            for engine, flag, vm in CASES:
                succ = _step(b"\x0f\x31", arch, engine, flag)
                if vm:
                    assert succ.solver.eval_one(succ.regs.eax) == 0x1064CF1E
                    assert succ.solver.eval_one(succ.regs.edx) == 0x21328
                else:
                    assert succ.regs.eax.symbolic
                    assert any(name.startswith("RDTSC") for name in succ.regs.eax.variables)

    def test_cpuid(self):
        for engine, flag, vm in CASES:
            succ = _step(b"\x0f\xa2", "amd64", engine, flag, rax=0)
            vendor = succ.solver.eval_one(succ.regs.ebx).to_bytes(4, "little")
            assert vendor == (b"Genu" if vm else b"Angr")

    def test_cpuid_symbolic(self):
        proj = angr.load_shellcode(b"\x0f\xa2\x90", "amd64", engine=PushanUberEngine, selfmodifying_code=True)
        vm_context(proj).active = True
        state = proj.factory.blank_state(addr=0, add_options={angr.options.CPUID_SYMBOLIC})
        succ = proj.factory.successors(state, num_inst=1).flat_successors[0]
        assert succ.regs.ebx.symbolic

    def test_vm_dirty_helpers_cover_the_aliases(self):
        aliases = {
            name
            for name, func in vars(dirty).items()
            if func in (dirty.amd64g_dirtyhelper_RDTSC, dirty.amd64g_dirtyhelper_CPUID_baseline)
            or func is dirty.amd64g_dirtyhelper_CPUID_avx_and_cx16
        }
        assert set(VM_DIRTY_HELPERS) == aliases

    def test_load_from_hooked_address(self):
        for engine, flag, vm in CASES:
            # mov al, byte ptr [0x500000]
            succ = _step(b"\x8a\x04\x25\x00\x00\x50\x00", "amd64", engine, flag)
            byte = succ.memory.load(HOOKED, 1)
            if vm:
                assert succ.solver.eval_one(byte) == 0x48
                assert succ.solver.eval_one(succ.regs.al) == 0x48
            else:
                assert byte.symbolic

    def test_store_to_symbolic_address(self):
        for engine, flag, vm in CASES:
            # mov byte ptr [rdi], al
            succ = _step(b"\x88\x07", "amd64", engine, flag, rdi=claripy.BVS("x", 64), rax=0x41)
            byte = succ.memory.load(TARGET, 1)
            if vm:
                assert not byte.symbolic
                assert byte.concrete_value == 0x41
            else:
                assert byte.symbolic


if __name__ == "__main__":
    unittest.main()
