from __future__ import annotations

from angr import claripy
from angr.engines.vex.heavy import dirty


def amd64g_dirtyhelper_RDTSC(state):  # pylint:disable=unused-argument
    # A protector that times itself must see a fixed value. Otherwise every run explores a new path.
    return claripy.BVV(0x213281064CF1E, 64), []


def amd64g_dirtyhelper_CPUID(state, _, hasF16C=None, hasRDRAND=None, hasRDSEED=None):  # pylint:disable=unused-argument
    if "CPUID_SYMBOLIC" in state.options:
        return dirty.amd64g_dirtyhelper_CPUID_baseline(state, _)

    old_eax = state.regs.rax[31:0]

    def SET_ABCD(a, b, c, d, condition):
        cond = old_eax == condition
        state.registers.store("rax", a, size=8, condition=cond)
        state.registers.store("rbx", b, size=8, condition=cond)
        state.registers.store("rcx", c, size=8, condition=cond)
        state.registers.store("rdx", d, size=8, condition=cond)

    # protectors branch on the vendor string and on feature bits, so we answer as a real Skylake
    SET_ABCD(0x00000010, 0x756E6547, 0x6C65746E, 0x49656E69, 0)
    SET_ABCD(0x000906ED, 0x00010800, 0xDEDA220B, 0x178BFBFF, 1)
    SET_ABCD(0x00000000, 0x00842421, 0x00000000, 0x30000400, 7)
    return None, []


# the name of a dirty helper -> the function that replaces the dirty helper during VM deobfuscation
VM_DIRTY_HELPERS = {
    "amd64g_dirtyhelper_RDTSC": amd64g_dirtyhelper_RDTSC,
    "x86g_dirtyhelper_RDTSC": amd64g_dirtyhelper_RDTSC,
    "amd64g_dirtyhelper_CPUID_baseline": amd64g_dirtyhelper_CPUID,
    "amd64g_dirtyhelper_CPUID_avx_and_cx16": amd64g_dirtyhelper_CPUID,
    "amd64g_dirtyhelper_CPUID_avx2": amd64g_dirtyhelper_CPUID,
    "amd64g_dirtyhelper_CPUID_avx512_KNL": amd64g_dirtyhelper_CPUID,
    "amd64g_dirtyhelper_CPUID_avx512_SKX": amd64g_dirtyhelper_CPUID,
}
