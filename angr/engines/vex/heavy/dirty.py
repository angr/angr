from __future__ import annotations

import logging
import time

from angr import claripy, errors
from angr import sim_options as o

l = logging.getLogger(name=__name__)

#####################
# Dirty calls
#####################

# they return retval, constraints


# Reference:
# http://www-inteng.fnal.gov/Integrated_Eng/GoodwinDocs/pdf/Sys%20docs/PowerPC/PowerPC%20Elapsed%20Time.pdf
# and
# http://www.cap-lore.com/code/TB/
def ppcg_dirtyhelper_MFTB(state):  # pylint:disable=unused-argument
    # TODO: This is an incorrect implementation. Fix it later!
    return claripy.BVV(0x200, 64), []


def ppc32g_dirtyhelper_MFSPR_287(state):  # pylint:disable=unused-argument
    return claripy.BVV(0x200, 32), []


def amd64g_dirtyhelper_RDTSC(state):
    if getattr(state.project, "vm_deobfuscation", False):
        # A protector that times itself must see a fixed value. Otherwise every run explores a new path.
        return claripy.BVV(0x213281064CF1E, 64), []
    if o.USE_SYSTEM_TIMES in state.options:
        val = claripy.BVV(int(time.process_time() * 1000000) + 12345678, 64)
    else:
        val = state.solver.BVS("RDTSC", 64, key=("hardware", "rdtsc"))
    return val, []


x86g_dirtyhelper_RDTSC = amd64g_dirtyhelper_RDTSC

# For all the CPUID helpers: we've implemented the very nice CPUID functions, but we don't use them.
# we claim to be a much dumber cpu than we can support because otherwise we get bogged down doing
# various tasks in the libc initializers.


# Copied basically directly from the vex source
def amd64g_dirtyhelper_CPUID_baseline(state, _):
    if "CPUID_SYMBOLIC" in state.options:
        state.regs.rax = claripy.BVS("cpuid_a", 32).zero_extend(32)
        state.regs.rbx = claripy.BVS("cpuid_b", 32).zero_extend(32)
        state.regs.rcx = claripy.BVS("cpuid_c", 32).zero_extend(32)
        state.regs.rdx = claripy.BVS("cpuid_d", 32).zero_extend(32)
        return None, []

    old_eax = state.regs.rax[31:0]

    def SET_ABCD(a, b, c, d, condition=None):
        if condition is None:
            state.registers.store("rax", a, size=8)
            state.registers.store("rbx", b, size=8)
            state.registers.store("rcx", c, size=8)
            state.registers.store("rdx", d, size=8)
        else:
            cond = old_eax == condition
            state.registers.store("rax", a, size=8, condition=cond)
            state.registers.store("rbx", b, size=8, condition=cond)
            state.registers.store("rcx", c, size=8, condition=cond)
            state.registers.store("rdx", d, size=8, condition=cond)


    if getattr(state.project, "vm_deobfuscation", False):
        # protectors branch on the vendor string and on feature bits, so we answer as a real Skylake
        SET_ABCD(0x00000010, 0x756E6547, 0x6C65746E, 0x49656E69, 0)
        SET_ABCD(0x000906ED, 0x00010800, 0xDEDA220B, 0x178BFBFF, 1)
        SET_ABCD(0x00000000, 0x00842421, 0x00000000, 0x30000400, 7)
        return None, []

    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000)
    SET_ABCD(0x00000001, 0x72676E41, 0x21444955, 0x50432079, 0)
    SET_ABCD(0x00000F5A, 0x01000800, 0x00000000, 0x078BFBFF, 1)
    SET_ABCD(0x80000018, 0x68747541, 0x444D4163, 0x69746E65, 0x80000000)
    SET_ABCD(0x00000F5A, 0x00000505, 0x00000000, 0x21D3FBFF, 0x80000001)
    SET_ABCD(0x20444D41, 0x6574704F, 0x206E6F72, 0x296D7428, 0x80000002)
    SET_ABCD(0x6F725020, 0x73736563, 0x3820726F, 0x00003834, 0x80000003)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x80000004)
    SET_ABCD(0xFF08FF08, 0xFF20FF20, 0x40020140, 0x40020140, 0x80000005)
    SET_ABCD(0x00000000, 0x42004200, 0x04008140, 0x00000000, 0x80000006)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x0000000F, 0x80000007)
    SET_ABCD(0x00003028, 0x00000000, 0x00000000, 0x00000000, 0x80000008)

    return None, []


# Since Valgrind 3.27, these helpers take three extra args (hasF16C, hasRDRAND, hasRDSEED). Our faked
# CPUID reports these features as absent, so the args are accepted but ignored.
def amd64g_dirtyhelper_CPUID_avx_and_cx16(state, _, hasF16C=None, hasRDRAND=None, hasRDSEED=None):  # pylint:disable=unused-argument
    return amd64g_dirtyhelper_CPUID_baseline(state, _)


amd64g_dirtyhelper_CPUID_avx2 = amd64g_dirtyhelper_CPUID_avx_and_cx16
# Report the same conservative CPU for the AVX-512 machines. Doing so keeps
# libc ifunc resolvers off their AVX-512 paths, which is what we want by
# default: those paths are only worth taking if we can execute them well.
amd64g_dirtyhelper_CPUID_avx512_KNL = amd64g_dirtyhelper_CPUID_baseline
amd64g_dirtyhelper_CPUID_avx512_SKX = amd64g_dirtyhelper_CPUID_baseline


def amd64g_create_mxcsr(_, sseround):
    return 0x1F80 | ((sseround & 3) << 13)


# see canonical implementation of this in guest_amd64_helpers.c
def amd64g_dirtyhelper_XSAVE_COMPONENT_1_EXCLUDING_XMMREGS(state, _, addr):
    mxcsr = amd64g_create_mxcsr(state, state.regs.sseround)
    mxcsr = mxcsr[15:0]

    state.mem[state.solver.eval(addr) + 12 * 2].short = mxcsr
    state.mem[state.solver.eval(addr) + 13 * 2].short = mxcsr >> 16

    state.mem[state.solver.eval(addr) + 14 * 2].short = 0xFFFF
    state.mem[state.solver.eval(addr) + 15 * 2].short = 0x0000

    return None, []


EmNote_NONE = 0
EmWarn_X86_x87exns = 1
EmWarn_X86_x87precision = 2
EmWarn_X86_sseExns = 3
EmWarn_X86_fz = 4
EmWarn_X86_daz = 5
EmWarn_X86_acFlag = 6
EmWarn_PPCexns = 7
EmWarn_PPC64_redir_overflow = 8
EmWarn_PPC64_redir_underflow = 9
EmWarn_S390X_fpext_rounding = 10
EmWarn_S390X_invalid_rounding = 11


def amd64g_check_ldmxcsr(state, mxcsr):  # pylint:disable=unused-argument
    rmode = claripy.LShR(mxcsr, 13) & 3

    ew = claripy.If(
        (mxcsr & 0x1F80) != 0x1F80,
        claripy.BVV(EmWarn_X86_sseExns, 64),
        claripy.If(
            mxcsr & (1 << 15) != 0,
            claripy.BVV(EmWarn_X86_fz, 64),
            claripy.If(mxcsr & (1 << 6) != 0, claripy.BVV(EmWarn_X86_daz, 64), claripy.BVV(EmNote_NONE, 64)),
        ),
    )

    return (ew << 32) | rmode, ()


# see canonical implementation of this in guest_amd64_helpers.c
def amd64g_dirtyhelper_XRSTOR_COMPONENT_1_EXCLUDING_XMMREGS(state, _, addr):
    w32 = claripy.BVV(
        (state.mem[state.solver.eval(addr) + 12 * 2].short.concrete & 0xFFFF)
        | ((state.mem[state.solver.eval(addr) + 13 * 2].short.concrete & 0xFFFF) << 16),
        64,
    )

    w64, _ = amd64g_check_ldmxcsr(state, w32)
    warnXMM = w64 >> 32
    state.regs.sseround = w64 & 0xFFFFFFFF

    return warnXMM, []


def CORRECT_amd64g_dirtyhelper_CPUID_avx_and_cx16(state, _, hasF16C=None, hasRDRAND=None, hasRDSEED=None):
    if "CPUID_SYMBOLIC" in state.options:
        state.regs.rax = claripy.BVS("cpuid_a", 32).zero_extend(32)
        state.regs.rbx = claripy.BVS("cpuid_b", 32).zero_extend(32)
        state.regs.rcx = claripy.BVS("cpuid_c", 32).zero_extend(32)
        state.regs.rdx = claripy.BVS("cpuid_d", 32).zero_extend(32)
        return None, []

    old_eax = state.regs.rax[31:0]
    old_ecx = state.regs.rcx[31:0]

    def SET_ABCD(a, b, c, d, condition=None, condition2=None):
        if condition is None:
            state.registers.store("rax", a, size=8)
            state.registers.store("rbx", b, size=8)
            state.registers.store("rcx", c, size=8)
            state.registers.store("rdx", d, size=8)

        elif condition2 is None:
            cond = old_eax == condition
            state.registers.store("rax", a, size=8, condition=cond)
            state.registers.store("rbx", b, size=8, condition=cond)
            state.registers.store("rcx", c, size=8, condition=cond)
            state.registers.store("rdx", d, size=8, condition=cond)

        else:
            cond = claripy.And(old_eax == condition, old_ecx == condition2)
            state.registers.store("rax", a, size=8, condition=cond)
            state.registers.store("rbx", b, size=8, condition=cond)
            state.registers.store("rcx", c, size=8, condition=cond)
            state.registers.store("rdx", d, size=8, condition=cond)

    # mirror the C helper: hasF16C/hasRDRAND patch leaf-1 ECX, hasRDSEED patches leaf-7 EBX
    ecx_extra = 0
    if hasF16C is not None and state.solver.is_true(hasF16C != 0):
        ecx_extra |= 1 << 29
    if hasRDRAND is not None and state.solver.is_true(hasRDRAND != 0):
        ecx_extra |= 1 << 30
    ebx_extra = (1 << 18) if hasRDSEED is not None and state.solver.is_true(hasRDSEED != 0) else 0

    SET_ABCD(0x00000007, 0x00000340, 0x00000340, 0x00000000)
    SET_ABCD(0x0000000D, 0x756E6547, 0x6C65746E, 0x49656E69, 0x00000000)
    SET_ABCD(0x000206A7, 0x00100800, 0x1F9AE3BF | ecx_extra, 0xBFEBFBFF, 0x00000001)
    SET_ABCD(0x76035A01, 0x00F0B0FF, 0x00000000, 0x00CA0000, 0x00000002)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000003)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000004)
    SET_ABCD(0x1C004121, 0x01C0003F, 0x0000003F, 0x00000000, 0x00000004, 0x00000000)
    SET_ABCD(0x1C004122, 0x01C0003F, 0x0000003F, 0x00000000, 0x00000004, 0x00000001)
    SET_ABCD(0x1C004143, 0x01C0003F, 0x000001FF, 0x00000000, 0x00000004, 0x00000002)
    SET_ABCD(0x1C03C163, 0x02C0003F, 0x00001FFF, 0x00000006, 0x00000004, 0x00000003)
    SET_ABCD(0x00000040, 0x00000040, 0x00000003, 0x00001120, 0x00000005)
    SET_ABCD(0x00000077, 0x00000002, 0x00000009, 0x00000000, 0x00000006)
    SET_ABCD(0x00000000, 0x00000800 | ebx_extra, 0x00000000, 0x00000000, 0x00000007)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000008)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000009)
    SET_ABCD(0x07300803, 0x00000000, 0x00000000, 0x00000603, 0x0000000A)
    SET_ABCD(0x00000000, 0x00000000, old_ecx, 0x00000000, 0x0000000B)
    SET_ABCD(0x00000001, 0x00000001, 0x00000100, 0x00000000, 0x0000000B, 0x00000000)
    SET_ABCD(0x00000004, 0x00000004, 0x00000201, 0x00000000, 0x0000000B, 0x00000001)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x0000000C)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x0000000D)
    SET_ABCD(0x00000007, 0x00000340, 0x00000340, 0x00000000, 0x0000000D, 0x00000000)
    SET_ABCD(0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x0000000D, 0x00000001)
    SET_ABCD(0x00000100, 0x00000240, 0x00000000, 0x00000000, 0x0000000D, 0x00000002)
    SET_ABCD(0x00000007, 0x00000340, 0x00000340, 0x00000000, 0x0000000E)
    SET_ABCD(0x00000007, 0x00000340, 0x00000340, 0x00000000, 0x0000000F)
    SET_ABCD(0x80000008, 0x00000000, 0x00000000, 0x00000000, 0x80000000)
    SET_ABCD(0x00000000, 0x00000000, 0x00000001, 0x28100800, 0x80000001)
    SET_ABCD(0x20202020, 0x20202020, 0x65746E49, 0x2952286C, 0x80000002)
    SET_ABCD(0x726F4320, 0x4D542865, 0x35692029, 0x3033322D, 0x80000003)
    SET_ABCD(0x50432030, 0x20402055, 0x30382E32, 0x007A4847, 0x80000004)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x80000005)
    SET_ABCD(0x00000000, 0x00000000, 0x01006040, 0x00000000, 0x80000006)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000100, 0x80000007)
    SET_ABCD(0x00003024, 0x00000000, 0x00000000, 0x00000000, 0x80000008)

    return None, []


def amd64g_dirtyhelper_IN(state, portno, sz):  # pylint:disable=unused-argument
    return state.solver.Unconstrained("IN", 64, key=("hardware", "in")), []


def amd64g_dirtyhelper_OUT(state, portno, data, sz):  # pylint:disable=unused-argument
    return None, []


def amd64g_dirtyhelper_SxDT(state, addr, op):  # pylint:disable=unused-argument
    # SIDT and SGDT are the only instructions dealt with by vex
    # and they both store 80 bit of data
    # See http://amd-dev.wpengine.netdna-cdn.com/wordpress/media/2008/10/24594_APM_v3.pdf
    # page 377
    state.memory.store(addr, state.solver.Unconstrained("SxDT", 80))

    return None, []


def x86g_dirtyhelper_CPUID_sse0(state, _):
    if "CPUID_SYMBOLIC" in state.options:
        state.regs.eax = claripy.BVS("cpuid_a", 32)
        state.regs.ebx = claripy.BVS("cpuid_b", 32)
        state.regs.ecx = claripy.BVS("cpuid_c", 32)
        state.regs.edx = claripy.BVS("cpuid_d", 32)
        return None, []

    old_eax = state.regs.eax

    def SET_ABCD(a, b, c, d, condition=None, condition2=None):
        if condition is None:
            state.registers.store("eax", a, size=4)
            state.registers.store("ebx", b, size=4)
            state.registers.store("ecx", c, size=4)
            state.registers.store("edx", d, size=4)

        elif condition2 is None:
            cond = old_eax == condition
            state.registers.store("eax", a, size=4, condition=cond)
            state.registers.store("ebx", b, size=4, condition=cond)
            state.registers.store("ecx", c, size=4, condition=cond)
            state.registers.store("edx", d, size=4, condition=cond)

    SET_ABCD(0x543, 0, 0, 0x8001BF)
    SET_ABCD(0x1, 0x72676E41, 0x21444955, 0x50432079, 0)
    # SET_ABCD(0x906ed, 0x10800, 0xDEDA220B, 0x178BFBFF)

    return None, []


x86g_dirtyhelper_CPUID_sse2 = x86g_dirtyhelper_CPUID_sse0
x86g_dirtyhelper_CPUID_sse3 = x86g_dirtyhelper_CPUID_sse0


def CORRECT_x86g_dirtyhelper_CPUID_sse2(state, _):
    if "CPUID_SYMBOLIC" in state.options:
        state.regs.eax = claripy.BVS("cpuid_a", 32)
        state.regs.ebx = claripy.BVS("cpuid_b", 32)
        state.regs.ecx = claripy.BVS("cpuid_c", 32)
        state.regs.edx = claripy.BVS("cpuid_d", 32)
        return None, []

    old_eax = state.regs.eax
    old_ecx = state.regs.ecx

    def SET_ABCD(a, b, c, d, condition=None, condition2=None):
        if condition is None:
            state.registers.store("eax", a, size=4)
            state.registers.store("ebx", b, size=4)
            state.registers.store("ecx", c, size=4)
            state.registers.store("edx", d, size=4)

        elif condition2 is None:
            cond = old_eax == condition
            state.registers.store("eax", a, size=4, condition=cond)
            state.registers.store("ebx", b, size=4, condition=cond)
            state.registers.store("ecx", c, size=4, condition=cond)
            state.registers.store("edx", d, size=4, condition=cond)

        else:
            cond = claripy.And(old_eax == condition, old_ecx == condition2)
            state.registers.store("eax", a, size=4, condition=cond)
            state.registers.store("ebx", b, size=4, condition=cond)
            state.registers.store("ecx", c, size=4, condition=cond)
            state.registers.store("edx", d, size=4, condition=cond)

    SET_ABCD(0x07280202, 0x00000000, 0x00000000, 0x00000000)
    SET_ABCD(0x0000000A, 0x756E6547, 0x6C65746E, 0x49656E69, 0x00000000)
    SET_ABCD(0x000006F6, 0x00020800, 0x0000E3BD, 0xBFEBFBFF, 0x00000001)
    SET_ABCD(0x05B0B101, 0x005657F0, 0x00000000, 0x2CB43049, 0x00000002)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000003)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000004)
    SET_ABCD(0x04000121, 0x01C0003F, 0x0000003F, 0x00000001, 0x00000004, 0x00000000)
    SET_ABCD(0x04000122, 0x01C0003F, 0x0000003F, 0x00000001, 0x00000004, 0x00000001)
    SET_ABCD(0x04004143, 0x03C0003F, 0x00000FFF, 0x00000001, 0x00000004, 0x00000002)
    SET_ABCD(0x00000040, 0x00000040, 0x00000003, 0x00000020, 0x00000005)
    SET_ABCD(0x00000001, 0x00000002, 0x00000001, 0x00000000, 0x00000006)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000007)
    SET_ABCD(0x00000400, 0x00000000, 0x00000000, 0x00000000, 0x00000008)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000009)
    SET_ABCD(0x07280202, 0x00000000, 0x00000000, 0x00000000, 0x0000000A)
    SET_ABCD(0x80000008, 0x00000000, 0x00000000, 0x00000000, 0x80000000)
    SET_ABCD(0x00000000, 0x00000000, 0x00000001, 0x20100000, 0x80000001)
    SET_ABCD(0x65746E49, 0x2952286C, 0x726F4320, 0x4D542865, 0x80000002)
    SET_ABCD(0x43203229, 0x20205550, 0x20202020, 0x20202020, 0x80000003)
    SET_ABCD(0x30303636, 0x20402020, 0x30342E32, 0x007A4847, 0x80000004)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x80000005)
    SET_ABCD(0x00000000, 0x00000000, 0x10008040, 0x00000000, 0x80000006)
    SET_ABCD(0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x80000007)
    SET_ABCD(0x00003024, 0x00000000, 0x00000000, 0x00000000, 0x80000008)

    return None, []


def x86g_dirtyhelper_IN(state, portno, sz):  # pylint:disable=unused-argument
    return state.solver.Unconstrained("IN", 32, key=("hardware", "in")), []


def x86g_dirtyhelper_OUT(state, portno, data, sz):  # pylint:disable=unused-argument
    return None, []


def x86g_dirtyhelper_SxDT(state, addr, op):
    # SIDT and SGDT are the only instructions dealt with by vex
    # and they both store 48 bit data
    if not op.concrete:
        # resolved failed
        return None, []
    if op.concrete_value == 0:
        state.memory.store(addr, state.solver.Unconstrained("SIDT", 48))
    elif op.concrete_value == 1:
        state.memory.store(addr, state.regs.gdt)

    return None, []


def x86g_dirtyhelper_LGDT_LIDT(state, addr, op):
    if not op.concrete:
        # resolved failed
        return None, []

    limit = state.memory.load(addr, 2, endness="Iend_LE")
    base = state.memory.load(addr + 2, 4, endness="Iend_LE")

    if op.concrete_value == 2:
        state.regs.gdt = claripy.Concat(base, limit).zero_extend(16)
    elif op.concrete_value == 3:
        # LIDT is a nop
        pass

    return None, []


def x86g_dirtyhelper_FINIT(state, gsptr):  # pylint:disable=unused-argument
    state.regs.fpu_tags = 0
    state.regs.fpround = 0
    state.regs.fc3210 = 0x0300
    state.regs.ftop = 0
    return None, []


amd64g_dirtyhelper_FINIT = x86g_dirtyhelper_FINIT


def x86g_dirtyhelper_write_cr0(state, value):
    state.globals["x86_cr0"] = state.solver.eval_one(value)
    return None, []


def x86g_dirtyhelper_loadF80le(state, addr):
    tbyte = state.memory.load(addr, size=10, endness="Iend_LE")
    sign = tbyte[79]
    exponent = tbyte[78:64]
    mantissa = tbyte[62:0]

    normalized_exponent = exponent[10:0] - 16383 + 1023
    zero_exponent = claripy.BVV(0, 11)
    inf_exponent = claripy.BVV(-1, 11)
    final_exponent = claripy.If(
        exponent == 0, zero_exponent, claripy.If(exponent == -1, inf_exponent, normalized_exponent)
    )

    normalized_mantissa = tbyte[62:11]
    zero_mantissa = claripy.BVV(0, 52)
    inf_mantissa = claripy.BVV(-1, 52)
    final_mantissa = claripy.If(
        exponent == 0,
        zero_mantissa,
        claripy.If(exponent == -1, claripy.If(mantissa == 0, zero_mantissa, inf_mantissa), normalized_mantissa),
    )

    qword = claripy.Concat(sign, final_exponent, final_mantissa)
    assert len(qword) == 64
    return qword, []


def x86g_dirtyhelper_storeF80le(state, addr, qword):
    sign = qword[63]
    exponent = qword[62:52]
    mantissa = qword[51:0]

    normalized_exponent = exponent.zero_extend(4) - 1023 + 16383
    zero_exponent = claripy.BVV(0, 15)
    inf_exponent = claripy.BVV(-1, 15)
    final_exponent = claripy.If(
        exponent == 0, zero_exponent, claripy.If(exponent == -1, inf_exponent, normalized_exponent)
    )

    normalized_mantissa = claripy.Concat(claripy.BVV(1, 1), mantissa, claripy.BVV(0, 11))
    zero_mantissa = claripy.BVV(0, 64)
    inf_mantissa = claripy.BVV(-1, 64)
    final_mantissa = claripy.If(
        exponent == 0,
        zero_mantissa,
        claripy.If(exponent == -1, claripy.If(mantissa == 0, zero_mantissa, inf_mantissa), normalized_mantissa),
    )

    tbyte = claripy.Concat(sign, final_exponent, final_mantissa)
    assert len(tbyte) == 80
    state.memory.store(addr, tbyte, endness="Iend_LE")
    return None, []


def x86g_dirtyhelper_RDMSR(state, msr):
    try:
        msr_conc = state.solver.eval_one(msr)
    except errors.SimSolverError:
        return state.solver.BVS("rdmsr_?", 64, key=("cpu", "rdmsr", "?")), []
    else:
        return state.solver.BVS(f"rdmsr_{msr_conc:#x}", 64, key=("cpu", "rdmsr", msr_conc), eternal=True), []


def x86g_dirtyhelper_XGETBV(state, reg):
    try:
        reg_conc = state.solver.eval_one(reg)
    except errors.SimSolverError:
        return state.solver.BVS("xgetbv_?", 64, key=("cpu", "xgetbv", "?")), []
    else:
        return state.solver.BVS(f"xgetbv_{reg_conc:#x}", 64, key=("cpu", "xgetbv", reg_conc), eternal=True), []


amd64g_dirtyhelper_RDMSR = x86g_dirtyhelper_RDMSR
amd64g_dirtyhelper_XGETBV = x86g_dirtyhelper_XGETBV


def arm64g_dirtyhelper_MRS_DCZID_EL0(state):  # pylint:disable=unused-argument
    # DCZID_EL0 = 0x4: DC ZVA permitted with a 64-byte block size
    return claripy.BVV(0x4, 64), []


def mips_dirtyhelper_rdhwr(state, rd):
    # hardware registers: 0 = CPUNum, 1 = SYNCI_Step, 2 = CC, 3 = CCRes, 31 = Cavium cycle count
    size = state.arch.bits
    rd = state.solver.eval_one(rd)
    if rd == 0:
        val = claripy.BVV(0, size)
    elif rd == 1:
        val = claripy.BVV(0x20, size)
    elif rd == 3:
        val = claripy.BVV(1, size)
    else:
        val = state.solver.BVS(f"rdhwr_{rd}", size, key=("hardware", "rdhwr", rd))
    return val, []
