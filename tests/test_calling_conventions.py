#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests"  # pylint:disable=redefined-builtin

import os
import struct
from unittest import TestCase, main

import archinfo

from angr import Project, calling_conventions, claripy, load_shellcode, types
from angr.calling_conventions import (
    SimArrayArg,
    SimCC,
    SimCCAArch64,
    SimCCARM,
    SimCCARMHF,
    SimCCARMLinuxSyscall,
    SimCCCdecl,
    SimCCMicrosoftAMD64,
    SimCCMicrosoftAMD64NoStructReturn,
    SimCCMicrosoftCdecl,
    SimCCMicrosoftFastcall,
    SimCCN32,
    SimCCN32LinuxSyscall,
    SimCCN64,
    SimCCN64LinuxSyscall,
    SimCCRISCV64,
    SimCCS390X,
    SimCCStdcall,
    SimCCSystemVAMD64,
    SimCCX86FreeBSDSyscall,
    SimCCX86LinuxSyscall,
    SimComboArg,
    SimReferenceArgument,
    SimRegArg,
    SimStackArg,
    SimStructArg,
    SimTypeFixedSizeArray,
    SimTypeFunction,
    SimTypeInt,
    default_cc,
)
from angr.engines.pcode.cc import SimCCPARISC
from angr.errors import AngrTypeError
from angr.go.sim_type import GoSimTypeInterface, GoSimTypeSlice, GoSimTypeString
from angr.procedures import SIM_LIBRARIES
from angr.sim_type import (
    SimCppClass,
    SimStruct,
    SimStructValue,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeLongDouble,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeRef,
    SimUnion,
    TypeRef,
    parse_file,
)

from .common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestCallingConvention(TestCase):
    def test_stack_space_includes_by_value_struct_slots(self):
        cc = SimCCSystemVAMD64(archinfo.ArchAMD64())
        triple = SimStruct({name: SimTypeLongLong() for name in ("a", "b", "c")}).with_arch(cc.arch)
        prototype = SimTypeFunction([triple], triple).with_arch(cc.arch)
        locations = cc.arg_locs(prototype)
        self.assertEqual(cc.stack_space(locations), 32)
        self.assertEqual(cc.stack_space([*locations, SimStackArg(32, 8)]), 40)

    def test_stack_space_counts_reference_pointer_storage(self):
        cc = SimCCSystemVAMD64(archinfo.ArchAMD64())
        pointee = SimStackArg(128, 24)
        register_reference = SimReferenceArgument(SimRegArg("rdi", 8), pointee)
        stack_reference = SimReferenceArgument(SimStackArg(8, 8), pointee)
        self.assertEqual(cc.stack_space([register_reference]), 8)
        self.assertEqual(cc.stack_space([stack_reference]), 16)

    def test_stack_space_preserves_microsoft_amd64_shadow_space(self):
        cc = SimCCMicrosoftAMD64(archinfo.ArchAMD64())
        self.assertEqual(cc.stack_space([]), 40)
        self.assertEqual(cc.stack_space([SimStackArg(40, 8)]), 80)

    def test_arm_empty_struct_argument_uses_an_integer_slot(self):
        for arch, cc_cls in ((archinfo.ArchARM(), SimCCARM), (archinfo.ArchARMHF(), SimCCARMHF)):
            cc = cc_cls(arch)
            empty = SimStruct({}, name="empty").with_arch(arch)

            assert empty.size == 0

            proto = SimTypeFunction([empty, SimTypeInt()], SimTypeInt()).with_arch(arch)
            empty_loc, int_loc = cc.arg_locs(proto)
            assert isinstance(empty_loc, SimStructArg)
            assert not empty_loc.get_footprint()
            assert int_loc == SimRegArg("r1", 4)

    def test_mangled_long_double_follows_the_target_abi(self):
        # std::num_put<char>::do_put(ostreambuf_iterator, ios_base&, char, long double) const
        name = "_ZNKSt7num_putIcSt19ostreambuf_iteratorIcSt11char_traitsIcEEE6do_putES3_RSt8ios_basece"
        libstdcxx = SIM_LIBRARIES["libstdc++.so"][0]
        for arch, cc_cls in (
            (archinfo.ArchARMEL(), SimCCARM),
            (archinfo.ArchARMHF(), SimCCARMHF),
            (archinfo.ArchS390X(), SimCCS390X),
        ):
            proto = libstdcxx.get_stub(name, arch).prototype
            assert isinstance(proto, SimTypeFunction)
            assert isinstance(proto.args[-1], SimTypeDouble)
            locs = cc_cls(arch).arg_locs(proto)
            assert sum(loc.size for loc in locs[-1].get_footprint()) == 8
            if arch.name == "S390X":
                assert locs[-1] == SimRegArg("f0", 8)

        proto = libstdcxx.get_stub(name, archinfo.ArchAMD64()).prototype
        assert isinstance(proto, SimTypeFunction)
        assert isinstance(proto.args[-1], SimTypeLongDouble)

    def test_aarch64_composite_arguments(self):
        arch = archinfo.ArchAArch64()
        cc = SimCCAArch64(arch)
        pair = SimStruct({"a": SimTypeLongLong(), "b": SimTypeInt()}, name="pair")
        hfa = SimStruct({"x": SimTypeDouble(), "y": SimTypeDouble()}, name="hfa")
        big = SimStruct({"a": SimTypeLongLong(), "b": SimTypeLongLong(), "c": SimTypeLongLong()}, name="big")

        proto = SimTypeFunction([SimTypeInt(), pair, hfa, big, SimTypeDouble(), SimTypeInt()], pair).with_arch(arch)
        _, pair_loc, hfa_loc, big_loc, double_loc, int_loc = cc.arg_locs(proto)
        assert isinstance(pair_loc, SimStructArg)
        assert pair_loc.locs == {"a": SimRegArg("x1", 8), "b": SimRegArg("x2", 4)}
        assert isinstance(hfa_loc, SimStructArg)
        assert hfa_loc.locs == {"x": SimRegArg("d0", 8), "y": SimRegArg("d1", 8)}
        assert isinstance(big_loc, SimReferenceArgument)
        assert big_loc.ptr_loc == SimRegArg("x3", 8)
        assert big_loc.main_loc.get_footprint() == {SimStackArg(0, 8), SimStackArg(8, 8), SimStackArg(16, 8)}
        assert double_loc == SimRegArg("d2", 8)
        assert int_loc == SimRegArg("x4", 4)

        # a composite is never split between registers and the stack
        proto = SimTypeFunction([SimTypeLongLong()] * 7 + [pair, SimTypeInt()], SimTypeInt()).with_arch(arch)
        *_, pair_loc, int_loc = cc.arg_locs(proto)
        assert pair_loc.get_footprint() == {SimStackArg(0, 8), SimStackArg(8, 4)}
        assert int_loc == SimStackArg(16, 4)

        # a 16-byte-aligned composite starts at an even register
        wide = SimStruct({"v": SimTypeNum(128)}, name="wide")
        proto = SimTypeFunction([SimTypeInt(), wide], SimTypeInt()).with_arch(arch)
        assert cc.arg_locs(proto)[1].get_footprint() == {SimRegArg("x2", 8), SimRegArg("x3", 8)}

    def test_aarch64_cpp_class_arguments(self):
        arch = archinfo.ArchAArch64()
        cc = SimCCAArch64(arch)
        opaque = SimCppClass(unique_name="Opaque", name="Opaque", members={}, size=32)
        polymorphic = SimCppClass(unique_name="Poly", name="Poly", members={"a": SimTypeInt()}, vtable_ptrs=[0x1000])
        proto = SimTypeFunction([SimTypeInt(), opaque, polymorphic], SimTypeInt()).with_arch(arch)
        _, opaque_loc, polymorphic_loc = cc.arg_locs(proto)
        assert opaque_loc == SimRegArg("x1", 4)
        assert isinstance(polymorphic_loc, SimReferenceArgument)
        assert polymorphic_loc.ptr_loc == SimRegArg("x2", 8)

        # std::condition_variable::__do_timed_wait(unique_lock<mutex>&, chrono::time_point<...>)
        name = (
            "_ZNSt3__218condition_variable15__do_timed_waitERNS_11unique_lockINS_5mutexEEENS_6chrono10time_pointINS5_"
            "12system_clockENS5_8durationIxNS_5ratioILl1ELl1000000000EEEEEEE"
        )
        proto = SIM_LIBRARIES["libstdc++.so"][0].get_stub(name, arch).prototype
        assert isinstance(proto, SimTypeFunction)
        assert isinstance(proto.args[2], SimCppClass)
        assert cc.arg_locs(proto) == [SimRegArg("x0", 8), SimRegArg("x1", 8), SimRegArg("x2", 4)]

    def test_aarch64_composite_returns(self):
        arch = archinfo.ArchAArch64()
        cc = SimCCAArch64(arch)
        pair = SimStruct({"a": SimTypeLongLong(), "b": SimTypeInt()}, name="pair")
        hfa = SimStruct({"x": SimTypeDouble(), "y": SimTypeDouble()}, name="hfa")
        big = SimStruct({"a": SimTypeLongLong(), "b": SimTypeLongLong(), "c": SimTypeLongLong()}, name="big")

        pair_loc = cc.return_val(pair)
        assert isinstance(pair_loc, SimStructArg)
        assert pair_loc.locs == {"a": SimRegArg("x0", 8), "b": SimRegArg("x1", 4)}
        hfa_loc = cc.return_val(hfa)
        assert isinstance(hfa_loc, SimStructArg)
        assert hfa_loc.locs == {"x": SimRegArg("d0", 8), "y": SimRegArg("d1", 8)}
        big_loc = cc.return_val(big)
        assert isinstance(big_loc, SimReferenceArgument)
        assert big_loc.ptr_loc == SimRegArg("x8", 8)

        # the indirect result register is not an argument register
        proto = SimTypeFunction([SimTypeInt()], big).with_arch(arch)
        assert cc.arg_locs(proto) == [SimRegArg("x0", 4)]

    def test_opaque_cpp_class_returns_are_placed_like_integers(self):
        for arch, cc_cls, return_reg in (
            (archinfo.ArchPcode("pa-risc:BE:32:default"), SimCCPARISC, "r28"),
            (archinfo.ArchMIPSN32(), SimCCN32, "v0"),
        ):
            cc = cc_cls(arch)
            opaque = SimCppClass(unique_name="Opaque", name="Opaque", members={}, size=32)
            opaque_loc = cc.return_val(opaque)
            integer_loc = cc.return_val(SimTypeNum(32, signed=False))
            assert opaque_loc is not None
            assert integer_loc is not None
            assert opaque_loc.get_footprint() == integer_loc.get_footprint()
            assert isinstance(opaque_loc, SimRegArg)
            assert opaque_loc.reg_name == return_reg
            assert opaque_loc.size == 4

            known_layout = SimCppClass(
                unique_name="Pair",
                name="Pair",
                members={"a": SimTypeInt(), "b": SimTypeInt()},
                size=64,
            )
            with self.assertRaises(AngrTypeError):
                cc.return_val(known_layout)

            unsized = SimCppClass(unique_name="Unsized", name="Unsized", members={})
            with self.assertRaises(AngrTypeError):
                cc.return_val(unsized)

    def test_SystemVAMD64_flatten_int(self):
        arch = archinfo.arch_from_id("amd64")
        cc = SimCCSystemVAMD64(arch)

        int_type = SimTypeInt().with_arch(arch)
        flattened_int = cc._flatten(int_type)
        self.assertTrue(all(isinstance(key, int) for key in flattened_int))
        self.assertTrue(all(isinstance(value, list) for value in flattened_int.values()))
        for v in flattened_int.values():
            for subtype in v:
                self.assertIsInstance(subtype, SimTypeInt)

    def test_SystemVAMD64_flatten_array(self):
        arch = archinfo.arch_from_id("amd64")
        cc = SimCCSystemVAMD64(arch)

        int_type = SimTypeInt().with_arch(arch)
        array_type = SimTypeFixedSizeArray(int_type, 20).with_arch(arch)
        flattened_array = cc._flatten(array_type)
        self.assertTrue(all(isinstance(key, int) for key in flattened_array))
        self.assertTrue(all(isinstance(value, list) for value in flattened_array.values()))
        for v in flattened_array.values():
            for subtype in v:
                self.assertIsInstance(subtype, SimTypeInt)

    def test_arg_locs_array(self):
        arch = archinfo.arch_from_id("amd64")
        cc = SimCCSystemVAMD64(arch)
        proto = SimTypeFunction([SimTypeFixedSizeArray(SimTypeInt().with_arch(arch), 2).with_arch(arch)], None)

        # It should not raise any exception!
        cc.arg_locs(proto)

    def test_arg_locs_union_without_sized_members(self):
        arch = archinfo.ArchX86()
        cc = SimCCMicrosoftCdecl(arch)
        unions = (
            SimUnion({}, name="empty"),
            SimUnion({"member": SimTypeBottom()}, name="bottom"),
            SimUnion({"member": SimTypeRef("opaque", SimStruct)}, name="reference"),
        )

        for union in unions:
            union = union.with_arch(arch)
            assert union.size == arch.bits
            proto = SimTypeFunction([union], SimTypeInt()).with_arch(arch)
            assert len(cc.arg_locs(proto)) == 1

    def test_microsoft_fastcall_large_arg(self):
        # Regression test: a >DWORD argument (e.g. __int64/double) landing on a register position
        # must NOT raise "doesn't know how to store large types". Per the __fastcall ABI such
        # arguments are passed on the stack and do not consume an ECX/EDX slot.
        arch = archinfo.arch_from_id("x86")
        cc = SimCCMicrosoftFastcall(arch)

        def footprints(proto):
            return [list(loc.get_footprint()) for loc in cc.arg_locs(proto.with_arch(arch))]

        # __int64 first arg -> stack (two words); the following int still gets ECX.
        assert footprints(SimTypeFunction([SimTypeLongLong(), SimTypeInt()], SimTypeInt())) == [
            [SimStackArg(0x4, 4), SimStackArg(0x8, 4)],
            [SimRegArg("ecx", 4)],
        ]
        # Two small ints fill ECX/EDX, the __int64 spills to the stack.
        assert footprints(SimTypeFunction([SimTypeInt(), SimTypeInt(), SimTypeLongLong()], SimTypeInt())) == [
            [SimRegArg("ecx", 4)],
            [SimRegArg("edx", 4)],
            [SimStackArg(0x4, 4), SimStackArg(0x8, 4)],
        ]
        # An __int64 between two ints: it skips the registers; the trailing int still gets EDX.
        assert footprints(SimTypeFunction([SimTypeInt(), SimTypeLongLong(), SimTypeInt()], SimTypeInt())) == [
            [SimRegArg("ecx", 4)],
            [SimStackArg(0x4, 4), SimStackArg(0x8, 4)],
            [SimRegArg("edx", 4)],
        ]
        # Doubles are passed on the stack too and do not consume a register.
        assert footprints(SimTypeFunction([SimTypeDouble(), SimTypeInt()], SimTypeInt())) == [
            [SimStackArg(0x4, 4), SimStackArg(0x8, 4)],
            [SimRegArg("ecx", 4)],
        ]
        # A sub-DWORD integer still uses a register, refined to its size.
        char_locs = cc.arg_locs(SimTypeFunction([SimTypeChar(), SimTypeInt()], SimTypeInt()).with_arch(arch))
        assert isinstance(char_locs[0], SimRegArg) and char_locs[0].reg_name == "ecx" and char_locs[0].size == 1
        assert char_locs[1] == SimRegArg("edx", 4)

    def test_struct_ffi(self):
        with open(os.path.join(test_location, "../tests_src/test_structs.c"), encoding="utf-8") as fp:
            decls = parse_file(fp.read())

        p = Project(os.path.join(test_location, "x86_64/test_structs.o"), auto_load_libs=False)

        def make_callable(name):
            return p.factory.callable(p.loader.find_symbol(name).rebased_addr, decls[0][name])

        test_small_struct_return = make_callable("test_small_struct_return")
        result = test_small_struct_return()
        self.assertIsInstance(result, SimStructValue)
        self.assertTrue((result.a == 1).is_true())
        self.assertTrue((result.b == 2).is_true())

    def test_array_ffi(self):
        # NOTE: if this test is failing and you think it is wrong, you might be right :)
        p = load_shellcode(b"\xc3", arch="amd64")
        s = p.factory.blank_state()
        s.regs.rdi = 123
        s.regs.rsi = 456
        s.regs.rdx = 789
        execve = parse_file("int execve(const char *pathname, char *const argv[], char *const envp[]);")[0]["execve"]
        cc = p.factory.cc()
        assert all((x == y).is_true() for x, y in zip(cc.get_args(s, execve), (123, 456, 789)))
        # however, this is definitely right
        assert [list(loc.get_footprint()) for loc in cc.arg_locs(execve)] == [
            [SimRegArg("rdi", 8)],
            [SimRegArg("rsi", 8)],
            [SimRegArg("rdx", 8)],
        ]

    def test_microsoft_amd64(self):
        arch = archinfo.ArchAMD64()
        cc = SimCCMicrosoftAMD64(arch)
        ty1 = parse_file("struct foo { int x; int y; };", arch=arch)[1]["struct foo"]
        loc1 = cc.return_val(ty1, perspective_returned=True)
        assert loc1 is not None
        assert loc1.get_footprint() == {SimRegArg("rax", 8)}
        loc2 = cc.return_val(ty1, perspective_returned=False)
        assert loc2 is not None
        assert loc2.get_footprint() == {SimRegArg("rax", 8)}

        ty3 = parse_file("struct foo { short x; int y; short z; };", arch=arch)[1]["struct foo"]
        loc3 = cc.return_val(ty3, perspective_returned=True)
        assert isinstance(loc3, SimReferenceArgument)
        assert loc3.ptr_loc == SimRegArg("rax", 8)
        assert loc3.main_loc.get_footprint() == {SimStackArg(0, 2), SimStackArg(4, 4), SimStackArg(8, 2)}
        loc4 = cc.return_val(ty3, perspective_returned=False)
        assert isinstance(loc4, SimReferenceArgument)
        assert loc4.ptr_loc == SimRegArg("rcx", 8)
        assert loc4.main_loc.get_footprint() == {SimStackArg(0, 2), SimStackArg(4, 4), SimStackArg(8, 2)}

    def test_microsoft_amd64_no_struct_return(self):
        arch = archinfo.ArchAMD64()
        cc = SimCCMicrosoftAMD64NoStructReturn(arch)
        pair = parse_file("struct pair { char *p; long long n; };", arch=arch)[1]["struct pair"]
        assert not cc.return_in_implicit_outparam(pair)
        loc = cc.return_val(pair)
        assert loc is not None
        assert loc.get_footprint() == {SimRegArg("rax", 8), SimRegArg("rdx", 8)}
        proto = SimTypeFunction([SimTypePointer(SimTypeChar())], pair).with_arch(arch)
        assert cc.arg_locs(proto) == [SimRegArg("rcx", 8)]
        # wider values still need a hidden pointer
        big = parse_file("struct big { long long a; long long b; long long c; };", arch=arch)[1]["struct big"]
        assert isinstance(cc.return_val(big), SimReferenceArgument)

    def test_riscv64_args_actual_values(self):
        bin_path = os.path.join(test_location, "riscv64", "sim_args_riscv64.so")
        src_location = os.path.join(bin_location, "tests_src")

        proj = Project(bin_path, auto_load_libs=False)

        symbol = proj.loader.find_symbol("complex_func")
        func_addr = symbol.rebased_addr
        cc = SimCCRISCV64(proj.arch)

        c_decl = os.path.join(src_location, "arch", "riscv", "sim_args_riscv64.c")
        with open(c_decl, encoding="utf-8") as f:
            raw_content = f.read()
        defns, _ = types.parse_file(raw_content)
        proto = defns["complex_func"].with_arch(proj.arch)

        args = [100, {"f": 1.0, "i": 2}, 3.0, {"x": 10.0, "y": 20.0, "z": 30.0}, 4, 5, 6, 7, 8, 9.0, 10, 11, 12.0]

        state = proj.factory.call_state(func_addr, *args, cc=cc, prototype=proto)

        assert state.solver.eval(state.regs.a0) == 100

        fa0_val = state.solver.eval(state.regs.fa0[31:0].raw_to_fp())
        a1_val = state.solver.eval(state.regs.a1[31:0])
        assert fa0_val == 1.0
        assert a1_val == 2

        fa1_val = state.solver.eval(state.regs.fa1.raw_to_fp())
        assert fa1_val == 3.0

        s2_ptr = state.solver.eval(state.regs.a2)
        s2_x = state.solver.eval(state.memory.load(s2_ptr, 8, endness="Iend_LE").raw_to_fp())
        assert s2_x == 10.0

        sp_val = state.solver.eval(state.regs.sp)
        r9_on_stack = state.solver.eval(state.memory.load(sp_val, 8, endness="Iend_LE"))
        assert r9_on_stack == 10

        fa3_val = state.solver.eval(state.regs.fa3[31:0].raw_to_fp())
        assert fa3_val == 12.0

    def test_riscv64_args_flatten_actual_values(self):
        bin_path = os.path.join(test_location, "riscv64", "sim_args_flatten_riscv64.so")
        src_location = os.path.join(bin_location, "tests_src")

        proj = Project(bin_path, auto_load_libs=False)

        symbol = proj.loader.find_symbol("complex_func")
        func_addr = symbol.rebased_addr

        cc = SimCCRISCV64(proj.arch)

        c_decl = os.path.join(src_location, "arch", "riscv", "sim_args_flatten_riscv64.c")
        with open(c_decl, encoding="utf-8") as f:
            raw_content = f.read()
        defns, _ = types.parse_file(raw_content)
        proto = defns["complex_func"].with_arch(proj.arch)

        args = [{"f": 1.0, "i": 2}, {"x": 10, "y": 20}, {"a": 101.3, "c": 102.3, "d": 60}]
        state = proj.factory.call_state(func_addr, *args, cc=cc, prototype=proto)

        fa0_val = state.solver.eval(state.regs.fa0[31:0].raw_to_fp())
        a0_val = state.solver.eval(state.regs.a0[31:0])
        assert fa0_val == 1.0
        assert a0_val == 2

        a1_val = state.solver.eval(state.regs.a1)
        assert (a1_val & 0xFFFFFFFF) == 10
        assert (a1_val >> 32) == 20

        a2_bits = state.solver.eval(state.regs.a2)
        a3_val = state.solver.eval(state.regs.a3)

        a2_float = struct.unpack("<d", struct.pack("<Q", a2_bits))[0]
        assert abs(a2_float - 101.3) < 0.00001

        c_bits = a3_val & 0xFFFFFFFF
        c_float = struct.unpack("<f", struct.pack("<I", c_bits))[0]
        assert abs(c_float - 102.3) < 0.00001
        assert (a3_val >> 32) == 60

    def test_simcc_arg_locs_returnty_unresolved_simtyperef(self):
        func_proto = SimTypeFunction([], SimTypeRef("std::wstring_t", SimCppClass))

        for arch in [archinfo.ArchAMD64, archinfo.ArchX86, archinfo.ArchARM]:
            proto = func_proto.with_arch(arch())
            cc = default_cc(arch.name)(arch())

            # It should not raise any exception!
            arg_locs = list(cc.arg_locs(proto))
            assert arg_locs is not None

    def test_simcc_arg_locs_returnty_typeref_without_size(self):
        # a TypeRef around an unresolvable SimTypeRef (angr/angr#7135) or an empty class has no usable size
        arch = archinfo.ArchAMD64()
        cc = SimCCMicrosoftAMD64(arch)
        for inner in (SimTypeRef("class Base::Type", SimCppClass), SimCppClass(name="class Base::Type")):
            proto = SimTypeFunction([SimTypeInt()], TypeRef("class Base::Type", inner)).with_arch(arch)
            assert not cc.return_in_implicit_outparam(proto.returnty)
            assert len(cc.arg_locs(proto)) == 1

    def _arg_layout(self, cc, arg_types):
        proto = SimTypeFunction(arg_types, SimTypeInt()).with_arch(cc.arch)
        try:
            return [sorted(loc.get_footprint(), key=repr) for loc in cc.arg_locs(proto)]
        except Exception as e:  # pylint: disable=broad-exception-caught
            return f"{type(e).__name__}: {e}"

    def test_next_arg_lays_a_typeref_out_as_the_type_it_names(self):
        named = [
            ("fpos_t", lambda: SimStruct({}, name="fpos_t")),
            ("int64_t", SimTypeLongLong),
            ("point_t", lambda: SimStruct({"x": SimTypeInt(), "y": SimTypeInt()}, name="point")),
            ("quad_t", lambda: SimTypeFixedSizeArray(SimTypeInt(), 4)),
            ("real_t", SimTypeDouble),
        ]
        conventions = [
            cls
            for cls in vars(calling_conventions).values()
            if isinstance(cls, type) and issubclass(cls, SimCC) and cls.ARCH is not None
        ]
        assert len(conventions) > 20, len(conventions)
        for cls in sorted(conventions, key=lambda c: c.__name__):
            arch_cls = cls.ARCH
            assert arch_cls is not None
            cc = cls(arch_cls())  # type: ignore[reportCallIssue]
            for name, make in named:
                direct = [SimTypePointer(SimTypeChar()), make(), SimTypeInt()]
                aliased = [SimTypePointer(SimTypeChar()), TypeRef(name, make()), SimTypeInt()]
                self.assertEqual(
                    self._arg_layout(cc, aliased),
                    self._arg_layout(cc, direct),
                    f"{cls.__name__} {name}",
                )

        cc = SimCCMicrosoftCdecl(archinfo.ArchX86())
        assert self._arg_layout(
            cc, [SimTypePointer(SimTypeChar()), TypeRef("fpos_t", SimStruct({}, name="fpos_t")), SimTypeInt()]
        ) == [[SimStackArg(0x4, 4)], [], [SimStackArg(0x8, 4)]]
        assert self._arg_layout(
            cc, [SimTypePointer(SimTypeChar()), TypeRef("int64_t", SimTypeLongLong()), SimTypeInt()]
        ) == [[SimStackArg(0x4, 4)], [SimStackArg(0x8, 4), SimStackArg(0xC, 4)], [SimStackArg(0x10, 4)]]

    def _mips_int_arg_locs(self, cc_cls, arch, arg_types):
        proto = SimTypeFunction(arg_types, SimTypeInt()).with_arch(arch)
        locs = []
        for loc in cc_cls(arch).arg_locs(proto):
            if isinstance(loc, SimRegArg):
                locs.append(("reg", loc.reg_name, loc.reg_offset, loc.size))
            elif isinstance(loc, SimStackArg):
                locs.append(("stack", loc.stack_offset, loc.size))
            else:
                locs.append(loc)
        return locs

    def test_mips_n32_agrees_with_n64_on_argument_slots(self):
        # n32 passes arguments in the 64-bit MIPS register file even though its pointers, and so
        # archinfo's ``bits``, are 32. Deriving the slot width from ``bits`` puts a 32-bit argument
        # in the sign-extension half of a0 on big-endian, where the callee never reads it.
        int_args = [SimTypeInt(), SimTypeInt()]
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            n32 = self._mips_int_arg_locs(SimCCN32, archinfo.ArchMIPSN32(endness), int_args)
            n64 = self._mips_int_arg_locs(SimCCN64, archinfo.ArchMIPS64(endness), int_args)
            assert n32 == n64, f"{endness}: n32 {n32} != n64 {n64}"

        # Spelled out, so that a change to both conventions at once cannot make the check above vacuous:
        # big-endian puts the low-order half of a 64-bit register at offset 4.
        assert self._mips_int_arg_locs(SimCCN32, archinfo.ArchMIPSN32(archinfo.Endness.BE), int_args) == [
            ("reg", "a0", 4, 4),
            ("reg", "a1", 4, 4),
        ]
        assert self._mips_int_arg_locs(SimCCN32, archinfo.ArchMIPSN32(archinfo.Endness.LE), int_args) == [
            ("reg", "a0", 0, 4),
            ("reg", "a1", 0, 4),
        ]

    def test_mips_n32_passes_a_64_bit_scalar(self):
        # The whole scalar lives in one 64-bit argument register, exactly as on n64; a four-byte
        # slot cannot hold it and the base SimCC rejects the prototype outright.
        args = [SimTypeLongLong(), SimTypeInt()]
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            n32 = self._mips_int_arg_locs(SimCCN32, archinfo.ArchMIPSN32(endness), args)
            n64 = self._mips_int_arg_locs(SimCCN64, archinfo.ArchMIPS64(endness), args)
            assert n32 == n64, f"{endness}: n32 {n32} != n64 {n64}"
            assert n32[0] == ("reg", "a0", 0, 8)

    def test_mips_n32_spills_to_n64_sized_stack_slots(self):
        # Nine integers exhaust a0-a7; the tenth argument lands on the stack, whose slot is as wide
        # as the register it follows.
        args = [SimTypeInt()] * 10
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            n32 = self._mips_int_arg_locs(SimCCN32, archinfo.ArchMIPSN32(endness), args)
            n64 = self._mips_int_arg_locs(SimCCN64, archinfo.ArchMIPS64(endness), args)
            assert n32 == n64, f"{endness}: n32 {n32} != n64 {n64}"
            assert n32[8][0] == "stack"
            assert n32[9][1] - n32[8][1] == 8

    def test_mips_n32_syscall_cc_agrees_with_n64(self):
        args = [SimTypeInt(), SimTypeLongLong()]
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            n32 = self._mips_int_arg_locs(SimCCN32LinuxSyscall, archinfo.ArchMIPSN32(endness), args)
            n64 = self._mips_int_arg_locs(SimCCN64LinuxSyscall, archinfo.ArchMIPS64(endness), args)
            assert n32 == n64, f"{endness}: n32 {n32} != n64 {n64}"

    def test_arm_linux_syscall_argument_registers(self):
        for endness in (archinfo.Endness.LE, archinfo.Endness.BE):
            arch = archinfo.ArchARM(endness=endness)
            cc = SimCCARMLinuxSyscall(arch)

            # pread64 has three word-sized arguments followed by a loff_t. The
            # 64-bit value skips odd r3, occupies r4:r5, and leaves r6 usable.
            proto = SimTypeFunction(
                [SimTypeInt(), SimTypePointer(SimTypeChar()), SimTypeInt(), SimTypeLongLong(), SimTypeInt()],
                SimTypeInt(),
            ).with_arch(arch)
            locs = cc.arg_locs(proto)
            assert locs[:3] == [SimRegArg("r0", 4), SimRegArg("r1", 4), SimRegArg("r2", 4)]
            assert isinstance(locs[3], SimComboArg)
            expected_wide = [SimRegArg("r4", 4), SimRegArg("r5", 4)]
            if endness == archinfo.Endness.BE:
                expected_wide.reverse()
            assert locs[3].locations == expected_wide
            assert locs[4] == SimRegArg("r6", 4)

            # There is no stack fallback: the kernel receives at most seven
            # word-sized argument slots in r0-r6.
            with self.assertRaisesRegex(TypeError, "exhausted r0-r6"):
                cc.arg_locs(SimTypeFunction([SimTypeInt()] * 8, SimTypeInt()).with_arch(arch))

    def test_x86_linux_syscall_argument_registers(self):
        arch = archinfo.arch_from_id("x86")
        cc = SimCCX86LinuxSyscall(arch)

        # fadvise64_64 is where the i386 kernel spells the rule out: its entry
        # point takes fd, offset_low, offset_high, len_low, len_high and advice,
        # so the two loff_t arguments fill ecx:edx and esi:edi and advice still
        # reaches ebp. The first wide value starting in ecx also shows there is
        # no even-slot alignment: it takes the next two registers as they come.
        proto = SimTypeFunction(
            [SimTypeInt(), SimTypeLongLong(), SimTypeLongLong(), SimTypeInt()],
            SimTypeInt(),
        ).with_arch(arch)
        locs = cc.arg_locs(proto)
        assert locs[0] == SimRegArg("ebx", 4)
        assert isinstance(locs[1], SimComboArg)
        assert locs[1].locations == [SimRegArg("ecx", 4), SimRegArg("edx", 4)]
        assert isinstance(locs[2], SimComboArg)
        assert locs[2].locations == [SimRegArg("esi", 4), SimRegArg("edi", 4)]
        assert locs[3] == SimRegArg("ebp", 4)

        # There is no stack fallback: the kernel receives at most six word-sized
        # argument slots in ebx-ebp.
        with self.assertRaisesRegex(TypeError, "exhausted ebx-ebp"):
            cc.arg_locs(SimTypeFunction([SimTypeInt()] * 7, SimTypeInt()).with_arch(arch))

    def test_x86_freebsd_syscall_stack_arguments(self):
        arch = archinfo.arch_from_id("x86")
        cc = SimCCX86FreeBSDSyscall(arch)

        # FreeBSD takes its i386 syscall arguments from the stack, not from registers:
        # the kernel reads them from tf_esp + sizeof(uint32_t), past the slot a call to a
        # libc stub would have left the return address in. So the first argument sits one
        # word above the stack pointer and they follow one word apart.
        proto = SimTypeFunction([SimTypeInt(), SimTypeInt(), SimTypeInt()], SimTypeInt()).with_arch(arch)
        assert cc.arg_locs(proto) == [SimStackArg(4, 4), SimStackArg(8, 4), SimStackArg(12, 4)]

        # There is no argument register to run out of, so the stack keeps going.
        wide = SimTypeFunction([SimTypeInt()] * 8, SimTypeInt()).with_arch(arch)
        assert cc.arg_locs(wide)[-1] == SimStackArg(32, 4)

        # The number travels in eax, which is also where the result lands.
        return_val = cc.RETURN_VAL
        assert isinstance(return_val, SimRegArg)
        assert return_val.reg_name == "eax"

    def test_x86_cdecl_array_and_union_return(self):
        arch = archinfo.arch_from_id("x86")
        conventions = (SimCCCdecl(arch), SimCCMicrosoftCdecl(arch), SimCCStdcall(arch))

        exact = SimTypeArray(SimTypeInt(), 2).with_arch(arch)
        large = SimTypeArray(SimTypeInt(), 8).with_arch(arch)
        pair = SimStruct({"a": SimTypeInt(), "b": SimTypeInt()}, name="pair").with_arch(arch)
        big = SimStruct({f"f{i}": SimTypeInt() for i in range(8)}, name="big8").with_arch(arch)
        union = SimUnion({"i": SimTypeInt(), "p": SimTypePointer(SimTypeChar())}, name="u").with_arch(arch)

        # Microsoft cdecl and stdcall return an eight-byte array in EAX:EDX, like an equal-sized struct.
        for cc in conventions[1:]:
            exact_ret = cc.return_val(exact)
            pair_ret = cc.return_val(pair)
            assert isinstance(exact_ret, SimArrayArg)
            assert pair_ret is not None
            assert set(exact_ret.get_footprint()) == set(pair_ret.get_footprint())
            assert cc.return_in_implicit_outparam(exact) is False

        # Every convention uses its existing struct rule for a larger array, including reserving the
        # hidden return pointer before placing the declared arguments.
        for cc in conventions:
            large_ret = cc.return_val(large)
            big_ret = cc.return_val(big)
            assert isinstance(large_ret, SimReferenceArgument)
            assert isinstance(big_ret, SimReferenceArgument)
            assert large_ret.ptr_loc == big_ret.ptr_loc == SimStackArg(0, 4)
            assert cc.return_in_implicit_outparam(large) is True

            array_proto = SimTypeFunction([SimTypeInt(), SimTypeInt()], large).with_arch(arch)
            struct_proto = SimTypeFunction([SimTypeInt(), SimTypeInt()], big).with_arch(arch)
            assert [list(loc.get_footprint()) for loc in cc.arg_locs(array_proto)] == [
                list(loc.get_footprint()) for loc in cc.arg_locs(struct_proto)
            ]

            # A union is placed like its widest member, as the layout helper already does.
            union_ret = cc.return_val(union)
            int_ret = cc.return_val(SimTypeInt().with_arch(arch))
            assert union_ret is not None
            assert int_ret is not None
            assert set(union_ret.get_footprint()) == set(int_ret.get_footprint())

            # Arrays without a concrete layout stay on the named aggregate-refusal path instead of
            # reaching the layout helper with a zero or unknown size.
            incomplete = SimTypeArray(SimTypeChar(), None).with_arch(arch)
            unsized = SimTypeArray(SimTypeBottom(), 2).with_arch(arch)
            for unrepresentable in incomplete, unsized:
                with self.assertRaises(AngrTypeError):
                    cc.return_val(unrepresentable)
                assert cc.return_in_implicit_outparam(unrepresentable) is False

    @staticmethod
    def _ppc64_arg_locs(arch, args):
        cc = calling_conventions.SimCCPowerPC64(arch)
        proto = SimTypeFunction(list(args), SimTypeInt()).with_arch(arch)
        return [loc.get_footprint() for loc in cc.arg_locs(proto)]

    def test_ppc64_lays_a_wide_argument_out_in_the_parameter_save_area(self):
        # Both PowerPC64 ELF ABIs map every argument by value into one parameter save area whose
        # first eight doublewords are r3-r10. SimCCPowerPC64 named the registers and nothing else,
        # so an argument wider than one of them reached the base convention, was offered a register
        # rather than a stack slot, and was refused; every caller of arg_locs loses the whole
        # function when that happens. The placements below are doubleword-sized either way, so they
        # are the same on both endiannesses.
        pair = SimStruct({"x": SimTypeLongLong(), "y": SimTypeLongLong()}, name="Pair")
        big = SimStruct({"a": SimTypeLongLong(), "b": SimTypeLongLong(), "c": SimTypeLongLong()}, name="Big")
        integer = SimTypeInt()

        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.arch_from_id("ppc64", endness=endness)

            def locs(*args, _arch=arch):
                return self._ppc64_arg_locs(_arch, args)

            # A 128-bit scalar takes two doublewords, and they are consecutive: nothing here is
            # aligned to an even-numbered one, which is what "two consecutive GPRs, two consecutive
            # doublewords, or a GPR and a doubleword" says and what gcc does for TImode.
            assert locs(types.SimTypeInt128())[0] == {SimRegArg("r3", 8), SimRegArg("r4", 8)}
            assert locs(integer, types.SimTypeInt128())[1] == {SimRegArg("r4", 8), SimRegArg("r5", 8)}

            # An aggregate is passed by value in as many doublewords as it needs. Nothing is passed
            # by reference on these ABIs, which is where they differ from AAPCS64.
            assert locs(pair)[0] == {SimRegArg("r3", 8), SimRegArg("r4", 8)}
            assert locs(big)[0] == {SimRegArg("r3", 8), SimRegArg("r4", 8), SimRegArg("r5", 8)}

            # Go's string, interface and slice headers are aggregates too, and a Go function on
            # this architecture is given this convention.
            assert locs(GoSimTypeString())[0] == {SimRegArg("r3", 8), SimRegArg("r4", 8)}
            assert locs(GoSimTypeInterface())[0] == {SimRegArg("r3", 8), SimRegArg("r4", 8)}
            assert locs(GoSimTypeSlice(SimTypeChar()))[0] == {
                SimRegArg("r3", 8),
                SimRegArg("r4", 8),
                SimRegArg("r5", 8),
            }

            # The save area is one array, so an argument may take the last register and carry on
            # into memory rather than being pushed wholesale onto the stack -- "a GPR and a
            # doubleword" for the scalar, and the same for an aggregate.
            assert locs(*[integer] * 7, pair)[7] == {SimRegArg("r10", 8), SimStackArg(0x70, 8)}
            assert locs(*[integer] * 7, types.SimTypeInt128())[7] == {SimRegArg("r10", 8), SimStackArg(0x70, 8)}

            # Once the registers are gone the save area continues in memory.
            assert locs(*[integer] * 8, pair)[8] == {SimStackArg(0x70, 8), SimStackArg(0x78, 8)}

            # Only a parameter of non-zero size is allocated a doubleword, so an empty aggregate
            # leaves the next argument where it would have been.
            empty = SimStruct({}, name="Empty")
            assert locs(empty, integer) == [set(), locs(integer)[0]]

    def test_ppc64_wide_arguments_reach_a_real_callsite(self):
        # The placements have to survive setup_callsite and get_args as well as arg_locs, so this
        # runs on one fixture of each endianness: aggregates land the same way on both, the halves
        # of a value wider than a doubleword do not.
        pair = SimStruct({"x": SimTypeLongLong(), "y": SimTypeLongLong()}, name="Pair")
        big = SimStruct({"a": SimTypeLongLong(), "b": SimTypeLongLong(), "c": SimTypeLongLong()}, name="Big")
        tiny = SimStruct({"c": SimTypeChar()}, name="Tiny")
        one = SimStruct({"a": SimTypeInt()}, name="One")
        quad = SimStruct({"q": types.SimTypeInt128(), "y": SimTypeLongLong()}, name="Quad")
        integer = SimTypeInt()

        for port in ("ppc64el", "ppc64"):
            proj = Project(os.path.join(test_location, port, "fauxware"), auto_load_libs=False)
            big_endian = proj.arch.memory_endness == archinfo.Endness.BE
            cc = calling_conventions.SimCCPowerPC64(proj.arch)
            entry = proj.loader.find_symbol("main")
            assert entry is not None
            addr = entry.rebased_addr

            def call(args, values, _proj=proj, _cc=cc, _addr=addr):
                proto = SimTypeFunction(list(args), integer).with_arch(_proj.arch)
                state = _proj.factory.call_state(_addr, *values, cc=_cc, prototype=proto)
                return state, _cc.get_args(state, proto)

            def reg(state, name):
                return state.solver.eval(state.regs.get(name))

            # Two aggregates by value, in five consecutive registers between the two integers.
            state, back = call([integer, pair, big, integer], [7, {"x": 11, "y": 22}, {"a": 33, "b": 44, "c": 55}, 9])
            registers = ["r3", "r4", "r5", "r6", "r7", "r8", "r9"]
            assert [reg(state, name) for name in registers] == [7, 11, 22, 33, 44, 55, 9]
            assert state.solver.eval(back[2]["c"]) == 55

            # A 128-bit scalar takes the next two consecutive registers, and which half goes in
            # the lower-numbered one depends on the byte order: big-endian puts the most
            # significant doubleword there, little-endian the least.
            state, back = call([integer, types.SimTypeInt128()], [5, (7 << 64) | 9])
            assert reg(state, "r3") == 5
            assert [reg(state, "r4"), reg(state, "r5")] == ([7, 9] if big_endian else [9, 7])
            assert state.solver.eval(back[1]) == (7 << 64) | 9

            # A member wider than a doubleword is ordered the same way inside an aggregate. This one
            # needs 16-byte alignment, so it starts on an even doubleword and r4 is skipped.
            state, back = call([integer, quad], [5, {"q": (0xAAAA << 64) | 0xBBBB, "y": 0xCCCC}])
            halves = [0xAAAA, 0xBBBB] if big_endian else [0xBBBB, 0xAAAA]
            assert [reg(state, name) for name in ("r3", "r5", "r6", "r7")] == [5, *halves, 0xCCCC]
            assert state.solver.eval(back[1]["q"]) == (0xAAAA << 64) | 0xBBBB

            # An aggregate smaller than a doubleword is "in the least-significant bits of the
            # doubleword", in a register and in memory alike, and a struct value still reaches it.
            state, back = call([integer] * 7 + [tiny], [*range(1, 8), {"c": 0x5A}])
            assert state.solver.eval(state.regs.r10[7:0]) == 0x5A
            assert state.solver.eval(back[7]["c"]) == 0x5A

            state, back = call([integer] * 8 + [one], [*range(1, 9), {"a": 0x11223344}])
            slot = state.memory.load(state.regs.sp + 0x70, 8, endness=proj.arch.memory_endness)
            assert state.solver.eval(slot[31:0]) == 0x11223344
            assert state.solver.eval(back[8]["a"]) == 0x11223344

            # In memory an aggregate is aligned the same way, so after nine integers this one skips
            # the doubleword at 0x78, and its __int128 is in memory order: most significant half
            # first on big-endian. The integer after it follows its 32 bytes.
            value = {"q": (0xAAAA << 64) | 0xBBBB, "y": 0xCCCC}
            state, back = call([integer] * 9 + [quad, integer], [*range(1, 10), value, 0x77])

            def slot_at(offset, _state=state, _proj=proj):
                load = _state.memory.load(_state.regs.sp + offset, 8, endness=_proj.arch.memory_endness)
                return _state.solver.eval(load)

            assert [slot_at(offset) for offset in (0x80, 0x88, 0x90)] == [*halves, 0xCCCC]
            assert slot_at(0xA0) & 0xFFFFFFFF == 0x77
            assert [state.solver.eval(back[9][name]) for name in ("q", "y")] == [value["q"], value["y"]]
            assert state.solver.eval(back[10]) == 0x77

    def test_ppc64_puts_a_sub_word_argument_at_the_right_end_of_the_doubleword(self):
        # "Pad an aggregate or union smaller than one doubleword in size, but having a non-zero
        # size, so that it is in the least-significant bits of the doubleword" -- ELFv2 2.2.3.3;
        # ELFv1 3.2.3 says it "is padded so that it appears in the least significant bits of the
        # doubleword". On big-endian that is reg_offset 4 for four bytes, not 0. An opaque C++ class
        # has no members to lay out and is passed as an integer, which lands in the same place.
        for endness, offset in ((archinfo.Endness.BE, 4), (archinfo.Endness.LE, 0)):
            arch = archinfo.arch_from_id("ppc64", endness=endness)
            opaque = SimCppClass(unique_name="Opaque", name="Opaque", members={}, size=32)
            assert self._ppc64_arg_locs(arch, [opaque])[0] == {SimRegArg("r3", 4, offset)}

            one = SimStruct({"a": SimTypeInt()}, name="One")
            assert self._ppc64_arg_locs(arch, [one])[0] == {SimRegArg("r3", 4, offset)}

            # A doubleword or wider aggregate is padded at its tail instead, so it starts at 0.
            pair = SimStruct({"x": SimTypeLongLong(), "y": SimTypeLongLong()}, name="Pair")
            assert self._ppc64_arg_locs(arch, [pair])[0] == {SimRegArg("r3", 8, 0), SimRegArg("r4", 8, 0)}

    def test_ppc64_aligns_an_aggregate_by_its_own_alignment(self):
        # "Aggregrates and unions are aligned according to their alignment requirements. This may
        # result in doublewords being skipped for alignment" -- ELFv1 3.2.3; ELFv2 2.2.3.3 says
        # "Other aggregates are normally aligned in accordance with the aggregate's defined
        # alignment". A 128-bit integer on its own gets "two consecutive GPRs, two consecutive
        # doublewords, or a GPR and a doubleword" (ELFv2) and is not aligned.
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.arch_from_id("ppc64", endness=endness)
            quad = SimStruct({"q": types.SimTypeInt128(), "y": SimTypeLongLong()}, name="Quad")
            assert quad.with_arch(arch).alignment == 16, quad.with_arch(arch).alignment

            # r4 is skipped: the aggregate has to start on an even doubleword.
            locs = self._ppc64_arg_locs(arch, [SimTypeInt(), quad])
            assert locs[1] == {SimRegArg("r5", 8, 0), SimRegArg("r6", 8, 0), SimRegArg("r7", 8, 0)}
            # ... and it does not move when it already is on one.
            assert self._ppc64_arg_locs(arch, [quad])[0] == {
                SimRegArg("r3", 8, 0),
                SimRegArg("r4", 8, 0),
                SimRegArg("r5", 8, 0),
            }
            # A scalar __int128 stays consecutive from r4.
            halves = self._ppc64_arg_locs(arch, [SimTypeInt(), types.SimTypeInt128()])[1]
            assert halves == {SimRegArg("r4", 8, 0), SimRegArg("r5", 8, 0)}, halves

            # The rule is the same once the registers are used up. After nine doublewords the tenth
            # is odd and is skipped, and the next argument comes after all 32 bytes of the aggregate;
            # after eight nothing is skipped. clang 22 places both calls this way on powerpc64. On
            # powerpc64le it puts every slot 0x10 lower, because the ELFv2 save area starts at sp+32 and
            # STACKARG_SP_BUFF is ELFv1's 0x70 for both; the slots relative to each other are the same.
            longs = [SimTypeLongLong()] * 9
            locs = self._ppc64_arg_locs(arch, [*longs, quad, SimTypeLongLong()])
            assert locs[8] == {SimStackArg(0x70, 8)}
            assert locs[9] == {SimStackArg(0x80, 8), SimStackArg(0x88, 8), SimStackArg(0x90, 8)}, locs[9]
            assert locs[10] == {SimStackArg(0xA0, 8)}, locs[10]
            locs = self._ppc64_arg_locs(arch, [*longs[:8], quad, SimTypeLongLong()])
            assert locs[8] == {SimStackArg(0x70, 8), SimStackArg(0x78, 8), SimStackArg(0x80, 8)}, locs[8]
            assert locs[9] == {SimStackArg(0x90, 8)}, locs[9]

    def test_ppc64_counts_an_aggregates_tail_padding(self):
        # "The size of any object, including aggregates and unions, is always a multiple of the
        # alignment of the object" -- ELFv1 3.1.6 -- and an argument takes as many doublewords as it
        # uses in memory. SimUnion leaves the tail padding out of its size, and SimStruct did too
        # before it padded its own, so it has to be counted or every later argument lands a doubleword
        # early. A packed struct has no tail padding and is aligned to a byte. Every placement below
        # is what clang 22 emits for the same C on powerpc64 and powerpc64le.
        quad = SimStruct({"q": types.SimTypeInt128(), "y": SimTypeLongLong()}, name="Quad")  # sizeof 32
        five = SimUnion({"a": SimTypeInt(), "c": SimTypeArray(SimTypeChar(), 5)}, name="Five")  # sizeof 8
        packed = SimStruct({"a": SimTypeInt(), "b": SimTypeChar()}, name="Packed", pack=True)  # sizeof 5
        packed_quad = SimStruct({"c": SimTypeChar(), "q": types.SimTypeInt128()}, name="PackedQuad", pack=True)
        integer = SimTypeInt()

        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.arch_from_id("ppc64", endness=endness)

            def registers(*args, _arch=arch):
                placed = self._ppc64_arg_locs(_arch, args)
                assert all(isinstance(loc, SimRegArg) for locs in placed for loc in locs), placed
                return [{loc.reg_name for loc in locs if isinstance(loc, SimRegArg)} for locs in placed]

            # Quad is 32 bytes in C: four doublewords, after the skipped r4.
            assert registers(integer, quad, integer)[2] == {"r9"}
            assert registers(quad, integer)[1] == {"r7"}

            # union {int; char[5]} is 8 bytes, a whole doubleword, so it starts at its first byte on
            # either byte order rather than in the least significant five.
            assert self._ppc64_arg_locs(arch, [five])[0] == {SimRegArg("r3", 1, i) for i in range(5)}

            # A packed struct of 5 bytes is shorter than a doubleword and sits at its least
            # significant end, and one holding an __int128 starts on the next doubleword, odd or not.
            proto = SimTypeFunction([packed], integer).with_arch(arch)
            placed = calling_conventions.SimCCPowerPC64(arch).arg_locs(proto)[0]
            assert isinstance(placed, SimStructArg), placed
            members = placed.locs
            a, b = (3, 7) if endness == archinfo.Endness.BE else (0, 4)
            assert members == {"a": SimRegArg("r3", 4, a), "b": SimRegArg("r3", 1, b)}, members
            assert registers(integer, packed_quad, integer)[1:] == [{"r4", "r5", "r6"}, {"r7"}]

    def test_ppc64_pads_a_short_aggregate_at_a_real_callsite(self):
        # The same through call_state and get_args. On big-endian, struct {int; char} fills the
        # doubleword from its most significant byte and struct {short; char} fills the low word,
        # each with its tail padding below it.
        int_char = SimStruct({"a": SimTypeInt(), "b": SimTypeChar()}, name="IntChar")  # sizeof 8
        short_char = SimStruct({"a": types.SimTypeShort(), "b": SimTypeChar()}, name="ShortChar")  # sizeof 4
        quad = SimStruct({"q": types.SimTypeInt128(), "y": SimTypeLongLong()}, name="Quad")
        integer = SimTypeInt()

        for port in ("ppc64el", "ppc64"):
            proj = Project(os.path.join(test_location, port, "fauxware"), auto_load_libs=False)
            big_endian = proj.arch.memory_endness == archinfo.Endness.BE
            cc = calling_conventions.SimCCPowerPC64(proj.arch)
            entry = proj.loader.find_symbol("main")
            assert entry is not None
            addr = entry.rebased_addr

            def call(args, values, _proj=proj, _cc=cc, _addr=addr):
                proto = SimTypeFunction(list(args), integer).with_arch(_proj.arch)
                state = _proj.factory.call_state(_addr, *values, cc=_cc, prototype=proto)
                return state, _cc.get_args(state, proto)

            state, back = call([int_char], [{"a": 0x11223344, "b": 0x55}])
            r3 = state.regs.r3
            assert state.solver.eval(r3[63:24] if big_endian else r3[39:0]) == (
                0x1122334455 if big_endian else 0x5511223344
            )
            assert [state.solver.eval(back[0][name]) for name in ("a", "b")] == [0x11223344, 0x55]

            state, back = call([short_char], [{"a": 0x1122, "b": 0x33}])
            r3 = state.regs.r3
            assert state.solver.eval(r3[31:8] if big_endian else r3[23:0]) == (0x112233 if big_endian else 0x331122)
            assert [state.solver.eval(back[0][name]) for name in ("a", "b")] == [0x1122, 0x33]

            state, back = call([integer, quad, integer], [1, {"q": (0xAAAA << 64) | 0xBBBB, "y": 0xCCCC}, 0x77])
            assert state.solver.eval(state.regs.r9) == 0x77
            assert state.solver.eval(back[2]) == 0x77

    def test_ppc64_leaves_floating_point_arguments_where_they_were(self):
        # Floating-point arguments are placed by the base convention exactly as before: this
        # change does not touch how f1-f13 are modelled.
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.arch_from_id("ppc64", endness=endness)
            args = [SimTypeDouble(), SimTypeInt(), types.SimTypeFloat()]
            cc = calling_conventions.SimCCPowerPC64(arch)
            proto = SimTypeFunction(args, SimTypeInt()).with_arch(arch)
            base = SimCC.next_arg
            session = cc.arg_session(proto.returnty)
            expected = [base(cc, session, ty) for ty in proto.args]
            assert cc.arg_locs(proto) == expected

    def test_ppc64_leaves_a_string_to_the_base_convention(self):
        # A by-value string's size is a placeholder, not a layout, so it is not spread over the
        # parameter save area: the base convention decides what happens to it, whatever that is.
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.arch_from_id("ppc64", endness=endness)
            cc = calling_conventions.SimCCPowerPC64(arch)
            for ty in (types.SimTypeString(), types.SimTypeWString()):
                proto = SimTypeFunction([SimTypeInt(), ty], SimTypeInt()).with_arch(arch)
                session = cc.arg_session(proto.returnty)
                try:
                    expected = [SimCC.next_arg(cc, session, t) for t in proto.args]
                except (TypeError, ValueError) as e:
                    expected = type(e)
                try:
                    placed = cc.arg_locs(proto)
                except (TypeError, ValueError) as e:
                    placed = type(e)
                assert placed == expected, (ty, placed, expected)

    def test_mips_o32_big_endian_puts_the_high_word_first(self):
        # A value wider than a word is laid out over its words in address order, and SimComboArg takes
        # locations least-significant first. On big-endian the high word is at the lower address and so in
        # the lower-numbered register: clang 21 passes f(0x7777777788888888LL) as $4 = 0x77777777,
        # $5 = 0x88888888 on mips-linux-gnu, and a struct holding that long long the same way.
        wide = SimTypeLongLong()
        boxed = SimStruct({"x": SimTypeLongLong()}, name="L")
        value = 0x7777777788888888

        for port in ("mips", "mipsel"):
            proj = Project(os.path.join(test_location, port, "fauxware"), auto_load_libs=False)
            big_endian = proj.arch.memory_endness == archinfo.Endness.BE
            cc = calling_conventions.SimCCO32(proj.arch)
            entry = proj.loader.find_symbol("main")
            assert entry is not None

            def call(arg, val, _proj=proj, _cc=cc, _addr=entry.rebased_addr):
                proto = SimTypeFunction([arg], SimTypeInt()).with_arch(_proj.arch)
                state = _proj.factory.call_state(_addr, val, cc=_cc, prototype=proto)
                return state, _cc.get_args(state, proto)[0]

            def word(state, name, _arch=proj.arch):
                return state.solver.eval(
                    state.registers.load(_arch.registers[name][0], 4, endness=_arch.register_endness)
                )

            words = [0x77777777, 0x88888888] if big_endian else [0x88888888, 0x77777777]
            state, back = call(wide, value)
            assert [word(state, "a0"), word(state, "a1")] == words
            assert state.solver.eval(back) == value

            state, back = call(boxed, {"x": value})
            assert [word(state, "a0"), word(state, "a1")] == words
            assert state.solver.eval(back["x"]) == value

            # A double in $f12/$f13 is a register pair, not memory: its even register holds the low word on
            # either byte order (VEX lifts mthc1 $f12 as a write to f13), so it is placed as it was.
            state, back = call(SimTypeDouble(), 1.0)
            assert [word(state, "f13"), word(state, "f12")] == [0x3FF00000, 0]
            assert state.solver.eval(back) == 1.0

    def test_big_endian_arm_puts_the_high_word_in_the_lower_register(self):
        # clang 21 on armeb-linux-gnueabi passes f(0x7777777788888888LL) as r0 = 0x77777777 and
        # r1 = 0x88888888, and f(1.0) as r0 = 0x3ff00000 and r1 = 0: a double in core registers is ordered
        # like a long long, and so is a struct holding either. SimComboArg takes the low word first.
        # angr/binaries has no big-endian ARM object, so this checks the placement alone.
        cases = {
            "long long": SimTypeLongLong(),
            "double": SimTypeDouble(),
            "struct": SimStruct({"x": SimTypeLongLong()}, name="L"),
        }
        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.ArchARM(endness)
            cc = SimCCARM(arch)
            low_first = [SimRegArg("r0", 4), SimRegArg("r1", 4)]
            expected = low_first[::-1] if endness == archinfo.Endness.BE else low_first
            for name, ty in cases.items():
                loc = cc.arg_locs(SimTypeFunction([ty], SimTypeInt()).with_arch(arch))[0]
                if isinstance(loc, SimStructArg):
                    loc = loc.locs["x"]
                assert isinstance(loc, SimComboArg), name
                assert loc.locations == expected, (endness, name, loc.locations)

    def test_s390x_passes_a_wide_value_by_reference_in_memory_order(self):
        # zSeries passes an __int128 by reference, and the copy the pointer names is ordinary big-endian
        # memory: clang 21 stores the high doubleword at offset 0 and the low one at 8 (s390x-linux-gnu).
        proj = Project(os.path.join(test_location, "s390x", "fauxware"), auto_load_libs=False)
        cc = SimCCS390X(proj.arch)
        entry = proj.loader.find_symbol("main")
        assert entry is not None
        proto = SimTypeFunction([types.SimTypeInt128()], SimTypeInt()).with_arch(proj.arch)
        state = proj.factory.call_state(
            entry.rebased_addr, (0x1111111122222222 << 64) | 0x3333333344444444, cc=cc, prototype=proto
        )
        copy = [state.memory.load(state.regs.r2 + offset, 8, endness=archinfo.Endness.BE) for offset in (0, 8)]
        assert [state.solver.eval(half) for half in copy] == [0x1111111122222222, 0x3333333344444444]

        # A class whose declared size is smaller than its members cannot be laid out member by member, and
        # its unrefined words are kept in the same order.
        short = SimCppClass(
            unique_name="K",
            name="K",
            members={"a": SimTypeLongLong(), "b": SimTypeLongLong(), "c": SimTypeLongLong()},
            size=128,
        )
        loc = cc.arg_locs(SimTypeFunction([short], SimTypeInt()).with_arch(proj.arch))[0]
        assert isinstance(loc, SimReferenceArgument)
        assert isinstance(loc.main_loc, SimComboArg)
        assert loc.main_loc.locations == [SimStackArg(8, 8), SimStackArg(0, 8)]

    def test_mips_o32_big_endian_returns_the_high_word_in_v0(self):
        # A long long comes back in v0/v1 with its words in address order, as it goes in through a0/a1: clang 21
        # returns 0x1111111122222222LL as $2 = 0x11111111 and $3 = 0x22222222 on mips-linux-gnu. llabs and
        # __divdi3 in each libc take long longs and return one, so the result is right only when the
        # arguments and the return value are both read in the right order.
        cases = [
            ("llabs", (-5,), 5),
            ("llabs", (-0x123456789,), 0x123456789),
            ("__divdi3", (100, -7), -14),
            ("__divdi3", (-0x100000000, 3), -0x55555555),
        ]
        for port in ("mips", "mipsel"):
            proj = Project(os.path.join(test_location, port, "libc.so.6"), auto_load_libs=False)
            big_endian = proj.arch.memory_endness == archinfo.Endness.BE
            cc = calling_conventions.SimCCO32(proj.arch)
            for name, args, expected in cases:
                symbol = proj.loader.find_symbol(name)
                assert symbol is not None
                proto = SimTypeFunction([SimTypeLongLong()] * len(args), SimTypeLongLong()).with_arch(proj.arch)
                func = proj.factory.callable(symbol.rebased_addr, prototype=proto, cc=cc, concrete_only=True)
                result = func(*args)
                assert isinstance(result, claripy.ast.BV)
                assert func.result_state is not None
                assert func.result_state.solver.eval(result) == expected & 0xFFFF_FFFF_FFFF_FFFF, (port, name, args)

            state = proj.factory.blank_state()
            cc.set_return_val(state, 0x1111111122222222, SimTypeLongLong().with_arch(proj.arch))
            words = [
                state.solver.eval(state.registers.load(name, 4, endness=proj.arch.register_endness))
                for name in ("v0", "v1")
            ]
            assert words == ([0x11111111, 0x22222222] if big_endian else [0x22222222, 0x11111111])

    def test_big_endian_arm_and_powerpc_return_the_high_word_in_the_lower_register(self):
        # clang 21 returns 0x1111111122222222LL as r0 = 0x11111111 and r1 = 0x22222222 on armeb-linux-gnueabi,
        # and as r3 = 0x11111111 and r4 = 0x22222222 on powerpc-linux-gnu. SimComboArg takes the low word first.
        # angr/binaries has no big-endian ARM object; tests/ppc/fauxware is big-endian PowerPC.
        for cc_cls, arch_cls, regs in (
            (SimCCARM, archinfo.ArchARM, ("r0", "r1")),
            (calling_conventions.SimCCPowerPC, archinfo.ArchPPC32, ("r3", "r4")),
        ):
            for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
                arch = arch_cls(endness)
                low_first = [SimRegArg(regs[0], 4), SimRegArg(regs[1], 4)]
                expected = low_first[::-1] if endness == archinfo.Endness.BE else low_first
                loc = cc_cls(arch).return_val(SimTypeLongLong().with_arch(arch))
                assert isinstance(loc, SimComboArg)
                assert loc.locations == expected, (cc_cls, endness, loc.locations)

        proj = Project(os.path.join(test_location, "ppc", "fauxware"), auto_load_libs=False)
        assert proj.arch.memory_endness == archinfo.Endness.BE
        cc = calling_conventions.SimCCPowerPC(proj.arch)
        ty = SimTypeLongLong().with_arch(proj.arch)
        state = proj.factory.blank_state()
        cc.set_return_val(state, 0x1111111122222222, ty)
        assert [state.solver.eval(state.regs.r3), state.solver.eval(state.regs.r4)] == [0x11111111, 0x22222222]
        ret = cc.return_val(ty)
        assert ret is not None
        assert state.solver.eval(ret.get_value(state)) == 0x1111111122222222

    def test_an_aggregate_with_no_layout_is_refused_with_a_type_error(self):
        # SimStruct.offsets has no entry for a member with no size, and an array with no length or of
        # elements with no size has no layout. refine_locs_with_struct_type refuses both with an
        # AngrTypeError, a TypeError like the base convention's refusal of an aggregate, where it used to
        # raise KeyError or fail an assert, for PowerPC64 and for every other convention that lays
        # aggregates out with it.
        long_ = SimTypeLongLong()
        unsized = SimStruct({"a": SimTypeBottom(), "y": long_}, name="Unsized")
        cannot = [
            unsized,
            SimStruct({"a": SimTypeRef("undefined_t", SimStruct), "y": long_}, name="Undefined"),
            SimStruct({"n": long_, "data": SimTypeArray(SimTypeChar())}, name="Flexible"),
            SimStruct({"n": long_, "data": SimTypeArray(unsized, 2)}, name="OfUnsized"),
            SimStruct({"inner": unsized, "y": long_}, name="Nested"),
            SimUnion({"s": unsized, "y": long_}, name="Either"),
        ]
        conventions = [
            (archinfo.arch_from_id("ppc64", endness=endness), calling_conventions.SimCCPowerPC64)
            for endness in (archinfo.Endness.BE, archinfo.Endness.LE)
        ] + [(archinfo.arch_from_id("x86"), SimCCCdecl)]
        for arch, cc_class in conventions:
            cc = cc_class(arch)
            for ty in cannot:
                proto = SimTypeFunction([SimTypeInt(), ty], SimTypeInt()).with_arch(arch)
                with self.assertRaisesRegex(AngrTypeError, "I don't know how to lay out"):
                    cc.arg_locs(proto)

        # The check is made member by member, where the missing offset used to be read, so a class declared
        # smaller than the members before such a member still gets the locations its own size reserves.
        bot = SimTypeBottom()
        short = SimCppClass(unique_name="Short", name="Short", members={"a": long_, "b": bot}, size=32)
        wide = SimCppClass(unique_name="Wide", name="Wide", members={"a": long_, "c": long_, "b": bot}, size=64)
        x86 = archinfo.arch_from_id("x86")
        locs = SimCCCdecl(x86).arg_locs(SimTypeFunction([short, wide], SimTypeInt()).with_arch(x86))
        assert [set(loc.get_footprint()) for loc in locs] == [
            {SimStackArg(4, 4)},
            {SimStackArg(8, 4), SimStackArg(0xC, 4)},
        ]

        for endness in (archinfo.Endness.BE, archinfo.Endness.LE):
            arch = archinfo.arch_from_id("ppc64", endness=endness)
            # A union is laid out as its first member of the union's own size, so a member that could
            # not be laid out beside that one does not stop it being placed, and an array of no
            # elements has nothing to lay out whatever its elements are.
            for other in (SimTypeBottom(), SimTypeArray(SimTypeChar()), SimStruct({"a": SimTypeBottom()}, name="Bot")):
                some = SimUnion({"a": other, "y": long_}, name="Some")
                assert self._ppc64_arg_locs(arch, [some, long_]) == [{SimRegArg("r3", 8)}, {SimRegArg("r4", 8)}], other
            empty = SimStruct({"n": long_, "z": SimTypeArray(unsized, 0)}, name="NoneOfThem")
            assert self._ppc64_arg_locs(arch, [empty, long_]) == [{SimRegArg("r3", 8)}, {SimRegArg("r4", 8)}]
            assert self._ppc64_arg_locs(arch, [wide, long_]) == [{SimRegArg("r3", 8)}, {SimRegArg("r4", 8)}]

    def test_microsoft_fastcall_aggregate_return(self):
        # Regression test: __fastcall changes how arguments are passed, not how values are returned.
        # Without a return_val override the base class refuses every aggregate return type, and a
        # decompiled function returning a small struct comes out empty. This is the return-side
        # counterpart of test_microsoft_fastcall_large_arg above.
        arch = archinfo.arch_from_id("x86")
        fastcall = SimCCMicrosoftFastcall(arch)
        cdecl = SimCCMicrosoftCdecl(arch)

        small = SimStruct({"ptr": SimTypePointer(SimTypeChar()), "len": SimTypeInt()}, name="fatptr").with_arch(arch)
        large = SimStruct({f"f{i}": SimTypeInt() for i in range(8)}, name="big").with_arch(arch)

        # An eight-byte aggregate comes back in EAX:EDX, the same as __cdecl on Windows x86.
        small_ret = fastcall.return_val(small)
        assert isinstance(small_ret, SimStructArg)
        assert list(small_ret.locs.values()) == [SimRegArg("eax", 4), SimRegArg("edx", 4)]
        cdecl_small = cdecl.return_val(small)
        assert isinstance(cdecl_small, SimStructArg)
        assert set(small_ret.get_footprint()) == set(cdecl_small.get_footprint())
        assert fastcall.return_in_implicit_outparam(small) is False

        # A larger one is written through a hidden pointer. That pointer is the call's first
        # argument, so __fastcall passes it in ECX -- not in the stack slot __cdecl uses. This is
        # why the implementation cannot simply be inherited from the cdecl convention.
        large_ret = fastcall.return_val(large)
        assert isinstance(large_ret, SimReferenceArgument)
        assert large_ret.ptr_loc == SimRegArg("ecx", 4)
        cdecl_large = cdecl.return_val(large)
        assert isinstance(cdecl_large, SimReferenceArgument)
        assert cdecl_large.ptr_loc == SimStackArg(0, 4)
        assert fastcall.return_in_implicit_outparam(large) is True

        # The hidden pointer consumes ECX, so the declared arguments shift along.
        proto = SimTypeFunction([SimTypeInt(), SimTypeInt()], large).with_arch(arch)
        assert [list(loc.get_footprint()) for loc in fastcall.arg_locs(proto)] == [
            [SimRegArg("edx", 4)],
            [SimStackArg(0x4, 4)],
        ]

    def test_float_argument_for_an_int_parameter_truncates(self):
        # C converts a float passed for an integer parameter by truncating it
        p = load_shellcode(b"\x90", arch="amd64")
        state = p.factory.blank_state()
        cases = ((1.5, True, 1), (-2.75, True, -2), (3.9, False, 3))
        for value, signed, expected in cases:
            arg = claripy.FPV(value, claripy.FSORT_DOUBLE)
            ty = types.SimTypeInt(signed=signed).with_arch(p.arch)
            bv = SimCC._standardize_value(arg, ty, state, None)
            assert state.solver.eval(bv) == expected & 0xFFFFFFFF, value


if __name__ == "__main__":
    main()
