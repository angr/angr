#!/usr/bin/env python3
from __future__ import annotations

from angr.enums import Flavors

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest import mock

import archinfo

import angr
from angr.analyses.calling_convention.fact_collector import KIND_CONST, FactCollector, FactCollectorCallbacks
from angr.calling_conventions import (
    SimCCCdecl,
    SimCCMicrosoftCdecl,
    SimCCStdcall,
    SimCCSystemVAMD64,
    SimRegArg,
    SimStackArg,
    default_cc,
)
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import (
    SimTypeBottom,
    SimTypeChar,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypePointer,
)
from angr.utils.ssa import get_reg_offset_base
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
class TestFactCollector(unittest.TestCase):
    @staticmethod
    def _collect_shellcode_facts(code: bytes, arch: str = "amd64"):
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch=arch, load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        return project.analyses.FunctionFactCollector(cfg.kb.functions[base_addr])

    def test_x86_extra_pop_from_returns(self):
        # `pop ecx; push ecx; ret` pops nothing beyond the return address
        self.assertEqual(self._collect_shellcode_facts(bytes.fromhex("5951c3"), arch="x86").extra_pop, 0)
        # ret 8
        self.assertEqual(self._collect_shellcode_facts(bytes.fromhex("c20800"), arch="x86").extra_pop, 8)

    def test_fp_return_hints(self):
        xmm0_offset, xmm0_size = archinfo.ArchAMD64().registers["xmm0"]
        xmm0_range = xmm0_offset, xmm0_offset + xmm0_size

        # movaps xmm0, xmm1; ret
        hints = self._collect_shellcode_facts(bytes.fromhex("0f28c1c3")).fp_return_hints(xmm0_range)
        assert hints is not None
        assert hints.writer_blocks == {0x400000}
        assert hints.ret_callees == []
        assert hints.narrows_float is False

        # mov eax, 1; ret
        hints = self._collect_shellcode_facts(bytes.fromhex("b801000000c3")).fp_return_hints(xmm0_range)
        assert hints is not None
        assert hints.writer_blocks == set()
        assert hints.narrows_float is False

        # cvtsd2ss xmm0, xmm0; ret
        hints = self._collect_shellcode_facts(bytes.fromhex("f20f5ac0c3")).fp_return_hints(xmm0_range)
        assert hints is not None
        assert hints.writer_blocks == {0x400000}
        assert hints.narrows_float is True

        # caller: call callee; ret. callee: movaps xmm0, xmm1; ret
        code = bytes.fromhex("e80b000000c3") + b"\xcc" * 10 + bytes.fromhex("0f28c1c3")
        hints = self._collect_shellcode_facts(code).fp_return_hints(xmm0_range)
        assert hints is not None
        assert hints.writer_blocks == set()
        assert hints.ret_callees == [0x400010]

    def test_retval_from_callee_prototype_of_flavor(self):
        # caller: call callee; ret. callee: mov eax, 1; ret
        code = bytes.fromhex("e80b000000c3") + b"\xcc" * 10 + bytes.fromhex("b801000000c3")
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch="amd64", load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr, base_addr + 0x10],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        caller, callee = cfg.kb.functions[base_addr], cfg.kb.functions[base_addr + 0x10]
        callee.calling_convention = SimCCSystemVAMD64(project.arch)
        callee.prototype = SimTypeFunction([], SimTypeInt()).with_arch(project.arch)
        # a non-default flavor knows the callee returns nothing
        callee.set_prototype(Flavors.RUST_FLAVOR, SimTypeFunction([], None).with_arch(project.arch))
        self.assertEqual(project.analyses.FunctionFactCollector(caller).retval_size, 4)
        self.assertIsNone(project.analyses.FunctionFactCollector(caller, flavor=Flavors.RUST_FLAVOR).retval_size)

    def test_first_argument_passed_on_to_a_callee(self):
        # f: x = g(x, 1). On these architectures the first argument and the return value share a register, which the
        # call writes after g reads it.
        words = {
            # f: stp x29, x30, [sp, -16]!; mov w1, #1; bl g; ldp x29, x30, [sp], 16; ret; nop * 3
            # g: add w0, w0, w1; ret
            "aarch64": [0xA9BF7BFD, 0x52800021, 0x94000006, 0xA8C17BFD, 0xD65F03C0] + [0xD503201F] * 3,
            # f: push {r4, lr}; mov r1, #1; bl g; pop {r4, pc}; g: add r0, r0, r1; bx lr
            "armel": [0xE92D4010, 0xE3A01001, 0xEB000004, 0xE8BD8010] + [0xE320F000] * 4,
            # f: addi sp, sp, -16; sd ra, 8(sp); li a1, 1; jal ra, g; ld ra, 8(sp); addi sp, sp, 16; ret; nop
            # g: addw a0, a0, a1; ret
            "riscv64": [0xFF010113, 0x00113423, 0x00100593, 0x014000EF, 0x00813083, 0x01010113, 0x00008067, 0x13],
        }
        g_words = {
            "aarch64": [0x0B010000, 0xD65F03C0],
            "armel": [0xE0800001, 0xE12FFF1E],
            "riscv64": [0x00B5053B, 0x00008067],
        }
        for arch, f_words in words.items():
            code = b"".join(w.to_bytes(4, "little") for w in f_words + g_words[arch])
            base_addr = 0x400000
            project = angr.load_shellcode(code, arch=arch, load_address=base_addr)
            cfg = project.analyses.CFGFast(
                normalize=True,
                regions=[(base_addr, base_addr + len(code))],
                function_starts=[base_addr, base_addr + 0x20],
                start_at_entry=False,
                symbols=False,
                force_smart_scan=False,
            )
            caller, callee = cfg.kb.functions[base_addr], cfg.kb.functions[base_addr + 0x20]
            cc = default_cc(project.arch.name, platform="Linux")(project.arch)
            callee.calling_convention = cc
            callee.prototype = SimTypeFunction([SimTypeInt(), SimTypeInt()], SimTypeInt()).with_arch(project.arch)
            facts = project.analyses.FunctionFactCollector(caller)
            regs = project.arch.registers
            read = {get_reg_offset_base(regs[a.reg_name][0], project.arch) for a in facts.input_args}
            assert regs[cc.ARG_REGS[0]][0] in read, arch

    def test_known_void_callee_ends_the_retval_search(self):
        # caller: mov rax, [rdi]; jmp next; next: call callee; ret. callee: ret
        code = bytes.fromhex("488b07eb00e806000000c3") + b"\xcc" * 5 + bytes.fromhex("c3")
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch="amd64", load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr, base_addr + 0x10],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        caller, callee = cfg.kb.functions[base_addr], cfg.kb.functions[base_addr + 0x10]
        callee.calling_convention = SimCCSystemVAMD64(project.arch)
        # a Go signature spells "no results" as None; the call clobbers rax, so the load before it is no return value
        callee.set_prototype("go", SimTypeFunction([], None).with_arch(project.arch), source=PrototypeSource.SIGNATURES)
        facts = project.analyses.FunctionFactCollector(caller, flavor="go")
        assert facts.retval_size is None
        assert facts.retval_incidental

    @staticmethod
    def _noreturn_callee_project(caller_name: str):
        project = angr.Project(
            os.path.join(test_location, "x86_64", "noreturn_callee_return_paths"), auto_load_libs=False
        )
        cfg = project.analyses.CFGFast(normalize=True)
        caller, callee = cfg.kb.functions[caller_name], cfg.kb.functions["panic"]
        assert callee.returning is False
        callee.calling_convention = SimCCSystemVAMD64(project.arch)
        callee.prototype = SimTypeFunction([], SimTypeLongLong()).with_arch(project.arch)
        return project, caller

    def test_noreturn_callee_does_not_widen_the_retval(self):
        # return_one_or_panic has one path that returns 1 in eax and one path that calls panic
        project, caller = self._noreturn_callee_project("return_one_or_panic")
        assert caller.returning is True
        assert project.analyses.FunctionFactCollector(caller).retval_size == 4

    def test_function_ending_in_noreturn_call_has_no_retval(self):
        project, caller = self._noreturn_callee_project("forward_to_panic")
        assert caller.returning is False
        assert project.analyses.FunctionFactCollector(caller).retval_size is None

    def test_complete_calling_conventions_writes_flavor_prototype(self):
        # caller: call callee; ret. callee: mov eax, 1; ret
        code = bytes.fromhex("e80b000000c3") + b"\xcc" * 10 + bytes.fromhex("b801000000c3")
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch="amd64", load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr, base_addr + 0x10],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        caller, callee = cfg.kb.functions[base_addr], cfg.kb.functions[base_addr + 0x10]
        callee.calling_convention = SimCCSystemVAMD64(project.arch)
        callee.prototype = SimTypeFunction([], SimTypeInt()).with_arch(project.arch)
        callee.set_prototype(Flavors.RUST_FLAVOR, SimTypeFunction([], None).with_arch(project.arch))
        caller.prototype = SimTypeFunction([SimTypeLongLong()], SimTypeLongLong()).with_arch(project.arch)
        c_repr = str(caller.prototype)
        # an empty entry (not a missing one, which falls back to C) asks CCA to analyze the function for the flavor
        caller.set_prototype(Flavors.RUST_FLAVOR, None)
        project.analyses.CompleteCallingConventions(
            prioritize_func_addrs=[base_addr], skip_other_funcs=True, flavor=Flavors.RUST_FLAVOR
        )
        flavor_proto = caller.get_prototype(Flavors.RUST_FLAVOR)
        assert flavor_proto is not None and not flavor_proto.args and isinstance(flavor_proto.returnty, SimTypeBottom)
        assert str(caller.prototype) == c_repr

    def test_x86_extra_pop_of_tail_jump_thunk(self):
        # thunk at 0x400000: jmp 0x400010; target at 0x400010: mov eax, [esp+4]; ret 4
        code = bytes.fromhex("eb0e") + b"\xcc" * 14 + bytes.fromhex("8b442404c20400")
        base_addr = 0x400000
        target_addr = base_addr + 0x10
        project = angr.load_shellcode(code, arch="x86", load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr, target_addr],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        thunk = cfg.kb.functions[base_addr]
        target = cfg.kb.functions[target_addr]

        # a jmp is not a ret (which used to yield -4); without a calling convention, the target's ret 4 decides
        self.assertEqual(project.analyses.FunctionFactCollector(thunk).extra_pop, 4)

        # otherwise, the thunk pops whatever the target's calling convention pops
        proto = SimTypeFunction([SimTypeInt()], SimTypeInt()).with_arch(project.arch)
        target.calling_convention = SimCCStdcall(project.arch)
        target.prototype = proto
        self.assertEqual(project.analyses.FunctionFactCollector(thunk).extra_pop, 4)
        target.calling_convention = SimCCMicrosoftCdecl(project.arch)
        self.assertEqual(project.analyses.FunctionFactCollector(thunk).extra_pop, 0)

    def test_x86_extra_pop_of_split_off_epilogue(self):
        # 0x400000: push ebx; jmp 0x400010. 0x400010 is its epilogue: pop ebx; ret 8. The epilogue is also called from
        # 0x400020 (push 1; push 2; call 0x400010; ret), so the CFG splits it off as a function. The jump is not a
        # tail call (ebx is still on the stack), so the epilogue's ret is the function's own.
        code = (
            bytes.fromhex("53eb0d")
            + b"\xcc" * 13
            + bytes.fromhex("5bc20800")
            + b"\xcc" * 12
            + bytes.fromhex("6a016a02e8e7ffffffc3")
        )
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch="x86", load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr, base_addr + 0x10, base_addr + 0x20],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        func = cfg.kb.functions[base_addr]
        assert not func.endpoints_with_type["return"]
        self.assertEqual(project.analyses.FunctionFactCollector(func).extra_pop, 8)

    def test_stack_canary_comparison_is_not_a_return_value(self):
        prefix = bytes.fromhex(
            "4883ec18"  # sub rsp, 0x18
            "64488b042528000000"  # mov rax, qword ptr fs:[0x28]
            "4889442408"  # mov qword ptr [rsp + 8], rax
            "31c0"  # xor eax, eax
            "488b442408"  # mov rax, qword ptr [rsp + 8]
        )
        void_tail = bytes.fromhex(
            "7505"  # jne stack_chk_fail
            "4883c418"  # add rsp, 0x18
            "c3"  # ret
            "e800000000"  # call stack_chk_fail
        )

        for operation in ("64482b042528000000", "644833042528000000"):  # sub/xor rax, qword ptr fs:[0x28]
            with self.subTest(operation=operation):
                facts = self._collect_shellcode_facts(prefix + bytes.fromhex(operation) + void_tail)
                self.assertIsNone(facts.retval_size)

    def test_x86_stack_canary_comparison_is_not_a_return_value(self):
        code = bytes.fromhex(
            "83ec0c"  # sub esp, 0xc
            "65a114000000"  # mov eax, dword ptr gs:[0x14]
            "89442404"  # mov dword ptr [esp + 4], eax
            "31c0"  # xor eax, eax
            "8b442404"  # mov eax, dword ptr [esp + 4]
            "652b0514000000"  # sub eax, dword ptr gs:[0x14]
            "7504"  # jne stack_chk_fail
            "83c40c"  # add esp, 0xc
            "c3"  # ret
            "e800000000"  # call stack_chk_fail
        )

        facts = self._collect_shellcode_facts(code, arch="x86")

        self.assertIsNone(facts.retval_size)

    def test_stack_canary_comparison_preserves_real_return_value(self):
        prefix = bytes.fromhex(
            "4883ec18"  # sub rsp, 0x18
            "64488b042528000000"  # mov rax, qword ptr fs:[0x28]
            "4889442408"  # mov qword ptr [rsp + 8], rax
            "31c0"  # xor eax, eax
            "488b442408"  # mov rax, qword ptr [rsp + 8]
            "64482b042528000000"  # sub rax, qword ptr fs:[0x28]
        )
        epilogue = bytes.fromhex("4883c418c3e800000000")  # add rsp, 0x18; ret; call stack_chk_fail

        cases = (
            ("750ab82a000000", 4),  # jne +10; mov eax, 42
            ("750f48b82a00000078563412", 8),  # jne +15; movabs rax, 0x123456780000002a
        )
        for return_code, expected_size in cases:
            with self.subTest(expected_size=expected_size):
                facts = self._collect_shellcode_facts(prefix + bytes.fromhex(return_code) + epilogue)
                self.assertEqual(facts.retval_size, expected_size)

    def test_tls_arithmetic_without_terminal_call_is_a_return_value(self):
        code = bytes.fromhex(
            "4883ec18"  # sub rsp, 0x18
            "64488b042528000000"  # mov rax, qword ptr fs:[0x28]
            "4889442408"  # mov qword ptr [rsp + 8], rax
            "31c0"  # xor eax, eax
            "488b442408"  # mov rax, qword ptr [rsp + 8]
            "64482b042528000000"  # sub rax, qword ptr fs:[0x28]
            "7505"  # jne alternate return
            "4883c418"  # add rsp, 0x18
            "c3"  # ret
            "4883c418"  # add rsp, 0x18
            "c3"  # ret
        )

        facts = self._collect_shellcode_facts(code)

        self.assertEqual(facts.retval_size, 8)

    def test_s390x_float_constant_write_does_not_break_retval_size(self):
        # atan2 compares its argument against zero loaded by lzdr, which lifts to an 8-byte Put of an
        # Ity_F64 constant. The return-value size check masked such a constant against
        # 0xFFFF_FFFF_0000_0000, and a float constant carries a Python float.
        binary_path = os.path.join(test_location, "s390x", "libm.so.6")
        proj = angr.Project(binary_path, auto_load_libs=False)
        atan2 = proj.loader.find_symbol("atan2")
        assert atan2 is not None

        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(atan2.rebased_addr, atan2.rebased_addr + atan2.size)],
            function_starts=[atan2.rebased_addr],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        facts = proj.analyses.FunctionFactCollector(cfg.kb.functions[atan2.rebased_addr])

        self.assertEqual(facts.retval_size, 8)

    def test_setcc_over_a_leftover_register_returns_one_byte(self):
        # Both functions return a Go bool. One path ends `xor eax, eax; ret`, another `sete al; ret` or
        # `seta al; ret` with rax still holding the first argument. The 4-byte write must not make the
        # result an int, or the decompiler returns the argument's upper bytes with the flag.
        binary_path = os.path.join(test_location, "x86_64", "go", "go1.27.1", "iface")
        proj = angr.Project(binary_path, auto_load_libs=False)
        for name in ("type:.eq.M4K4M8", "runtime.timerWhen.less"):
            with self.subTest(name=name):
                symbol = proj.loader.find_symbol(name)
                assert symbol is not None
                cfg = proj.analyses.CFGFast(
                    normalize=True,
                    regions=[(symbol.rebased_addr, symbol.rebased_addr + symbol.size)],
                    function_starts=[symbol.rebased_addr],
                    start_at_entry=False,
                    symbols=False,
                    force_smart_scan=False,
                )
                facts = proj.analyses.FunctionFactCollector(cfg.kb.functions[symbol.rebased_addr])
                self.assertEqual(facts.retval_size, 1)

    def test_low_byte_write_after_a_call_keeps_the_callee_width(self):
        # One path of this function is `call 0x5117e0; test eax, eax; je L; ... L: mov al, 3; ret`. eax is 0 there,
        # so the path returns the int 3: the call writes as many bytes of eax as its callee returns.
        proj = angr.Project(os.path.join(test_location, "i386", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x512D90, 0x513100)],
            function_starts=[0x512D90],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        func = cfg.kb.functions[0x512D90]
        # a callee we know nothing about may write all of eax
        self.assertEqual(proj.analyses.FunctionFactCollector(func).retval_size, 4)
        callee = cfg.kb.functions[0x5117E0]
        callee.calling_convention = SimCCCdecl(proj.arch)
        for ret_type, size in ((SimTypeInt(), 4), (SimTypeChar(), 1)):
            with self.subTest(ret_type=ret_type):
                callee.prototype = SimTypeFunction([SimTypePointer(SimTypeBottom())], ret_type).with_arch(proj.arch)
                self.assertEqual(proj.analyses.FunctionFactCollector(func).retval_size, size)

    def test_low_byte_write_before_a_jump_out_keeps_its_width(self):
        # angr makes .L149, a case of the switch in quotearg_buffer_restyled, a function of its own. It has no ret:
        # every path jumps back into the switch, and its `setne al` sets a flag that the switch tests with
        # `test al, al`. Only a ret returns the register, so that write says nothing about the return value.
        proj = angr.Project(os.path.join(test_location, "i386", "nl"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.kb.functions[0x4029C0]
        assert func.endpoints_with_type["transition"] and not func.endpoints_with_type["return"]
        self.assertEqual(proj.analyses.FunctionFactCollector(func).retval_size, 4)

    def test_overlapping_subregister_reads_are_one_input_arg(self):
        # mov al, ch; mov bx, cx; ret
        facts = self._collect_shellcode_facts(bytes.fromhex("88e86689cbc3"))
        # the lifter may model the reads as ch/cx or as narrowed rcx reads; either way, one argument
        assert len(facts.input_args) == 1
        arch = facts.project.arch
        assert get_reg_offset_base(arch.registers[facts.input_args[0].reg_name][0], arch) == arch.registers["rcx"][0]

    @staticmethod
    def _facts_snapshot(facts: FactCollector):
        return (
            repr(facts.input_args),
            facts.retval_size,
            facts.retval_incidental,
            repr(facts.retval_arg),
            facts.extra_pop,
            sorted(facts.pointer_arg_derefs.items()),
            [(ins_addr, callee.addr, vals) for ins_addr, (callee, vals) in facts.callsites.items()],
            [(ins_addr, callee.addr, vals) for ins_addr, (callee, vals) in facts.pushed_arg_callsites.items()],
            sorted(facts._analyze_endpoints_for_restored_regs()),
        )

    def test_pyvex_blocks_give_the_same_facts(self):
        for arch in ("x86_64", "i386", "armel"):
            with self.subTest(arch=arch):
                proj = angr.Project(os.path.join(test_location, arch, "fauxware"), auto_load_libs=False)
                cfg = proj.analyses.CFGFast(normalize=True)
                funcs = [f for f in cfg.kb.functions.values() if not f.is_simprocedure and not f.is_plt]
                assert funcs
                for func in funcs:
                    direct = proj.analyses.FunctionFactCollector(func, track_arg_uses=True, track_arg_passthru=True)
                    with mock.patch.object(FactCollector, "_can_lift_directly", return_value=False):
                        lifted = proj.analyses.FunctionFactCollector(func, track_arg_uses=True, track_arg_passthru=True)
                    assert self._facts_snapshot(direct) == self._facts_snapshot(lifted), func.name

    def test_vector_constant_on_the_outgoing_stack(self):
        # pcmpeqd xmm0, xmm0; movdqu [rsp], xmm0; call f; ret; f: ret
        code = bytes.fromhex("660f76c0f30f7f0424e801000000c3c3")
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch="amd64", load_address=base_addr)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        facts = project.analyses.FunctionFactCollector(cfg.kb.functions[base_addr], track_arg_passthru=True)
        assert len(facts.pushed_arg_callsites) == 1
        callee, vals = next(iter(facts.pushed_arg_callsites.values()))
        assert callee.addr == base_addr + 15
        assert (KIND_CONST, 0, (1 << 128) - 1) in vals

    def test_tmps_do_not_carry_over_between_blocks(self):
        # cmp r0, #0; push {r4, r5}; beq x
        # x: adds r4, #1; mov r5, r6; eors r6, r7; lsls r4, r4, #1; adds r5, #2; it ne; ldrne r1, [r1];
        # ldr r2, [r1, #0x40]; bx lr
        # The conditional load defines a tmp whose number holds a stack pointer in the first block.
        code = bytes.fromhex("002830b4ffd0013435467e406400023518bf09680a6c7047")
        base_addr = 0x400000
        project = angr.load_shellcode(code, arch="armel", load_address=base_addr, thumb=True)
        cfg = project.analyses.CFGFast(
            normalize=True,
            regions=[(base_addr, base_addr + len(code))],
            function_starts=[base_addr + 1],
            start_at_entry=False,
            symbols=False,
            force_smart_scan=False,
        )
        facts = project.analyses.FunctionFactCollector(cfg.kb.functions[base_addr + 1])
        assert [arg.reg_name for arg in facts.input_args if isinstance(arg, SimRegArg)] == ["r0", "r1"]
        assert not [arg for arg in facts.input_args if isinstance(arg, SimStackArg)]

    def _run_fauxware(self, arch, function_and_cc_list):
        binary_path = os.path.join(test_location, arch, "fauxware")
        fauxware = angr.Project(binary_path, auto_load_libs=False)

        cfg = fauxware.analyses.CFG()

        for func_name, expected_cc in function_and_cc_list:
            authenticate = cfg.functions[func_name]
            ffc = fauxware.analyses.FunctionFactCollector(authenticate)

            cc_analysis = fauxware.analyses.CallingConvention(
                authenticate,
                cfg=cfg.model,
                analyze_callsites=True,
                input_args=ffc.input_args,
                retval_size=ffc.retval_size,
            )
            cc = cc_analysis.cc
            assert cc == expected_cc

    def test_fauxware_i386(self):
        self._run_fauxware("i386", [("authenticate", SimCCCdecl(archinfo.arch_from_id("i386")))])

    def test_fauxware_x86_64(self):
        amd64 = archinfo.arch_from_id("amd64")
        self._run_fauxware(
            "x86_64",
            [
                (
                    "authenticate",
                    SimCCSystemVAMD64(
                        amd64,
                    ),
                ),
            ],
        )

    def _check_caller_saved_excluded(self, arch_dir):
        """Helper: no caller-saved register offset may appear in callee_restored_regs."""

        binary_path = os.path.join(test_location, arch_dir, "fauxware")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFG()

        cc_cls = default_cc(proj.arch.name, platform=proj.simos.name if proj.simos is not None else None)
        assert cc_cls is not None
        cc = cc_cls(proj.arch)

        caller_saved_offsets = set()
        for reg_name in cc.CALLER_SAVED_REGS:
            if reg_name in proj.arch.registers:
                caller_saved_offsets.add(proj.arch.registers[reg_name][0])
        assert caller_saved_offsets, "expected at least one caller-saved register"

        for func in cfg.functions.values():
            ffc = proj.analyses.FunctionFactCollector(func)
            callee_restored = ffc._analyze_endpoints_for_restored_regs()
            overlap = callee_restored & caller_saved_offsets
            assert not overlap, (
                f"{func.name} @ {hex(func.addr)}: caller-saved offsets {overlap} leaked into callee_restored_regs"
            )

    def test_caller_saved_regs_excluded_from_callee_restored_armel(self):
        """ARM: caller-saved regs (r0-r3, r12) must not appear in callee_restored_regs."""
        self._check_caller_saved_excluded("armel")

    def test_function_graph_can_be_modified_during_callbacks(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions["main"]
        callbacks = 0
        get_backer = FactCollectorCallbacks.get_backer
        callee_query = FactCollectorCallbacks.callee_query

        def modify_graph():
            # Another thread can modify the graph when it gets the GIL during a callback
            nonlocal callbacks
            callbacks += 1
            func._graph.set_block_size(0x7000000, 16)

        def modifying_get_backer(self, addr):
            modify_graph()
            return get_backer(self, addr)

        def modifying_callee_query(self, addr, query):
            modify_graph()
            return callee_query(self, addr, query)

        with (
            mock.patch.object(FactCollectorCallbacks, "get_backer", modifying_get_backer),
            mock.patch.object(FactCollectorCallbacks, "callee_query", modifying_callee_query),
        ):
            facts = proj.analyses[FactCollector].prep()(func)
        assert callbacks > 0
        assert facts.input_args


if __name__ == "__main__":
    unittest.main()
