#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import re
import struct
import unittest

import angr

EXT = 0x400100


def _decompile(code: bytes, arch: str = "AMD64", stub: bool = True, ccc: bool = True):
    if stub:
        code += b"\x00" * (EXT + 4 - 0x400000 - len(code))
    proj = angr.load_shellcode(code, arch, load_address=0x400000, start_offset=0)
    if stub:
        # the callee has no body or declaration
        proj.hook(EXT, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
    if ccc:
        proj.analyses.CompleteCallingConventions(recover_variables=False)
    dec = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return proj, dec.codegen.text


class TestCallsiteGuessedArguments(unittest.TestCase):
    """
    A callee without a body or a declaration gets its arguments from a call site.
    Leftover values in argument registers must not become arguments of the callee or parameters of the caller.
    """

    def _check_no_arguments(self, proj, text):
        assert "ReturnUnconstrained();" in text, text
        stub = proj.kb.functions[EXT]
        assert stub.prototype is not None and list(stub.prototype.args) == []

    def test_arm_stack_protector_scrub(self):
        # f(a): push {r4, lr}; mov r3, #0; mov r4, r0; bl ext; mov r0, r4; pop {r4, pc}
        words = (0xE92D4010, 0xE3A03000, 0xE1A04000, 0xEB00003B, 0xE1A00004, 0xE8BD8010)
        proj, text = _decompile(b"".join(struct.pack("<I", w) for w in words), arch="ARMEL")
        self._check_no_arguments(proj, text)
        # the caller does not gain parameters either
        assert re.search(r"sub_400000\(\w[\w ]* a0\)", text), text

    def test_dead_division_remainder(self):
        # f(a, b): g = a / b; ext(); return 1;
        #   sub rsp, 8; mov rax, rdi; xor edx, edx; div rsi; mov [rip+g], rax; call ext; mov eax, 1; add rsp, 8; ret
        code = bytes.fromhex("4883ec084889f831d248f7f648890500200000e8e8000000b8010000004883c408c3")
        proj, text = _decompile(code)
        self._check_no_arguments(proj, text)
        assert " % " not in text, text

    def test_registers_parked_across_the_call(self):
        # f(a, b): keeps b in rdx and a in rcx across ext(); return a[b];
        #   sub rsp, 8; mov rdx, rsi; mov rcx, rdi; call ext; mov rax, [rcx+rdx*8]; add rsp, 8; ret
        code = bytes.fromhex("4883ec084889f24889f9e8f1000000488b04d14883c408c3")
        proj, text = _decompile(code)
        self._check_no_arguments(proj, text)

    def test_passed_through_argument_keeps_its_pointer_type(self):
        # f(a, p): ext(a, p, 5); return g(p);      g(p): return *p;
        #   push rbx; mov rbx, rsi; mov edx, 5; call ext; mov rdi, rbx; call g; pop rbx; ret      g: mov eax, [rdi]; ret
        code = bytes.fromhex("534889f3ba05000000e8f20000004889dfe8020000005bc38b07c3")
        proj, text = _decompile(code)
        assert "ReturnUnconstrained(a0, a1, 5);" in text, text
        # p keeps its pointer type despite the guessed integer type of the second argument of ext
        assert re.search(r"sub_400000\([\w ]+ a0, [\w ]*\* ?a1\)", text), text
        stub = proj.kb.functions[EXT]
        assert stub.prototype is not None and len(stub.prototype.args) == 3

    def test_callee_with_a_body_without_prior_calling_convention_recovery(self):
        # f(): callee() with rdx = &x left in the register; callee: return 1.      No CompleteCallingConventions.
        #   sub rsp, 0x18; lea rdx, [rsp+8]; call callee; add rsp, 0x18; ret      callee: mov eax, 1; ret
        code = bytes.fromhex("4883ec18488d542408e8050000004883c418c3b801000000c3")
        _, text = _decompile(code, stub=False, ccc=False)
        assert "sub_400013();" in text, text
        assert "sub_400000(void)" in text, text


if __name__ == "__main__":
    unittest.main()
