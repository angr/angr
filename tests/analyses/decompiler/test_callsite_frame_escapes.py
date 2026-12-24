#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import re
import unittest

import angr
from angr.ailment.block_walker import AILBlockViewer
from angr.engines.vm_deobfuscation.context import vm_context

EXT = 0x400100


def _decompile(code: bytes):
    code += b"\xcc" * (EXT + 1 - 0x400000 - len(code))
    proj = angr.load_shellcode(code, "AMD64", load_address=0x400000, start_offset=0)
    # the callee of a devirtualized function has no body or declaration
    proj.hook(EXT, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
    vm_context(proj).active = True
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
    proj.analyses.CompleteCallingConventions(recover_variables=False, vm_deobfuscation=True)
    dec = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg, fail_fast=True, vm_deobfuscation=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec


def _frame_escapes(dec) -> dict[int, list[int]]:
    """Collect the tagged frame offsets of each call by instruction address."""
    found: dict[int, list[int]] = {}

    class _Calls(AILBlockViewer):
        def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
            tagged = expr.tags.get("frame_escapes", None)
            if tagged:
                found[expr.tags.get("ins_addr")] = list(tagged)
            return super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)

    walker = _Calls()
    for block in dec.clinic.cc_graph:
        walker.walk(block)
    return found


class TestCallsiteFrameEscapes(unittest.TestCase):
    """
    A callee with a guessed prototype may take more arguments than we recovered.
    A frame address in an argument location of the callee escapes to the call, so the slot is not a constant across
    the call.
    """

    def _check_slot_survives(self, dec, call_addr: int):
        text = dec.codegen.text
        # the test of the slot is not folded with the value stored before the call
        assert re.search(r"if \(!?v\d+\)", text), text
        assert "return 1;" in text and "return 0;" in text, text
        assert re.search(r"\bv\d+ = 0;", text), text
        assert _frame_escapes(dec) == {call_addr: [-16]}

    def test_frame_address_in_unclaimed_argument_register(self):
        # f(): x = 0; ext0(); ext(?, ?, &x); return x != 0;
        #   sub rsp, 0x18; mov qword [rsp+8], 0; call ext0; lea rdx, [rsp+8]; call ext
        #   cmp qword [rsp+8], 0; je L; mov eax, 1; add rsp, 0x18; ret; L: xor eax, eax; add rsp, 0x18; ret
        # ext0: ret
        # rdi and rsi are not set, so we recover no argument for ext
        code = bytes.fromhex(
            "4883ec1848c744240800000000e823000000488d542408e8e400000048837c240800740ab8010000004883c418c3"
            "31c04883c418c3c3"
        )
        self._check_slot_survives(_decompile(code), 0x400017)

    def test_frame_address_in_outgoing_stack_slot(self):
        # the same as the previous test, with `lea rax, [rsp+8]; mov [rsp], rax; call ext`
        code = bytes.fromhex(
            "4883ec1848c744240800000000e827000000488d44240848890424e8e000000048837c240800740ab8010000004883c418c3"
            "31c04883c418c3c3"
        )
        self._check_slot_survives(_decompile(code), 0x40001B)

    def test_frame_address_reloaded_from_a_stack_slot(self):
        # the same as the first test, with `lea rax, [rsp+8]; mov [rsp+0x10], rax; mov rdx, [rsp+0x10]; call ext`
        code = bytes.fromhex(
            "4883ec2848c744240800000000e82d000000488d4424084889442410488b542410e8da00000048837c240800740a"
            "b8010000004883c428c331c04883c428c3c3"
        )
        dec = _decompile(code)
        text = dec.codegen.text
        assert "return 1;" in text and "return 0;" in text, text
        assert _frame_escapes(dec) == {0x400021: [-32]}

    def test_callee_with_a_body_is_not_tagged(self):
        # the same as the first test, but the callee is ext0 with rdx = &x, and ext0 has a body
        code = bytes.fromhex(
            "4883ec1848c744240800000000e823000000488d542408e81900000048837c240800740ab8010000004883c418c3"
            "31c04883c418c3c3"
        )
        assert _frame_escapes(_decompile(code)) == {}


if __name__ == "__main__":
    unittest.main()
