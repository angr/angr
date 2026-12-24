#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "x86_64")


def _decompile(binary: str, addr: int, **kwargs) -> str:
    proj, cfg = load_project_with_scoped_cfg(os.path.join(test_location, binary), addr, **kwargs)
    dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg.model, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


def _decompile_shellcode(code: str) -> str:
    proj = angr.load_shellcode(bytes.fromhex(code), "AMD64", load_address=0x400000)
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000])
    dec = proj.analyses.Decompiler(cfg.kb.functions[0x400000], cfg=cfg.model, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestRepStringSimplifier(unittest.TestCase):
    def test_rep_movs_with_constant_count(self):
        # usage() in gnutls-cli (-O2) copies its help text to the stack with `mov ecx, 748; rep movsq`
        text = _decompile(os.path.join("decompiler", "decbench_gnutls_cli_O2_noinline"), 0x414840)
        assert re.search(r'memcpy\(\w+, "gnutls-cli - GnuTLS client\\nUsage: .*", 5984\);', text)
        assert "for (" not in text and "while" not in text and "goto" not in text

    def test_rep_movs_with_overlapping_stack_buffers(self):
        # lea rsi, [rsp-0x48]; lea rdi, [rsp-0x47]; mov byte ptr [rsi], 0x41; mov ecx, 63; rep movsb
        # movzx eax, byte ptr [rsp-0x10]; ret
        text = _decompile_shellcode("488d7424b8488d7c24b9c60641b93f000000f3a40fb64424f0c3")
        assert "memcpy" not in text
        assert re.search(r"\*\w+ = \*\w+;", text)

    def test_rep_movs_with_overlapping_heap_buffers(self):
        # push rdi; mov rsi, rdi; lea rdi, [rdi+N]; mov ecx, 63; rep movsb; pop rax; ret
        code = "574889fe488d7f{:02x}b93f000000f3a458c3"
        for distance in (1, -1, 62, -62):
            assert "memcpy" not in _decompile_shellcode(code.format(distance & 0xFF))
        for distance in (63, -63):
            assert re.search(r"memcpy\(.*, 63\);", _decompile_shellcode(code.format(distance & 0xFF)))


if __name__ == "__main__":
    unittest.main()
