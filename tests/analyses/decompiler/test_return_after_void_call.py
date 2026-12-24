#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import re
import unittest

import angr
from angr.sim_type import SimTypeBottom

BASE = 0x400000

# f: `mov eax, -1; lock xadd [rdi], eax; test eax, eax; jle L; ret; L: jmp g`, the shape of a COW string destructor
F = bytes.fromhex("b8ffffffff f00fc107 85c0 7e01 c3 e90d000000")
# g: `mov qword ptr [rdi+8], 0; ret`, a function that does not write rax
G = bytes.fromhex("48c7470800000000 c3")
# h: `call f; mov [rsi], eax; ret`, a caller that reads the result
H_READS = bytes.fromhex("e8bbffffff 8906 c3")
# h: `call f; ret`, a caller that passes the result on
H_PASSES = bytes.fromhex("e8bbffffff c3")
# k: `call h; mov [rsi], eax; ret`
K_READS = bytes.fromhex("e8dbffffff 8906 c3")
# f: `test edi, edi; je L; call v; ret; L: jmp g`, a function that returns the result of v on one path
F_VALUE = bytes.fromhex("85ff 7406 e837000000 c3 e911000000")
# v: `mov eax, 1; ret`
V = bytes.fromhex("b801000000 c3")


def _layout(*pieces: tuple[int, bytes]) -> bytes:
    code = bytearray(b"\xcc" * 0x80)
    for off, piece in pieces:
        code[off : off + len(piece)] = piece
    return bytes(code)


def _project(code: bytes, starts: list[int]):
    proj = angr.load_shellcode(code, arch="amd64", load_address=BASE, start_offset=0)
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[BASE + off for off in starts])
    proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=False)
    return proj, cfg


class TestReturnAfterVoidCall(unittest.TestCase):
    def test_function_that_returns_after_a_void_call_is_void(self):
        proj, cfg = _project(_layout((0, F), (0x20, G)), [0, 0x20])
        assert isinstance(proj.kb.functions[BASE + 0x20].prototype.returnty, SimTypeBottom)
        func = proj.kb.functions[BASE]
        # the only write of eax is the old value that lock xadd leaves, and the other path returns what g leaves
        assert isinstance(func.prototype.returnty, SimTypeBottom)

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert re.search(r"^void ", text, re.MULTILINE)
        assert re.search(r"return [^;]", text) is None
        assert re.search(r"^\s*sub_400020\([^;]*\);$", text, re.MULTILINE)

    def test_function_whose_caller_reads_the_result_keeps_it(self):
        proj, _ = _project(_layout((0, F), (0x20, G), (0x40, H_READS)), [0, 0x20, 0x40])
        assert not isinstance(proj.kb.functions[BASE].prototype.returnty, SimTypeBottom)

    def test_function_whose_caller_passes_the_result_on_to_a_reader_keeps_it(self):
        proj, _ = _project(_layout((0, F), (0x20, G), (0x40, H_PASSES), (0x60, K_READS)), [0, 0x20, 0x40, 0x60])
        assert not isinstance(proj.kb.functions[BASE].prototype.returnty, SimTypeBottom)
        assert not isinstance(proj.kb.functions[BASE + 0x40].prototype.returnty, SimTypeBottom)

    def test_function_that_returns_the_result_of_a_call_on_another_path_keeps_it(self):
        proj, _ = _project(_layout((0, F_VALUE), (0x20, G), (0x40, V)), [0, 0x20, 0x40])
        assert not isinstance(proj.kb.functions[BASE + 0x40].prototype.returnty, SimTypeBottom)
        assert not isinstance(proj.kb.functions[BASE].prototype.returnty, SimTypeBottom)


if __name__ == "__main__":
    unittest.main()
