#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr


class TestDeadblockRemoverLoopEntry(unittest.TestCase):
    """
    Clang may enter a loop in its middle behind a condition that is constant, e.g. in compress2 of zlib. Then only back
    edges lead to the top of the loop, and DeadblockRemover removed it, with everything after it.
    """

    @staticmethod
    def _decompile(code: str) -> str:
        proj = angr.load_shellcode(bytes.fromhex(code), "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0])
        dec = proj.analyses.Decompiler(cfg.functions[0], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text

    def test_loop_entered_in_the_middle(self):
        # while (g(n)) n--;
        text = self._decompile(
            "53"  # push rbx
            "89fb"  # mov ebx, edi
            "31c0"  # xor eax, eax
            "85c0"  # test eax, eax
            "750b"  # jne top
            "89df"  # middle: mov edi, ebx
            "e80a000000"  # call g
            "85c0"  # test eax, eax
            "7404"  # je out
            "ffcb"  # top: dec ebx
            "ebf1"  # jmp middle
            "5b"  # out: pop rbx
            "c3"  # ret
            "8d4705"  # g: lea eax, [rdi+5]
            "c3"  # ret
        )
        assert "while (" in text
        assert " -= 1;" in text
        # the impossible jump into the loop is gone
        assert "goto" not in text

    def test_nested_loops_entered_in_the_middle(self):
        # do { a = 8; while (!(r = g(b)) && a) b--; } while (!r);
        text = self._decompile(
            "53"  # push rbx
            "55"  # push rbp
            "89fb"  # mov ebx, edi
            "89f5"  # mov ebp, esi
            "31c0"  # xor eax, eax
            "85c0"  # test eax, eax
            "7411"  # je refill
            "ffcd"  # top: dec ebp
            "89ef"  # step: mov edi, ebp
            "e812000000"  # call g
            "85c0"  # test eax, eax
            "750b"  # jne out
            "85db"  # test ebx, ebx
            "75ef"  # jne top
            "bb08000000"  # refill: mov ebx, 8
            "ebea"  # jmp step
            "5d"  # out: pop rbp
            "5b"  # pop rbx
            "c3"  # ret
            "8d4705"  # g: lea eax, [rdi+5]
            "c3"  # ret
        )
        assert text.count("while (") == 2
        assert " -= 1;" in text
        assert "sub_27(" in text
        assert "return" in text
        assert "goto" not in text


if __name__ == "__main__":
    unittest.main()
