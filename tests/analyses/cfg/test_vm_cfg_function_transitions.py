#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import types
import unittest

import angr
from angr.analyses.cfg.cfg_vm_deobfuscation import CFGVMDeobfuscation
from angr.codenode import BlockNode

F, G = 0x1000, 0x2000


def _setup():
    # f is `call g; nop; jmp +0; ret` and g is `ret`
    code = b"\xe8\xfb\x0f\x00\x00\x90\xeb\x00\xc3".ljust(0x1000, b"\xcc") + b"\xc3"
    proj = angr.load_shellcode(code, arch="amd64", load_address=F)
    nodes = {
        key: types.SimpleNamespace(
            addr=addr,
            function_address=func_addr,
            return_target=return_target,
            to_codenode=lambda addr=addr, size=size: BlockNode(addr, size),
        )
        for key, (addr, size, func_addr, return_target) in {
            "call": (F, 5, F, F + 5),
            "after": (F + 5, 3, F, None),
            "ret": (F + 8, 1, F, None),
            "g": (G, 1, G, None),
        }.items()
    }
    fake = types.SimpleNamespace(
        project=proj, kb=proj.kb, _graph_get_node=lambda key, terminator_for_nonexistent_node=False: nodes[key]
    )
    fake.update = types.MethodType(CFGVMDeobfuscation._update_function_transition_graph, fake)
    return fake


def _edges(func):
    return {(src.addr, dst.addr, data["type"]) for src, dst, data in func.transition_graph.edges(data=True)}


class TestVMCFGFunctionTransitions(unittest.TestCase):
    def test_each_jumpkind_updates_the_function_manager(self):
        fake = _setup()
        fake.update(None, "call")
        fake.update("call", "g", jumpkind="Ijk_Call", ins_addr=F, stmt_idx=-2)
        fake.update("call", "after", jumpkind="Ijk_FakeRet", confirmed=True)
        fake.update("g", "after", jumpkind="Ijk_Ret")
        fake.update("after", "ret", jumpkind="Ijk_Boring", ins_addr=F + 6, stmt_idx=-2)

        funcs = fake.kb.functions
        assert _edges(funcs[F]) == {
            (F, G, "call"),
            (F, F + 5, "fake_return"),
            (G, F + 5, "return"),
            (F + 5, F + 8, "transition"),
        }
        assert [site.addr for site in funcs[G].ret_sites] == [G]
        assert funcs[F].get_call_target(F) == G

    def test_a_jump_to_another_function_leaves_the_function(self):
        fake = _setup()
        fake.update(None, "after")
        fake.update("after", "g", jumpkind="Ijk_Boring", ins_addr=F + 6, stmt_idx=-2)

        edges = fake.kb.functions[F].transition_graph.edges(data=True)
        assert [(src.addr, dst.addr, data["type"], data["outside"]) for src, dst, data in edges] == [
            (F + 5, G, "transition", True)
        ]


if __name__ == "__main__":
    unittest.main()
