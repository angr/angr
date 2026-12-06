#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from typing import Any

import archinfo
import pyvex

import angr
from angr.sim_type import SimTypeInt
from angr.utils.x87 import X87StackModel, X87Tracker
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


def _ftop_after(arch: archinfo.Arch, code: bytes) -> int | None:
    irsb = pyvex.lift(code, 0x1000, arch, opt_level=1)
    off, size = arch.registers["ftop"]
    tracker = X87Tracker(irsb, 0, off, size, (arch.registers["fpreg"][0], arch.registers["fptag"][0]))
    for stmt in irsb.statements:
        if not tracker.step(stmt):
            break
    return None if tracker.ftop is None else tracker.ftop % 8


class TestX87Tracker(unittest.TestCase):
    def test_push(self):
        # fld1; ret
        assert _ftop_after(archinfo.ArchX86(), b"\xd9\xe8\xc3") == 7

    def test_state_reinitialization_empties_stack(self):
        # fld1; <op> [eax]/fninit; ret
        for arch in (archinfo.ArchX86(), archinfo.ArchAMD64()):
            for op in (b"\xdd\x30", b"\xdb\xe3"):  # fnsave, fninit
                assert _ftop_after(arch, b"\xd9\xe8" + op + b"\xc3") == 0, (arch.name, op.hex())


class TestX87StackModel(unittest.TestCase):
    def test_deep_callee_chain(self):
        class FunctionManager:
            def __init__(self):
                self.functions = {}

            def function(self, addr):
                return self.functions.get(addr)

            def contains_addr(self, addr):
                return addr in self.functions

        class Factory:
            def __init__(self, functions):
                self.functions = functions

            def block(self, addr, size=None):  # pylint: disable=unused-argument
                jumpkind = "Ijk_Ret" if self.functions[addr].call_target is None else "Ijk_Call"
                return SimpleNamespace(vex=SimpleNamespace(statements=(), jumpkind=jumpkind))

        class Node:
            def __init__(self, addr):
                self.addr = addr
                self.size = 1

        class Function:
            def __init__(self, addr, call_target):
                self.addr = addr
                self.call_target = call_target
                self.block_addrs_set = {addr}
                self.prototype = SimpleNamespace(returnty=SimTypeInt())
                self.calling_convention = None
                self.is_simprocedure = False
                self.is_plt = False
                self.node = Node(addr)

            def local_successors(self):
                return {}

            def transition_out_edges(self, node):  # pylint: disable=unused-argument
                return []

            def get_node(self, addr):
                return self.node if addr == self.addr else None

            def get_call_target(self, addr):
                return self.call_target if addr == self.addr else None

        manager = FunctionManager()
        addresses = [0x1000 + i * 0x10 for i in range(2000)]
        manager.functions = {
            addr: Function(addr, addresses[i + 1] if i + 1 < len(addresses) else None)
            for i, addr in enumerate(addresses)
        }
        project: Any = SimpleNamespace(arch=archinfo.ArchX86())
        project.factory = Factory(manager.functions)
        kb: Any = SimpleNamespace(functions=manager)
        model = X87StackModel(project, kb, max_blocks=1, max_callee_blocks=1)

        root: Any = manager.functions[addresses[0]]
        assert model.scan(root) == ({}, 0)

    def test_scan_does_not_build_function_graphs(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        funcs = [f for f in proj.kb.functions.values() if not f.is_plt and not f.is_simprocedure and f.block_addrs_set]

        # the x87 stack model walks each function with `local_successors` and `transition_out_edges`
        scanned = 0
        for func in funcs:
            nodes = list(func.transition_graph.nodes())
            func.clear_cache()
            successors = func.local_successors()
            out_edges = {node: func.transition_out_edges(node) for node in nodes}
            assert not func.has_cached_transition_graphs
            assert {n: list(func.graph.successors(n)) for n in func.graph if func.graph.out_degree(n)} == successors
            for node, edges in out_edges.items():
                assert [(dst, dict(data)) for _, dst, data in func.transition_graph.out_edges(node, data=True)] == [
                    (dst, dict(data)) for dst, data in edges
                ]

        for func in funcs:
            func.clear_cache()
        for func in funcs:
            ret_ftops, _ = X87StackModel(proj, proj.kb).scan(func)
            scanned += ret_ftops is not None
        assert scanned > 0
        assert not [f.name for f in funcs if f.has_cached_transition_graphs]


class TestUsesX87Stack(unittest.TestCase):
    def test_cfgfast_marks_functions(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        funcs = proj.kb.functions
        assert funcs["sum_floats"].info["uses_x87_stack"] is True
        assert funcs["main"].info["uses_x87_stack"] is True
        assert funcs["_start"].info["uses_x87_stack"] is False
        assert funcs["__libc_csu_init"].info["uses_x87_stack"] is False

    def test_cfgfast_skips_other_architectures(self):
        proj = angr.Project(os.path.join(test_location, "armel", "fauxware"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        assert all("uses_x87_stack" not in func.info for func in proj.kb.functions.values())


if __name__ == "__main__":
    unittest.main()
