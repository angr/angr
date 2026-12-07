#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import json
import os
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

import archinfo
import pyvex

import angr
from angr.calling_conventions import SimCCCdecl
from angr.codenode import BlockNode
from angr.sim_type import SimTypeDouble, SimTypeFunction, SimTypeInt
from angr.utils.x87 import MAX_INTERPROCEDURAL_DEPTH, X87StackModel, X87Tracker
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
            x87_facts_version = 0

            def __init__(self):
                self.functions = {}

            def function(self, addr):
                return self.functions.get(addr)

            def contains_addr(self, addr):
                return addr in self.functions

        class Factory:
            default_engine = None

            def __init__(self, functions):
                self.functions = functions

            def block(self, addr, size=None):  # pylint: disable=unused-argument
                jumpkind = "Ijk_Ret" if self.functions[addr].call_target is None else "Ijk_Call"
                return SimpleNamespace(vex=SimpleNamespace(statements=(), jumpkind=jumpkind))

        class Node:
            def __init__(self, addr):
                self.addr = addr
                self.size = 1

        class Graph:
            def number_of_edges(self):
                return 0

            def local_count(self):
                return 1

            def local_size(self):
                return 1

        class Patches:
            def has_patches(self):
                return False

        class Project:
            def __init__(self, factory):
                self.arch = archinfo.ArchX86()
                self.factory = factory
                self.kb = SimpleNamespace(patches=Patches())

        class Function:
            _graph = Graph()

            def __init__(self, addr, call_target):
                self.info = {}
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
        project: Any = Project(Factory(manager.functions))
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

    def test_block_tracker_matches_pyvex(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        off, size = proj.arch.registers["ftop"]
        bases = (proj.arch.registers["fpreg"][0], proj.arch.registers["fptag"][0])
        model = X87StackModel(proj, proj.kb)
        assert model._block_tracker is not None

        tracked_blocks = 0
        for func in proj.kb.functions.values():
            if func.is_simprocedure or func.is_plt:
                continue
            for node in func.nodes:
                if not isinstance(node, BlockNode) or not node.size:
                    continue
                backer = model._get_backer(node.addr)
                assert backer is not None
                irsb = proj.factory.block(node.addr, size=node.size).vex
                for ftop in (0, 3, 7):
                    tracker = X87Tracker(irsb, ftop, off, size, bases)
                    for stmt in irsb.statements:
                        if not tracker.step(stmt):
                            break
                    expected_ftop = None if tracker.ftop is None else tracker.ftop % 8
                    tracked = model._block_tracker.track(node.addr, node.size, backer[1], backer[0], ftop)
                    assert tracked == (irsb.jumpkind, expected_ftop, tracker.incoming_depth), hex(node.addr)
                tracked_blocks += irsb.uses_x87_stack
        assert tracked_blocks > 0

    def test_scan_without_lifting(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        funcs = [f for f in proj.kb.functions.values() if not f.is_simprocedure and not f.is_plt]
        assert any(f.info["uses_x87_stack"] is False for f in funcs)

        without_lifting = {f.addr: X87StackModel(proj, proj.kb).scan(f) for f in funcs}
        for func in funcs:
            del func.info["uses_x87_stack"]
            func.info.pop("x87_ret_ftops", None)
        assert {f.addr: X87StackModel(proj, proj.kb).scan(f) for f in funcs} == without_lifting

    def test_scan_result_reuse(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        main = proj.kb.functions["main"]
        callee = proj.kb.functions["sum_floats"]

        def scan(assume_balanced=True):
            return X87StackModel(proj, proj.kb, assume_balanced=assume_balanced).scan(main)

        ret_ftops, depth = scan()
        assert ret_ftops
        stored = main.info["x87_ret_ftops"]["balanced"]
        assert stored["ret_ftops"] == [[addr, ftop] for addr, ftop in ret_ftops.items()]
        assert ["delta", callee.addr, -1] in stored["callees"]
        # the function info must survive serialization
        main.info["x87_ret_ftops"] = json.loads(json.dumps(main.info["x87_ret_ftops"]))
        assert scan() == (ret_ftops, depth)

        # a new model reuses the stored result
        marked = dict(main.info["x87_ret_ftops"])
        marked["balanced"] = {**stored, "ret_ftops": [[0x1234, 5]]}
        main.info["x87_ret_ftops"] = marked
        assert scan() == ({0x1234: 5}, depth)
        # a model with another setting does not
        unbalanced_ret_ftops, _ = scan(assume_balanced=False)
        assert unbalanced_ret_ftops is not None
        assert 0x1234 not in unbalanced_ret_ftops

        # we scan the function again when a callee fact changes
        callee.prototype = SimTypeFunction([], SimTypeInt())
        cc = SimCCCdecl(proj.arch)
        cc.x87_args = 1
        callee.calling_convention = cc
        new_ret_ftops, _ = scan()
        assert new_ret_ftops is not None
        assert 0x1234 not in new_ret_ftops
        assert new_ret_ftops != ret_ftops

    def test_scan_result_reuse_without_checking_callees(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        funcs = proj.kb.functions
        main = funcs["main"]
        callee = funcs["sum_floats"]

        result = X87StackModel(proj, proj.kb, assume_balanced=True).scan(main)
        stored = main.info["x87_ret_ftops"]["balanced"]
        assert stored["clean"] is True
        assert stored["checked_at"] == funcs.x87_facts_version
        assert stored["depth"] == 1

        # a model does not ask for the callee facts of a result that it checked at the current version
        model = X87StackModel(proj, proj.kb, assume_balanced=True)
        assert model.scan(main) == result
        assert not model._callee_deltas

        # a prototype without x87 facts does not change the version
        version = funcs.x87_facts_version
        funcs["_start"].prototype = SimTypeFunction([], SimTypeInt())
        funcs["_start"].calling_convention = SimCCCdecl(proj.arch)
        assert funcs.x87_facts_version == version

        # a prototype that changes the x87 facts of a callee does, and the next model checks the callee facts again
        cc = SimCCCdecl(proj.arch)
        cc.x87_args = 1
        callee.prototype = SimTypeFunction([], SimTypeInt())
        callee.calling_convention = cc
        assert funcs.x87_facts_version != version
        model = X87StackModel(proj, proj.kb, assume_balanced=True)
        assert model.scan(main) != result
        assert callee.addr in model._callee_deltas

    def test_x87_facts_version_and_block_limits(self):
        def declare_x87_return(limit):
            proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
            proj.analyses.CFGFast(normalize=True)
            funcs = proj.kb.functions
            callee = funcs["sum_floats"]
            for assume_balanced in (True, False):
                model = X87StackModel(proj, proj.kb, assume_balanced=assume_balanced)
                assert model.function_delta(callee) == -1
            version = funcs.x87_facts_version
            with mock.patch("angr.utils.x87.MIN_CALLEE_BLOCKS_FOR_UNCHECKED_REUSE", limit):
                callee.prototype = SimTypeFunction([], SimTypeDouble())
                callee.calling_convention = SimCCCdecl(proj.arch)
            assert X87StackModel.prototype_delta(callee) == -1
            return funcs.x87_facts_version != version

        # the prototype declares what the scan found
        assert not declare_x87_return(32)
        # a model with a smaller block limit of callees did not see what the scan found
        assert declare_x87_return(0)

    def test_scan_result_reuse_respects_depth_limit(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        main = proj.kb.functions["main"]

        result = X87StackModel(proj, proj.kb, assume_balanced=True).scan(main)
        assert main.info["x87_ret_ftops"]["balanced"]["depth"] == 1

        # the nested scan of a callee would give up at this depth, so we do not reuse the stored result
        model = X87StackModel(proj, proj.kb, assume_balanced=True)
        model._scan_depth = MAX_INTERPROCEDURAL_DEPTH - 1
        assert model.scan(main) != result
        assert model._callee_deltas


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
