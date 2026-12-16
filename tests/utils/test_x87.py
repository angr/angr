#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import json
import os
import pickle
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

import archinfo
import pyvex

import angr
from angr.calling_conventions import SimCCCdecl
from angr.codenode import BlockNode
from angr.knowledge_plugins.cfg import CFGNode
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


def _fake_project(calls: dict[int, list[int]], x87_returns: tuple[int, ...] = ()) -> tuple[Any, Any]:
    """
    :param calls:       The callees of each function. A function has one block for each call, and a returning block.
    :param x87_returns: The functions whose prototypes return a value on the x87 register stack.
    :return: A project and a knowledge base that only support what X87StackModel uses.
    """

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

        def __init__(self):
            self.jumpkinds = {}

        def block(self, addr, size=None):  # pylint: disable=unused-argument
            return SimpleNamespace(vex=SimpleNamespace(statements=(), jumpkind=self.jumpkinds[addr]))

    class Node:
        def __init__(self, addr):
            self.addr = addr
            self.size = 1

    class Graph:
        def __init__(self, blocks):
            self.blocks = blocks

        def number_of_edges(self):
            return self.blocks - 1

        def local_count(self):
            return self.blocks

        def local_size(self):
            return self.blocks

    class Patches:
        def has_patches(self):
            return False

    class Project:
        def __init__(self, factory):
            self.arch = archinfo.ArchX86()
            self.factory = factory
            self.kb = SimpleNamespace(patches=Patches())

    class Function:
        def __init__(self, addr, targets, returns_x87):
            self.info = {}
            self.addr = addr
            self.nodes = [Node(addr + i) for i in range(len(targets) + 1)]
            self.targets = {addr + i: target for i, target in enumerate(targets)}
            self.block_addrs_set = {node.addr for node in self.nodes}
            self._graph = Graph(len(self.nodes))
            self.prototype = SimpleNamespace(returnty=SimTypeDouble() if returns_x87 else SimTypeInt())
            self.calling_convention = None
            self.is_simprocedure = False
            self.is_plt = False

        def all_local_successors(self):
            return {node: [succ] for node, succ in zip(self.nodes, self.nodes[1:], strict=False)}

        def transition_out_edges(self, node):  # pylint: disable=unused-argument
            return []

        def get_node(self, addr):
            return self.nodes[addr - self.addr] if addr in self.block_addrs_set else None

        def get_call_target(self, addr):
            return self.targets.get(addr)

    manager = FunctionManager()
    factory = Factory()
    for addr, targets in calls.items():
        func = Function(addr, targets, addr in x87_returns)
        manager.functions[addr] = func
        for node in func.nodes:
            factory.jumpkinds[node.addr] = "Ijk_Call" if node.addr in func.targets else "Ijk_Ret"
    return Project(factory), SimpleNamespace(functions=manager)


class TestX87StackModel(unittest.TestCase):
    def test_deep_callee_chain(self):
        addresses = [0x1000 + i * 0x10 for i in range(2000)]
        project, kb = _fake_project({addr: addresses[i + 1 : i + 2] for i, addr in enumerate(addresses)})
        model = X87StackModel(project, kb, max_blocks=2, max_callee_blocks=2)

        root = kb.functions.functions[addresses[0]]
        assert model.scan(root) == ({addresses[0] + 1: None}, 0)

    def test_scan_result_reuse_in_call_cycle(self):
        # a calls b, and b calls a and then a function that returns a value on the x87 register stack
        a, b, leaf = 0x1000, 0x2000, 0x3000
        calls = {a: [b], b: [a, leaf], leaf: []}
        order = [a, b, b, a]

        def scan_all(project, kb):
            results = []
            for addr in order:
                model = X87StackModel(project, kb, assume_balanced=True)
                results.append(model.scan(kb.functions.functions[addr]))
            return results

        # each model scans without stored results
        project, kb = _fake_project(calls, x87_returns=(leaf,))
        expected = []
        for addr in order:
            for func in kb.functions.functions.values():
                func.info.clear()
            expected.append(X87StackModel(project, kb, assume_balanced=True).scan(kb.functions.functions[addr]))
        # the result of a function depends on where a model enters the cycle
        assert expected[0] == ({a + 1: 7}, 0)
        assert expected[1] == ({b + 2: 6}, 0)

        project, kb = _fake_project(calls, x87_returns=(leaf,))
        assert scan_all(project, kb) == expected
        stored = kb.functions.functions[a].info["x87_ret_ftops"]["balanced"]
        assert len(stored) > 1
        assert ["delta", b, None] in [fact for result in stored for fact in result["callees"]]
        assert not any(result["clean"] for result in stored)
        for func in kb.functions.functions.values():
            func.info["x87_ret_ftops"] = json.loads(json.dumps(func.info["x87_ret_ftops"]))

        # later models reuse the stored results of the functions in the cycle
        with mock.patch.object(X87StackModel, "_scan_blocks", side_effect=AssertionError):
            assert scan_all(project, kb) == expected

    def test_stored_scan_result_limit(self):
        project, kb = _fake_project({0x1000: [0x2000], 0x2000: []})
        func = kb.functions.functions[0x1000]

        def scan(delta):
            return X87StackModel(project, kb, callee_deltas={0x2000: delta}).scan(func)

        with mock.patch("angr.utils.x87.MAX_STORED_RESULTS", 3):
            for delta in range(5):
                assert scan(delta) == ({0x1001: delta}, 0)
        # we drop the oldest results
        stored = func.info["x87_ret_ftops"]["unbalanced"]
        assert [result["ret_ftops"] for result in stored] == [[[0x1001, delta]] for delta in (2, 3, 4)]
        with mock.patch.object(X87StackModel, "_scan_blocks", side_effect=AssertionError):
            assert scan(3) == ({0x1001: 3}, 0)

    def test_scan_does_not_build_function_graphs(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        funcs = [f for f in proj.kb.functions.values() if not f.is_plt and not f.is_simprocedure and f.block_addrs_set]

        # the x87 stack model walks each function with `all_local_successors` and `transition_out_edges`
        scanned = 0
        for func in funcs:
            nodes = list(func.transition_graph.nodes())
            func.clear_cache()
            successors = func.all_local_successors()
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
        (stored,) = main.info["x87_ret_ftops"]["balanced"]
        assert stored["ret_ftops"] == [[addr, ftop] for addr, ftop in ret_ftops.items()]
        assert ["delta", callee.addr, -1] in stored["callees"]
        # the function info must survive serialization
        main.info["x87_ret_ftops"] = json.loads(json.dumps(main.info["x87_ret_ftops"]))
        assert scan() == (ret_ftops, depth)

        # a new model reuses the stored result
        marked = dict(main.info["x87_ret_ftops"])
        marked["balanced"] = [{**stored, "ret_ftops": [[0x1234, 5]]}]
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
        (stored,) = main.info["x87_ret_ftops"]["balanced"]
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
        assert main.info["x87_ret_ftops"]["balanced"][0]["depth"] == 1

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

    def test_cfg_nodes_keep_the_flag(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        nodes = [n for n in cfg.model.nodes() if n.function_address == proj.kb.functions["sum_floats"].addr]
        assert any(n.uses_x87_stack is True for n in nodes)
        assert all(n.uses_x87_stack is False for n in cfg.model.nodes() if n.function_address == proj.entry)
        for node in nodes:
            assert CFGNode.parse_from_cmessage(node.serialize_to_cmessage()).uses_x87_stack is node.uses_x87_stack
            assert pickle.loads(pickle.dumps(node)).uses_x87_stack is node.uses_x87_stack
            assert node.copy().uses_x87_stack is node.uses_x87_stack

    def test_adding_a_node_updates_the_function(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        funcs = proj.kb.functions
        start = funcs["_start"]
        x87_node = next(n for n in cfg.model.nodes() if n.uses_x87_stack is True)
        other_node = next(n for n in cfg.model.nodes() if n.uses_x87_stack is False)

        del start.info["uses_x87_stack"]
        cfg._function_add_x87_node(start.addr, other_node)
        assert start.info["uses_x87_stack"] is False
        cfg._function_add_x87_node(start.addr, x87_node)
        assert start.info["uses_x87_stack"] is True
        cfg._function_add_x87_node(start.addr, other_node)
        assert start.info["uses_x87_stack"] is True

        # a node that does not know whether it uses the x87 register stack counts as a node that does
        unknown_node = other_node.copy()
        unknown_node.uses_x87_stack = None
        csu_init = funcs["__libc_csu_init"]
        cfg._function_add_x87_node(csu_init.addr, unknown_node)
        assert csu_init.info["uses_x87_stack"] is True

    def test_cfgfast_skips_other_architectures(self):
        proj = angr.Project(os.path.join(test_location, "armel", "fauxware"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        assert all("uses_x87_stack" not in func.info for func in proj.kb.functions.values())


if __name__ == "__main__":
    unittest.main()
