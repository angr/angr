#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import json
import os
import pickle
import unittest
from typing import ClassVar
from unittest import mock

import archinfo
import pyvex

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.codenode import BlockNode
from angr.knowledge_plugins.cfg import CFGModel, CFGNode
from angr.knowledge_plugins.cfg.spilling_cfg import SpillingCFG
from angr.sim_type import SimTypeDouble, SimTypeFunction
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
    @staticmethod
    def _load(funcs: dict[str, bytes]):
        """
        Load functions that are 0x10 bytes apart. `CALL` and `JMP` followed by a function name become a call and a
        jump to the function.
        """
        base = 0x400000
        addrs = {name: base + i * 0x10 for i, name in enumerate(funcs)}
        code = bytearray()
        for name, body in funcs.items():
            parts = body.split(b"|")
            out = bytearray()
            for part in parts:
                opcode = {b"CALL": 0xE8, b"JMP": 0xE9}.get(part.split(b" ")[0])
                if opcode is None:
                    out += part
                else:
                    target = addrs[part.split(b" ")[1].decode()]
                    rel = target - (addrs[name] + len(out) + 5)
                    out += bytes([opcode]) + rel.to_bytes(4, "little", signed=True)
            assert len(out) <= 0x10
            code += out.ljust(0x10, b"\xcc")
        proj = angr.load_shellcode(bytes(code), "x86", load_address=base, start_offset=0)
        proj.analyses.CFGFast(normalize=True, function_starts=list(addrs.values()), force_complete_scan=False)
        return proj, {name: proj.kb.functions[addr] for name, addr in addrs.items()}

    _FUNCS: ClassVar[dict[str, bytes]] = {
        "ret_float": b"\xd9\xe8\xc3",  # fld1; ret
        "ret_int": b"\x31\xc0\xc3",  # xor eax, eax; ret
        "unknown": b"\x31\xc0\xc3",
        # call unknown; fstp qword ptr [esp-8]; ret
        "stores_retval": b"CALL unknown|\xdd\x5c\x24\xf8\xc3",
        # call unknown; fld1; faddp st(1); ret
        "adds_to_retval": b"CALL unknown|\xd9\xe8\xde\xc1\xc3",
        # call unknown; fld1; ret
        "ignores_callee": b"CALL unknown|\xd9\xe8\xc3",
        "calls_float": b"CALL ret_float|\xc3",
        "calls_int": b"CALL ret_int|\xc3",
        "jumps_to_float": b"JMP ret_float",
        "calls_calls_float": b"CALL calls_float|\xc3",
        # call ret_int; call ret_float; fstp st(0); ret
        "pops_second_retval": b"CALL ret_int|CALL ret_float|\xdd\xd8\xc3",
    }

    def test_callee_effects_come_from_the_caller(self):
        proj, funcs = self._load(self._FUNCS)

        def ret_ftops(name):
            ftops, depth = X87StackModel(proj, proj.kb).scan(funcs[name])
            assert ftops is not None
            assert depth == 0
            return set(ftops.values())

        assert ret_ftops("ret_float") == {7}
        assert ret_ftops("ret_int") == {0}
        # the code after the call uses a value that the function did not push, so the callee pushed the value
        assert ret_ftops("stores_retval") == {0}
        assert ret_ftops("adds_to_retval") == {7}
        assert ret_ftops("pops_second_retval") == {0}
        # the function does not use a value of the callee
        assert ret_ftops("ignores_callee") == {7}

    def test_tail_position_callees_are_scanned_once(self):
        proj, funcs = self._load(self._FUNCS)

        def ret_ftops(name):
            ftops, _ = X87StackModel(proj, proj.kb).scan(funcs[name])
            assert ftops is not None
            return set(ftops.values())

        assert ret_ftops("calls_float") == {7}
        assert ret_ftops("calls_int") == {0}
        assert ret_ftops("jumps_to_float") == {7}
        # we do not follow the tail position of a callee in a tail position
        assert ret_ftops("calls_calls_float") == {0}

    def test_prototypes_decide_callee_effects(self):
        proj, funcs = self._load(self._FUNCS)
        funcs["calls_float"].prototype = SimTypeFunction([], SimTypeDouble()).with_arch(proj.arch)
        ftops, _ = X87StackModel(proj, proj.kb).scan(funcs["calls_calls_float"])
        assert ftops is not None
        assert set(ftops.values()) == {7}

        funcs["unknown"].prototype = SimTypeFunction([], SimTypeDouble()).with_arch(proj.arch)
        ftops, _ = X87StackModel(proj, proj.kb).scan(funcs["ignores_callee"])
        assert ftops is not None
        assert set(ftops.values()) == {6}

    @staticmethod
    def _record_walks(model):
        walked = []
        scan_blocks = model._scan_blocks

        def record(func):
            walked.append(func.name)
            return scan_blocks(func)

        return walked, mock.patch.object(model, "_scan_blocks", record)

    def test_scan_does_not_scan_callees(self):
        proj, funcs = self._load(self._FUNCS)
        model = X87StackModel(proj, proj.kb)
        walked, patch = self._record_walks(model)
        with patch:
            model.scan(funcs["stores_retval"])
            assert walked == [funcs["stores_retval"].name]
            walked.clear()
            model.scan(funcs["calls_calls_float"])
            assert walked == [funcs["calls_calls_float"].name, funcs["calls_float"].name]

    def test_scan_result_reuse(self):
        proj, funcs = self._load(self._FUNCS)
        caller, callee = funcs["calls_float"], funcs["ret_float"]

        def scan(func):
            model = X87StackModel(proj, proj.kb)
            walked, patch = self._record_walks(model)
            with patch:
                return model.scan(func), walked

        result, walked = scan(caller)
        assert result == ({caller.addr + 5: 7}, 0)
        assert walked == [caller.name, callee.name]
        stored = caller.info["x87_ret_ftops"]["function"]
        assert stored["callees"] == [["declared", callee.addr, None, 0], ["tail", callee.addr, -1, 0]]
        assert "tail_callee" in callee.info["x87_ret_ftops"]
        # the function info must survive serialization
        caller.info["x87_ret_ftops"] = json.loads(json.dumps(caller.info["x87_ret_ftops"]))

        # a new model reuses the stored results
        assert scan(caller) == (result, [])
        # a scan of the callee itself does not reuse the result of the scan of the callee in a tail position
        assert scan(callee) == (({callee.addr: 7}, 0), [callee.name])

        # we scan the function again when a callee fact changes
        callee.prototype = SimTypeFunction([], SimTypeDouble()).with_arch(proj.arch)
        result, walked = scan(caller)
        assert result == ({caller.addr + 5: 7}, 0)
        assert walked == [caller.name]
        assert caller.info["x87_ret_ftops"]["function"]["callees"] == [["declared", callee.addr, -1, 0]]

    def test_cfgfast_drops_stored_results(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        main = proj.kb.functions["main"]
        X87StackModel(proj, proj.kb).scan(main)
        assert "x87_ret_ftops" in main.info
        proj.analyses.CFGFast(normalize=True)
        assert "x87_ret_ftops" not in proj.kb.functions["main"].info

    def test_scan_does_not_build_function_graphs(self):
        proj = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        funcs = [f for f in proj.kb.functions.values() if not f.is_plt and not f.is_simprocedure and f.block_addrs_set]

        # the x87 stack model walks each function with `local_successors` and `transition_out_edges`
        scanned = 0
        for func in funcs:
            nodes = list(func.transition_graph.nodes())
            func.clear_cache()
            successors = {node: [dst for dst, _ in func.local_successors(node)] for node in nodes}
            out_edges = {node: func.transition_out_edges(node) for node in nodes}
            assert not func.has_cached_transition_graphs
            assert {n: list(func.graph.successors(n)) for n in nodes if n in func.graph} == {
                n: successors[n] for n in nodes if n in func.graph
            }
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
            del func.info["x87_ret_ftops"]
        assert {f.addr: X87StackModel(proj, proj.kb).scan(f) for f in funcs} == without_lifting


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

    def test_rust_paths_match_python_paths(self):
        path = os.path.join(test_location, "i386", "manyfloatsum")

        def run(python_path: str | None = None):
            proj = angr.Project(path, auto_load_libs=False)
            if python_path is None:
                model = proj.analyses.CFGFast(normalize=True).model
            else:
                with mock.patch.object(CFGFast, python_path, False):
                    model = proj.analyses.CFGFast(normalize=True).model
            nodes = {(n.addr, n.size): n.uses_x87_stack for n in model.nodes()}
            return nodes, {f.addr: dict(f.info) for f in proj.kb.functions.values()}, model

        nodes, infos, model = run()
        assert set(nodes.values()) == {True, False}
        for flag in ("_rust_block_scan", "_rust_normalize", "_rust_make_functions"):
            assert run(flag)[:2] == (nodes, infos), flag
        # the node records keep the flag through protobuf
        back = CFGModel.parse_from_cmessage(model.serialize_to_cmessage())
        assert {(n.addr, n.size): n.uses_x87_stack for n in back.nodes()} == nodes

    def test_node_views_keep_the_flag(self):
        graph = SpillingCFG()
        node = CFGNode(0x1000, 8, None, block_id=0x1000, uses_x87_stack=True)
        graph.add_node(node)
        assert node._store is graph._graph and node.uses_x87_stack is True
        node.uses_x87_stack = False
        assert graph._graph.node_fields(node._id)[-1] is False
        node.uses_x87_stack = None
        graph.remove_node(node)
        assert node._store is None and node.uses_x87_stack is None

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
