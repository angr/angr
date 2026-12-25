#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import networkx

import angr
from angr.ailment import Block, Expr, Stmt
from angr.ailment.expression import BinaryOpKind, VirtualVariableCategory
from angr.analyses.decompiler.optimization_passes import LoweredSwitchSimplifier
from angr.analyses.decompiler.optimization_passes.lowered_switch_simplifier import Case
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")

# a character-scanning loop carved out of busybox (compiled at -O0). the comparison chain that
# LoweredSwitchSimplifier recognizes contains back edges to the head comparison node, which used to cause
# an exponential state-space explosion in the cascade traversal.
#
# unsigned int check_name(char *s) {  // originally at 0x4a7f32
#     char c, seen_dot = 0;
#     while ((c = *s++)) {
#         if (c == '.') { if (seen_dot) return 0; seen_dot = 1; }
#         else if ((c <= '/' || c > '9') && (c <= '@' || c > 'Z')) return 0;
#     }
#     return 1;
# }
CHAR_SCAN_LOOP_CODE = bytes.fromhex(
    "48897c24e8c64424ff00488b4424e8488d500148895424e80fb600884424fe"
    "807c24fe00743f807c24fe2e7514807c24ff007406b800000000c3c64424ff"
    "01eb22807c24fe2f7e07807c24fe397ebb807c24fe407e07807c24fe5a7ead"
    "b800000000c3eba590b801000000c3"
)

# a switch lowered into a binary search tree: the entry block compares the variable against a pivot and
# each subtree is a "greater-than" node whose two eq-chains share the case bodies and the default.
#
# int f(int v, int *p) {
#     *p = v;
#     int r;
#     switch (v) {
#     case 0x10: case 0x40: case 0xa0: r = 1; break;
#     case 0x20: case 0x70: case 0xb0: r = 2; break;
#     case 0x50: case 0x80: r = 3; break;
#     default: r = 0; break;
#     }
#     return r + *p;
# }
SWITCH_TREE_CODE = bytes.fromhex(
    "893e83ff607f1d83ff307f0c83ff10743c83ff20743eeb4a83ff40743083ff507439eb3e81ff900000007f0f83ff70"
    "742381ff800000007422eb2781ffa0000000740a81ffb00000007409eb15b801000000eb10b802000000eb09b8030000"
    "00eb0231c00306c3"
)


class _ProbeHarness:
    """
    Runs LoweredSwitchSimplifier._analyze with the cascade search, the rewrite and the structurability probe replaced:
    each rewrite records the heads of the cascades it was given and edits the block indexes, and each probe returns the
    next scripted answer and replaces the region identifier, as a real probe does.
    """

    _analyze = LoweredSwitchSimplifier._analyze
    _restore_block_indexes = LoweredSwitchSimplifier._restore_block_indexes

    def __init__(self, heads: list[str], copied_heads: set[str], probe_results: list[bool]):
        self._cascades = {"v": [([], set(), head) for head in heads]}
        self._copied_heads = copied_heads
        self._probe_results = list(probe_results)
        self._block_copies = {}
        self._dominator_children_cache = None
        self._ri = "input"
        self._blocks_by_addr = {0x10: {"input"}}
        self._blocks_by_addr_and_idx = {(0x10, None): "input"}
        self.out_graph = None
        self.rewrites = []
        self.probes = 0

    def _find_cascading_switch_variable_comparisons(self):
        return self._cascades

    def _copied_case_node_has_divergent_targets(self, cases, head):
        return head in self._copied_heads

    def _rewrite_cascades(self, cascades) -> bool:
        # every attempt starts from the input state
        assert self._ri == "input"
        assert self._blocks_by_addr == {0x10: {"input"}}
        assert self._blocks_by_addr_and_idx == {(0x10, None): "input"}
        self.rewrites.append([head for caselists in cascades.values() for _, _, head in caselists])
        self._blocks_by_addr[0x20] = {"switch"}
        self._blocks_by_addr_and_idx[(0x20, None)] = "switch"
        self.out_graph = "rewritten"
        return True

    def _graph_is_structurable(self, graph, readd_labels=False, warn_on_failure=True) -> bool:
        assert graph == "rewritten" and not warn_on_failure
        self.probes += 1
        self._ri = "probed"
        return self._probe_results.pop(0)


class _CascadeGraph:
    """The cascade checks of LoweredSwitchSimplifier over a given AIL graph."""

    _node_is_copied = staticmethod(LoweredSwitchSimplifier._node_is_copied)
    _copied_assignments_reach_other_values = LoweredSwitchSimplifier._copied_assignments_reach_other_values

    def __init__(self, graph: networkx.DiGraph):
        self._graph = graph


class TestLoweredSwitchSimplifier(unittest.TestCase):
    def test_divergent_copied_case_targets_require_probe(self):
        head = Block(0x400000, 4, statements=[])
        copied = Block(
            0x400010,
            4,
            statements=[
                Stmt.Assignment(
                    0,
                    Expr.Register(1, 0, 32),
                    Expr.Const(2, 1, 32),
                )
            ],
        )

        def cases(targets: list[int]) -> list[Case]:
            return [Case(copied, "a", 0, None, value, target, 0, None) for value, target in enumerate(targets)]

        assert not LoweredSwitchSimplifier._copied_case_node_has_divergent_targets(cases([0x400100, 0x400100]), head)
        assert LoweredSwitchSimplifier._copied_case_node_has_divergent_targets(cases([0x400100, 0x400200]), head)

    def test_copied_assignments_must_not_reach_the_values_the_node_does_not_match(self):
        # a compiler can set a register between a comparison and its branch (on AArch64, say `cmp w2, #10; mov w3, #5;
        # b.eq body; cmp w2, #20; b.eq body`), so every value the comparison does not match runs the assignment too.
        # the switch copies the comparison node into its own case only, so case 20 would read w3 without it.
        def vvar(idx: int, varid: int) -> Expr.VirtualVariable:
            return Expr.VirtualVariable(idx, varid, 32, VirtualVariableCategory.REGISTER, oident=8)

        def branch(idx: int, addr: int, value: int, true_target: int, false_target: int) -> Stmt.ConditionalJump:
            cond = Expr.BinaryOp(
                idx, BinaryOpKind.CmpEQ, [vvar(idx + 1, 9), Expr.Const(idx + 2, value, 32)], False, bits=1
            )
            true_dst, false_dst = Expr.Const(idx + 4, true_target, 64), Expr.Const(idx + 5, false_target, 64)
            return Stmt.ConditionalJump(idx + 3, cond, true_dst, false_dst, ins_addr=addr)

        def jump(idx: int, addr: int, target: int) -> Block:
            return Block(addr, 4, statements=[Stmt.Jump(idx, Expr.Const(idx + 1, target, 64), ins_addr=addr)])

        def joined(idx: int, addr: int, sources: list) -> Block:
            phi = Stmt.Assignment(idx, vvar(idx + 1, 3), Expr.Phi(idx + 2, 32, sources))
            return Block(addr, 4, statements=[phi, Stmt.Return(idx + 3, [vvar(idx + 4, 3)], ins_addr=addr)])

        def cascade(shape: str):
            # head: 30 -> 0x1040; the copied node (x_1 = 5): 10 -> 0x1040; last: 20 -> target_20, else the default
            target_20 = 0x1040 if shape == "20 shares the body of 10" else 0x1050
            head = Block(0x1000, 4, statements=[branch(10, 0x1000, 30, 0x1040, 0x1010)])
            copied = Block(
                0x1010,
                8,
                statements=[
                    Stmt.Assignment(20, vvar(21, 1), Expr.Const(22, 5, 32)),
                    branch(23, 0x1010, 10, 0x1040, 0x1020),
                ],
            )
            last = Block(0x1020, 4, statements=[branch(30, 0x1020, 20, target_20, 0x1030)])
            graph = networkx.DiGraph()
            graph.add_edges_from([(head, copied), (copied, last)])
            if shape == "a phi in the next comparison reads x_1 on the node's own edge":
                # a jump from outside the cascade joins the next comparison, whose phi reads x_1 on the edge from the node
                sources = [((0x1010, 0), vvar(73, 1)), ((0x1070, 0), vvar(74, 0))]
                phi = Stmt.Assignment(70, vvar(71, 2), Expr.Phi(72, 32, sources))
                last = Block(0x1020, 4, statements=[phi, *last.statements])
                graph = networkx.DiGraph()
                graph.add_edges_from([(head, copied), (copied, last), (jump(80, 0x1070, 0x1020), last)])
            if shape == "20 shares the body of 10":
                # the body's phi reads x_1 on the edge from the 20 comparison too
                sources = [((0x1000, 0), vvar(45, 0)), ((0x1010, 0), vvar(46, 1)), ((0x1020, 0), vvar(47, 1))]
                body = joined(40, 0x1040, sources)
                default = joined(50, 0x1030, [((0x1020, 0), vvar(55, 0))])
                graph.add_edges_from([(head, body), (copied, body), (last, body), (last, default)])
            else:
                # every case body and the default jump to one join, whose phi reads x_1 on the edge from 10's body only
                join_sources = [((0x1040, 0), vvar(65, 1)), ((0x1050, 0), vvar(66, 0))]
                if shape == "the default reads x_1":
                    default = Block(0x1030, 4, statements=[Stmt.Return(50, [vvar(51, 1)], ins_addr=0x1030)])
                else:
                    default = jump(50, 0x1030, 0x1060)
                    join_sources.append(((0x1030, 0), vvar(67, 0)))
                join = joined(60, 0x1060, join_sources)
                if shape != "the default reads x_1":
                    graph.add_edge(default, join)
                body, body_20 = jump(40, 0x1040, 0x1060), jump(42, 0x1050, 0x1060)
                graph.add_edges_from(
                    [(head, body), (copied, body), (last, body_20), (last, default), (body, join), (body_20, join)]
                )
            cases = [
                Case(head, "a", 0, None, 30, 0x1040, 0, 0x1010),
                Case(copied, "a", 0, None, 10, 0x1040, 0, 0x1020),
                Case(last, "a", 0, None, 20, target_20, 0, 0x1030),
                Case(last, "a", 0, None, "default", 0x1030, 0, 0x1030),
            ]
            return _CascadeGraph(graph), cases, head

        for shape, result in (
            ("20 shares the body of 10", True),
            ("the default reads x_1", True),
            ("a phi in the next comparison reads x_1 on the node's own edge", True),
            # a case body's assignment that a compiler hoisted above its comparison: the switch keeps it in case 10,
            # and the join reads it only on the edge from that body
            ("only the edge from 10's body reads x_1", False),
        ):
            with self.subTest(shape):
                checks, cases, head = cascade(shape)
                assert checks._copied_assignments_reach_other_values(cases, head) is result

    def test_unstructurable_rewrite_keeps_the_common_cascades(self):
        # (cascade heads, heads with divergent copied case nodes, probe answers, rewrites, result)
        for heads, copied, probes, rewrites, result in (
            (["a"], set(), [], [["a"]], True),
            (["a", "b"], {"b"}, [True], [["a", "b"]], True),
            (["a", "b"], {"b"}, [False, True], [["a", "b"], ["a"]], True),
            (["a", "b"], {"b"}, [False, False], [["a", "b"], ["a"]], False),
            (["b"], {"b"}, [False], [["b"]], False),
        ):
            with self.subTest(heads=heads, copied=copied, probes=probes):
                harness = _ProbeHarness(heads, copied, probes)
                blocks_by_addr, blocks_by_addr_and_idx = harness._blocks_by_addr, harness._blocks_by_addr_and_idx
                assert harness._analyze() is result
                assert harness.rewrites == rewrites
                assert harness.probes == len(probes)
                # the decompiler holds these dicts, so they are restored in place
                assert harness._blocks_by_addr is blocks_by_addr
                assert harness._blocks_by_addr_and_idx is blocks_by_addr_and_idx
                if not result:
                    assert harness.out_graph is None and harness._ri == "input"
                    assert blocks_by_addr == {0x10: {"input"}}
                    assert blocks_by_addr_and_idx == {(0x10, None): "input"}

    def test_sorted_o0_chain_with_dead_gt_branches(self):
        # human_fstype() from coreutils stat at -O0: a sparse 130-case switch lowered into a sorted chain where gcc
        # emits one "eq" node and one "gt" node per case, and every "gt" node jumps to the default. the "gt" node
        # after a failed test of the largest remaining value is dead; the walk used to take those dead branches for
        # extra cases, the chain was never converted, and the 133-level if-else nest blew the recursion limit.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "decbench_coreutils_stat_O0")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x404145, expand_call_tree=False, project_kwargs={"auto_load_libs": False}
        )
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )
        dec = proj.analyses.Decompiler(
            proj.kb.functions[0x404145], cfg=cfg.model, optimization_passes=all_optimization_passes, fail_fast=True
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        assert not dec.errors
        assert not dec.structuring_failures
        text = dec.codegen.text
        assert text.count("switch (") == 1, text
        assert text.count("case ") >= 130, text
        assert "default:" in text and "if (" not in text, text
        for value in (0xFF534D42, 0x2F, 0x33):
            assert re.search(rf"case {value}:\n\s+return ", text), text

    def test_comparison_chain_with_back_edges_terminates(self):
        proj = angr.load_shellcode(CHAR_SCAN_LOOP_CODE, "AMD64", load_address=0x4A7F32)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions[0x4A7F32]
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        # this decompilation must terminate (it used to take exponential time and memory)
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, optimization_passes=all_optimization_passes)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "while" in dec.codegen.text

    def test_gt_node_heading_a_cascade_keeps_its_in_edges(self):
        # each subtree of the tree is a cascade headed by a greater-than node. that node is the only entry into
        # the cascade, so it must become the switch head instead of being removed as a redundant comparison,
        # which orphaned the switch head and the case bodies it shared with the other subtree.
        proj = angr.load_shellcode(SWITCH_TREE_CODE, "AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions[0x400000]
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        dec = proj.analyses.Decompiler(func, cfg=cfg.model, optimization_passes=all_optimization_passes, fail_fast=True)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert text.count("switch (") == 2
        for value in (16, 32, 64, 80, 112, 128, 160, 176):
            assert f"case {value}:" in text
        assert text.count("default:") == 2
        assert "goto" not in text

    def test_redundant_comparison_node_removed_by_an_earlier_one(self):
        # doshn() in file(1) built at -O0 has a comparison chain whose redundant comparison nodes point at one
        # another, so removing one of them orphans the next one the same loop still has to visit.
        proj, cfg = load_project_with_scoped_cfg(os.path.join(test_location, "x86_64", "file_gcc17_O0"), 0x423B74)

        dec = proj.analyses.Decompiler(cfg.functions[0x423B74], cfg=cfg)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "switch (" in dec.codegen.text

    def test_orphaned_chain_is_removed_entirely(self):
        # the same shape at -O2, where the orphaned chain is long enough that stopping at the immediate
        # successors leaves nodes unreachable from the function entry and the structurer gives up on them.
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "x86_64", "file_gcc13.3.0_O2"), 0x4091D0, window=0x3000
        )

        dec = proj.analyses.Decompiler(cfg.functions[0x4091D0], cfg=cfg)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "switch (" in dec.codegen.text

    def test_floating_point_comparisons_are_not_switch_cases(self):
        # each function tests one float against +inf and then -inf, with a distinct body per test. switch case
        # values are integers, so the chain must stay an if-else chain; a switch on inf and -inf could not be
        # rendered and raised a TypeError.
        proj = angr.Project(os.path.join(test_location, "decompiler_fp", "fcmp_inf_aarch64.o"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)

        for name in ("dispatch_inf", "dispatch_inf_f"):
            dec = proj.analyses.Decompiler(cfg.functions[name], cfg=cfg.model)

            assert not dec.errors
            assert dec.codegen is not None and dec.codegen.text is not None
            assert "switch (" not in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
