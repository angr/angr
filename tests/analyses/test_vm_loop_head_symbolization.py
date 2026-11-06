#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import inspect
import unittest

import networkx

from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.knowledge_plugins.cfg.block_id import BlockID

RSI, RAX, RCX = (64, 8), (16, 8), (24, 8)


class _Node:
    def __init__(self, addr, vpc):
        self.block_id = BlockID.new(addr, (), "normal", vpc)

    def __repr__(self):
        return f"<{self.block_id.addr:#x} {self.block_id.vm_vpc}>"


def _graph(edges, native=()):
    """Build a graph of nodes by name. The nodes in `native` have no VPC."""
    nodes = {}
    graph = networkx.DiGraph()
    for src, dst in edges:
        for name in (src, dst):
            if name not in nodes:
                i = len(nodes)
                nodes[name] = _Node(0x1000 + i, None if name in native else 0x5000 + i)
        graph.add_edge(nodes[src], nodes[dst])
    return graph, {k: v.block_id for k, v in nodes.items()}


class TestLoopHeadTargets(unittest.TestCase):
    """Test the block ids at which a `symbolize_loop_heads` pass symbolizes."""

    def test_head_of_a_loop_with_a_data_exit(self):
        # for (i = 0; i < 20; i++) { if (fail) return; }
        # The return is an exit edge. The exit edge of `i == 20` is missing.
        graph, b = _graph([("s", "h"), ("h", "x"), ("x", "h"), ("x", "r")])
        loops, targets, _ = VMDeobfuscation._loop_head_targets(graph, set(), set())
        assert len(loops) == 1
        assert targets == {b["h"]}

    def test_native_loop_is_not_a_vm_loop(self):
        graph, _ = _graph([("s", "h"), ("h", "x"), ("x", "h")], native={"s", "h", "x"})
        loops, targets, _ = VMDeobfuscation._loop_head_targets(graph, set(), set())
        assert not loops and not targets

    def test_tried_head_is_not_a_target_again(self):
        graph, b = _graph([("s", "h"), ("h", "x"), ("x", "h")])
        tried = {b["h"]}
        _, targets, _ = VMDeobfuscation._loop_head_targets(graph, tried, {b["h"]})
        assert not targets

    def test_moved_head_marks_the_loop_it_reaches_tried(self):
        # the old head h now runs once before the loop, and the loop is entered at l1 and has an exit
        graph, b = _graph([("s", "h"), ("h", "e"), ("e", "l1"), ("l1", "l2"), ("l2", "l1"), ("l2", "m"), ("s", "m")])
        tried = {b["h"]}
        _, targets, no_longer = VMDeobfuscation._loop_head_targets(graph, tried, {b["h"]})
        assert no_longer == {b["h"]}
        assert not targets
        assert b["l1"] in tried

    def test_moved_head_into_an_exitless_loop_still_targets_it(self):
        graph, b = _graph([("s", "h"), ("h", "l1"), ("l1", "l2"), ("l2", "l1")])
        _, targets, _ = VMDeobfuscation._loop_head_targets(graph, {b["h"]}, {b["h"]})
        assert targets == {b["l1"]}

    def test_vanished_loop_targets_downstream_merge_points_once(self):
        # no loop is left after h, and the back edge now joins at m
        graph, b = _graph([("s", "h"), ("h", "x"), ("x", "m"), ("s", "m"), ("m", "z")])
        tried, as_head = {b["h"]}, {b["h"]}
        _, targets, no_longer = VMDeobfuscation._loop_head_targets(graph, tried, as_head)
        assert targets == {b["m"]}
        as_head -= no_longer
        tried |= targets
        _, targets, _ = VMDeobfuscation._loop_head_targets(graph, tried, as_head)
        assert not targets


class TestHeadSymbolizations(unittest.TestCase):
    """Test the merge-point findings of the symbolizer, restricted to loop heads."""

    def setUp(self):
        _, self.b = _graph([("h", "x"), ("g", "y"), ("m", "z"), ("t", "u")])

    def test_only_heads_kept_and_deduplicated(self):
        b = self.b
        to_symbolize = {
            b["h"]: {"reg": [(0, 32, 8), (0, 32, 8)], "mem": [(0x7FFF0000, 0x40, 8)]},
            b["m"]: {"reg": [(0, 24, 8)]},  # an ordinary merge point
            b["t"]: {"mem": [(0x7FFF0000, 0x48, 8)]},  # a head tried in an earlier pass
        }
        kept = VMDeobfuscation._head_symbolizations(to_symbolize, {b["t"]}, {b["h"]}, {b["h"]: RSI})
        assert set(kept) == {b["h"], b["t"]}
        assert kept[b["h"]]["reg"] == [(0, 32, 8)]

    def test_head_where_the_vip_differs_is_dropped(self):
        b = self.b
        to_symbolize = {b["h"]: {"reg": [(0, 64, 8), (0, 24, 8)]}, b["g"]: {"reg": [(0, 24, 8)]}}
        kept = VMDeobfuscation._head_symbolizations(to_symbolize, set(), {b["h"], b["g"]}, {b["h"]: RSI})
        assert set(kept) == {b["g"]}

    def test_vip_register_most_merge_points_record(self):
        # The record of the head names the decoding register of the handler. The VIP register of the VM is rsi.
        b = self.b
        to_symbolize = {b["h"]: {"reg": [(0, 64, 8)]}}
        vpc_regs = {b["h"]: RAX, b["g"]: RSI, b["m"]: RSI, b["t"]: RSI}
        kept = VMDeobfuscation._head_symbolizations(to_symbolize, set(), {b["h"]}, vpc_regs)
        assert not kept

    def test_counted_symbols_survive_the_loop_head_passes(self):
        # we keep the symbols of a counted pass at an ordinary merge point after the loop-head passes start
        b = self.b
        to_symbolize = {b["m"]: {"mem": [(0x7FFF0000, 0x40, 4)]}, b["h"]: {"reg": [(0, 32, 8)]}}
        tried = set(to_symbolize)
        kept = VMDeobfuscation._head_symbolizations(to_symbolize, tried, set(), {})
        assert set(kept) == {b["m"], b["h"]}

    def test_option(self):
        param = inspect.signature(VMDeobfuscation.__init__).parameters["symbolize_loop_heads"]
        assert param.default is False


class TestPassSchedule(unittest.TestCase):
    """`symbolize_loop_heads` adds loop-head passes after the counted passes."""

    def test_counted_passes_first(self):
        # just_if_themida has `max_symbolizer_iterations=1` and no VM loop. The counted pass symbolizes the merge
        # point whose value decides the input check, so the re-exploration traces the second arm.
        kind = VMDeobfuscation._symbolizer_pass_kind
        assert kind(0, 1, True) == "counted"
        assert kind(1, 1, True) == "heads"
        assert kind(1, 1, False) is None
        assert kind(0, 0, True) == "heads"

    def _run(self, untried_after_each_pass):
        # run the loop-head phase like VMDeobfuscation, which takes one action per pass until the action is None
        actions, final_done, seen = [], False, iter(untried_after_each_pass)
        untried = next(seen)
        while True:
            action = VMDeobfuscation._head_phase_action(untried, final_done)
            if action is None:
                return actions
            actions.append(action)
            final_done = final_done or action == "final"
            untried = next(seen, False)

    def test_final_pass_once_after_the_heads_settle(self):
        # we run two head passes, then the final pass over all merge points, then we stop
        assert self._run([True, True, False]) == ["heads", "heads", "final"]
        # without any VM loop, the final pass still runs once
        assert self._run([False]) == ["final"]
        assert VMDeobfuscation._head_phase_action(False, True) is None

    def test_head_passes_resume_only_on_new_heads(self):
        # the final pass uncovers a loop, so the loop head gets a pass and the phase stops without a second final pass
        assert self._run([True, False, True, False]) == ["heads", "final", "heads"]
        assert self._run([False, False]) == ["final"]

    def test_final_pass_symbols_are_tried(self):
        # The head h, which the final pass symbolized, never starts a pass again. The uncovered loop g starts a pass.
        graph, b = _graph([("s", "h"), ("h", "x"), ("x", "h"), ("x", "g"), ("g", "y"), ("y", "g")])
        tried = {b["h"], b["s"]}
        _, targets, _ = VMDeobfuscation._loop_head_targets(graph, tried, set())
        assert targets == {b["g"]}

    def test_no_vm_loop_adds_no_head_pass(self):
        graph, b = _graph([("s", "a"), ("s", "c"), ("a", "m"), ("c", "m")])
        tried = {b["m"]}  # `tried` starts with what the counted pass symbolized
        loops, targets, _ = VMDeobfuscation._loop_head_targets(graph, tried, set())
        assert not loops and not targets


if __name__ == "__main__":
    unittest.main()
