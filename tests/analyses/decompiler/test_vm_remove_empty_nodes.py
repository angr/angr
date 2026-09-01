#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from types import SimpleNamespace

import networkx

from angr.ailment.block import Block
from angr.ailment.expression import Const, Register
from angr.ailment.statement import Assignment, Jump, Label
from angr.analyses.decompiler.vm_deobfuscation_simplifier import VMDeobfuscationSimplifierMixin


def _goto_shell(addr, target):
    """A block that only has a label and a jump, which is what `remove_all_empty_nodes` removes."""
    return Block(addr, 1, statements=[Label(addr, f"L{addr:x}"), Jump(addr + 1, Const(addr + 2, target, 64))])


def _real_block(addr):
    return Block(
        addr,
        1,
        statements=[Assignment(addr, Register(addr + 1, 16, 64), Const(addr + 2, 1, 64))],
    )


def _run(graph, entry_node_addr):
    # `remove_all_empty_nodes` only reads `entry_node_addr` from `self`, so we use a stub in place of Clinic
    return VMDeobfuscationSimplifierMixin.remove_all_empty_nodes(
        SimpleNamespace(entry_node_addr=entry_node_addr), graph
    )


class TestRemoveAllEmptyNodes(unittest.TestCase):
    def test_the_entry_is_never_removed(self):
        # the entry has no predecessors, and the `not preds` branch must not treat the entry as an orphan
        entry = _goto_shell(0x1000, 0x2000)
        body = _real_block(0x2000)
        graph = networkx.DiGraph()
        graph.add_edge(entry, body)

        out = _run(graph, (entry.addr, entry.idx))
        assert entry in out.nodes(), "the entry block was deleted as an orphan"

    def test_a_genuine_orphan_is_still_removed(self):
        # the guard for the entry must still let us remove a real orphan
        entry = _real_block(0x1000)
        orphan = _goto_shell(0x3000, 0x4000)
        graph = networkx.DiGraph()
        graph.add_node(entry)
        graph.add_node(orphan)

        out = _run(graph, (entry.addr, entry.idx))
        assert entry in out.nodes()
        assert orphan not in out.nodes(), "an unreachable goto shell should still be removed"


if __name__ == "__main__":
    unittest.main()
