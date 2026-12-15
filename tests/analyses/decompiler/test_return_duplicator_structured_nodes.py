#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

from angr.ailment import Block
from angr.analyses.decompiler.optimization_passes.return_duplicator_base import ReturnDuplicatorBase
from angr.analyses.decompiler.region_overlay import OverlayManager
from angr.analyses.decompiler.structurer_nodes import SequenceNode


class TestReturnDuplicatorStructuredNodes(unittest.TestCase):
    def test_finalized_sequence_node_contributes_its_blocks(self):
        blocks = [Block(0x400000 + i * 0x10, i, statements=[]) for i in range(4)]
        graph = networkx.DiGraph()
        networkx.add_path(graph, blocks)
        manager = OverlayManager(graph)
        manager.root.head = blocks[0]

        outer = manager.root.create_subregion(blocks[0], blocks, cyclic=False)
        structured = outer.create_subregion(blocks[0], blocks[:2], cyclic=False)
        sequence = SequenceNode(blocks[0].addr, nodes=blocks[:2])
        structured.replace_nodes(blocks[0], sequence, old_node_1=blocks[1])
        structured.finalize(sequence)
        tail = outer.create_subregion(blocks[2], blocks[2:], cyclic=False)

        sets = ReturnDuplicatorBase._find_block_sets_in_all_regions(outer)

        assert sets == {
            outer: {block.addr for block in blocks},
            tail: {blocks[2].addr, blocks[3].addr},
        }


if __name__ == "__main__":
    unittest.main()
