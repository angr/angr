# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import gc
import weakref
from unittest import TestCase, main

from angr.ailment import Block
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import SequenceNode


class BlockCollector(SequenceWalker):
    def __init__(self):
        self.blocks = []
        super().__init__(handlers={Block: self._handle_Block})

    def _handle_Block(self, block: Block, **kwargs):
        self.blocks.append(block.addr)


class TestSequenceWalker(TestCase):
    def test_handlers_of_the_walker_and_of_other_objects(self):
        seq = SequenceNode(0x10, nodes=[Block(0x10, 0, statements=[]), Block(0x20, 0, statements=[])])

        collector = BlockCollector()
        collector.walk(seq)
        assert collector.blocks == [0x20, 0x10]

        seen = []
        SequenceWalker(handlers={Block: lambda block, **kwargs: seen.append(block.addr)}).walk(seq)
        assert seen == [0x20, 0x10]

    def test_walker_is_freed_without_gc(self):
        gc_enabled = gc.isenabled()
        gc.disable()
        try:
            collector = BlockCollector()
            collector.walk(SequenceNode(0x10, nodes=[Block(0x10, 0, statements=[])]))
            ref = weakref.ref(collector)
            del collector
            assert ref() is None
        finally:
            if gc_enabled:
                gc.enable()


if __name__ == "__main__":
    main()
