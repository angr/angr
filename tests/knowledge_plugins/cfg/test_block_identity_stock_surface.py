#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
"""Stock classes keep their upstream surface for objects without a VM identity."""

from __future__ import annotations

import unittest

from angr.codenode import BlockNode
from angr.knowledge_plugins.cfg.block_id import BlockID


class TestBlockNodeRepr(unittest.TestCase):
    def test_repr_without_block_id(self):
        assert repr(BlockNode(0x1000, 4)) == "<BlockNode at 0x1000 (size 4)>"

    def test_repr_with_block_id(self):
        bid = BlockID(0x1000, None, "normal", vm_vpc=7)
        assert repr(BlockNode(0x1000, 4, block_id=bid)) == f"<BlockNode at 0x1000 (size 4) VM-VPC is {bid}>"


if __name__ == "__main__":
    unittest.main()
