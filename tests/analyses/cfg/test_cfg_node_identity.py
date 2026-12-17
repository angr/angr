#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import random
import unittest

from angr.analyses.cfg.cfg_base import _NodeIdentity
from angr.knowledge_plugins.cfg import CFGNode
from tests.common import minimal_project


class TestNodeIdentity(unittest.TestCase):
    def test_set_order_is_the_order_of_cfgnodes(self):
        model = minimal_project().kb.cfgs["CFGFast"]
        rng = random.Random(3)
        nodes = []
        for i in range(3000):
            addr = 0x400000 + rng.randrange(1500) * 8
            # nodes that share an address differ in their sizes or their SimProcedure names
            name = "strlen" if i % 17 == 0 else None
            nodes.append(CFGNode(addr, rng.randrange(1, 5), model, block_id=addr, simprocedure_name=name))

        node_set: set[CFGNode] = set()
        identity_set: set[_NodeIdentity] = set()
        for node in nodes[:2000]:
            node_set.add(node)
            identity_set.add(_NodeIdentity.of(node))
        removed = set(rng.sample(nodes[:2000], 700))
        node_set.difference_update(removed)
        identity_set.difference_update(_NodeIdentity.of(node) for node in removed)
        for node in nodes[2000:2600]:
            node_set.add(node)
            identity_set.add(_NodeIdentity.of(node))
        more_nodes: set[CFGNode] = set()
        more_identities: set[_NodeIdentity] = set()
        for node in nodes[2600:]:
            more_nodes.add(node)
            more_identities.add(_NodeIdentity.of(node))
        node_set |= more_nodes
        identity_set |= more_identities

        assert len(node_set) == len(identity_set)
        assert [(n.addr, n.size, n.simprocedure_name) for n in node_set] == [
            (n.addr, n.size, n.simprocedure_name) for n in identity_set
        ]
        by_addr = sorted(node_set, key=lambda n: n.addr)
        assert [(n.addr, n.size) for n in by_addr] == [n.key for n in sorted(identity_set, key=lambda n: n.addr)]


if __name__ == "__main__":
    unittest.main()
