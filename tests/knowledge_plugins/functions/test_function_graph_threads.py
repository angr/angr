#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import subprocess
import sys
import unittest

# Only the first edge dict of a process can show the failure, so we run the script in a fresh interpreter
_SCRIPT = """
import collections, itertools, threading, time
from angr.rustylib.function_graph import EdgeKind, FunctionGraph, NodeKind

g = FunctionGraph(0x1000)
a, *_ = g.register_node(True, NodeKind.BLOCK, 0x1000, 16, False)
b, *_ = g.register_node(True, NodeKind.BLOCK, 0x1010, 16, False)
g.add_edge(a, b, EdgeKind.TRANSITION, 31, False, 0x100E, -2, False)
errors = []
done = threading.Event()

def write():
    while not done.is_set():
        try:
            g.set_block_size(0x2000, 16)
        except RuntimeError as ex:
            errors.append(str(ex))

writer = threading.Thread(target=write)
writer.start()
time.sleep(0.02)
# One bytecode that stays in C for longer than the switch interval, so that the writer is waiting for the GIL when
# the first edge dict is built.
n = 400000
collections.deque(
    itertools.chain(
        map(g.has_edge, itertools.repeat(a, n), itertools.repeat(b, n)),
        map(g.edge_data, [a], [b]),
    ),
    maxlen=0,
)
done.set()
writer.join()
print(len(errors), set(errors))
"""


class TestFunctionGraphThreads(unittest.TestCase):
    def test_first_edge_dict_does_not_block_a_writer(self):
        out = subprocess.run([sys.executable, "-c", _SCRIPT], capture_output=True, text=True, check=True)
        assert out.stdout.strip() == "0 set()", out.stdout


if __name__ == "__main__":
    unittest.main()
