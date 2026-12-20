#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import subprocess
import sys
import unittest

# PyO3 creates the keys of the state dict once per process and releases the GIL while it does, so only the first
# state dict of a process can show the failure. The script therefore runs in a fresh interpreter.
_SCRIPT = """
import collections, itertools, operator, threading, time
from angr.rustylib.function_core import FunctionCore

f = FunctionCore()
errors = []
done = threading.Event()

def read():
    while not done.is_set():
        try:
            f.is_plt
        except RuntimeError as ex:
            errors.append(str(ex))

reader = threading.Thread(target=read)
reader.start()
time.sleep(0.02)
# One bytecode that stays in C for longer than the switch interval, so that the reader is waiting for the GIL when
# the first state dict is built.
n = 400000
collections.deque(
    itertools.chain(
        map(operator.attrgetter("is_plt"), itertools.repeat(f, n)),
        map(operator.methodcaller("_core_state"), [f]),
    ),
    maxlen=0,
)
done.set()
reader.join()
print(len(errors), set(errors))
"""


class TestFunctionCoreThreads(unittest.TestCase):
    def test_first_core_state_does_not_block_a_reader(self):
        out = subprocess.run([sys.executable, "-c", _SCRIPT], capture_output=True, text=True, check=True)
        assert out.stdout.strip() == "0 set()", out.stdout


if __name__ == "__main__":
    unittest.main()
