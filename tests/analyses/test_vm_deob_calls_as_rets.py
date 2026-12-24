#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import inspect
import unittest
from types import SimpleNamespace

from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation


class TestCallsAsRetsDefault(unittest.TestCase):
    def test_default_calls_as_rets_is_not_shared_between_calls(self):
        analysis = VMDeobfuscation.__new__(VMDeobfuscation)
        node = SimpleNamespace(block_id=1)
        embedded = {1: object()}

        _, first = analysis.create_new_node_with_block_id_addr(node, None, None, embedded, set())
        first[0x1000] = "Ijk_Ret"
        _, second = analysis.create_new_node_with_block_id_addr(node, None, None, embedded, set())

        assert second == {}
        assert second is not first

    def test_try_decompilation_does_not_have_a_mutable_default(self):
        default = inspect.signature(VMDeobfuscation.try_decompilation).parameters["calls_as_rets"].default
        assert default is None


if __name__ == "__main__":
    unittest.main()
