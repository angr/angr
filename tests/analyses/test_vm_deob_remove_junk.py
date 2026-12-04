#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import unittest
from types import SimpleNamespace
from unittest import mock

import archinfo
import pyvex

from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation

ARCH = archinfo.ArchAMD64()


class TestRemoveJunk(unittest.TestCase):
    def test_statements_without_uses_are_removed(self):
        # mov rax, rcx; add rax, rbx
        irsb = pyvex.lift(bytes.fromhex("4889c84801d8"), 0x1000, ARCH, opt_level=1)
        node = SimpleNamespace(is_simprocedure=False, irsb=irsb, block_id=None)
        cfg = mock.MagicMock()
        cfg.graph.nodes.return_value = [node]
        proj = mock.MagicMock()
        proj.arch = ARCH
        # no statement has a use in the data dependence graph
        proj.analyses.DDG.return_value._stmt_graph.out_edges.return_value = []

        analysis = VMDeobfuscation.__new__(VMDeobfuscation)
        analysis.new_model_graph = mock.MagicMock()
        analysis.remove_junk(cfg, proj, 0x1000, start_state=mock.MagicMock())

        proj.analyses.DDG.assert_called_once_with(cfg, 0x1000)
        assert node.irsb.statements
        assert all(isinstance(stmt, (pyvex.stmt.IMark, pyvex.stmt.AbiHint)) for stmt in node.irsb.statements)


if __name__ == "__main__":
    unittest.main()
