#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import unittest

import angr
from angr import ailment
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestBlockSimplifier(unittest.TestCase):
    """Block-local AIL simplifications."""

    def test_dead_exclusive_result_keeps_input_definitions(self):
        proj = angr.Project(os.path.join(test_location, "armel", "nuttx_cortexm_stripped"), auto_load_libs=False)
        # LDREX and STREX in inode_addref. Stop before the result is copied to its register to make it dead.
        for addr, helper in ((0x800C2FD, "__load_exclusive"), (0x800C303, "__store_exclusive")):
            with self.subTest(helper=helper):
                manager = ailment.Manager()
                block = ailment.IRSBConverter.convert(proj.factory.block(addr, num_inst=1).vex, manager)
                index = next(
                    i
                    for i, stmt in enumerate(block.statements)
                    if isinstance(stmt, ailment.Stmt.Assignment)
                    and isinstance(stmt.src, ailment.Expr.DirtyExpression)
                    and stmt.src.callee == helper
                )
                prefix = block.copy(statements=block.statements[: index + 1])
                simplifier = BlockSimplifier(proj, None, manager)
                result, changed = simplifier._eliminate_dead_assignments(prefix)
                self.assertTrue(changed)
                original = prefix.statements[-1]
                retained = result.statements[-1]
                assert isinstance(original, ailment.Stmt.Assignment)
                assert isinstance(retained, ailment.Stmt.DirtyStatement)
                self.assertEqual(retained.dirty, original.src)
                self.assertEqual(result.statements[:-1], prefix.statements[:-1])

    def test_a_long_stack_pointer_chain_reaches_a_fixed_point(self):
        proj = angr.Project(os.path.join(test_location, "i386", "deep_sp_chain"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions["caller100"]

        with self.assertNoLogs("angr.analyses.decompiler.block_simplifier", level="ERROR"):
            decompilation = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert decompilation.codegen is not None


if __name__ == "__main__":
    unittest.main()
