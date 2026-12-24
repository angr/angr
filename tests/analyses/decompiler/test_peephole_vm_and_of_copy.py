#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import archinfo
import networkx

import angr
from angr.ailment import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Extract,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.peephole_optimizations import AndOfCopy
from angr.utils.ail import BlockDefs, GraphVVarDefs


class TestAndOfCopy(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = AndOfCopy(self.proj, self.proj.kb, self.m)

    def _v(self, varid, bits, offset=72):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=offset)

    def _low_byte(self, varid):
        zero = Const(self.m.next_atom(), 0, 64)
        return Extract(self.m.next_atom(), 8, self._v(varid, 64), zero, archinfo.Endness.LE)

    def _defs(self, *stmts):
        b0 = Block(0x1000, 1, statements=list(stmts))
        b1 = Block(0x2000, 1, statements=[])
        graph = networkx.DiGraph()
        graph.add_edge(b0, b1)
        return b1, BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))

    def test_low_byte_and_its_copy(self):
        # `dl = (uint8_t)rdi; test dil, dl` tests the low byte of rdi
        block, defs = self._defs(Assignment(self.m.next_atom(), self._v(2, 8, offset=32), self._low_byte(1)))
        for swap in (False, True):
            operands = [self._low_byte(1), self._v(2, 8, offset=32)]
            if swap:
                operands.reverse()
            expr = BinaryOp(self.m.next_atom(), BinaryOpKind.And, operands, False, bits=8)
            out = self.opt.optimize(expr, block_defs=defs, block=block, stmt_idx=0)
            assert out is not None and out.likes(self._low_byte(1))

    def test_copy_of_another_value(self):
        block, defs = self._defs(Assignment(self.m.next_atom(), self._v(2, 8, offset=32), self._low_byte(3)))
        operands = [self._low_byte(1), self._v(2, 8, offset=32)]
        expr = BinaryOp(self.m.next_atom(), BinaryOpKind.And, operands, False, bits=8)
        assert self.opt.optimize(expr, block_defs=defs, block=block, stmt_idx=0) is None
        # we claim nothing without definitions
        assert self.opt.optimize(expr) is None


if __name__ == "__main__":
    unittest.main()
