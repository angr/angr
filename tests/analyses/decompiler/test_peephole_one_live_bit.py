#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr.ailment import Block
from angr.ailment.expression import BinaryOp, Const, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.peephole_optimizations import OneLiveBitZeroTest
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestOneLiveBitZeroTest(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = OneLiveBitZeroTest(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _v(self, varid, bits=32):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _not(self, e):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=e.bits)

    def _block(self, stmts):
        blk = Block(0x10, 1, statements=[Assignment(self.m.next_atom(), dst, src) for dst, src in stmts])
        graph = networkx.DiGraph()
        graph.add_node(blk)
        return blk, BlockDefs(blk.statements, all_defs=GraphVVarDefs(graph))

    def test_complement_of_a_one_flag_word(self):
        # With `v = 0xffffff7f | ~w`, ~v is bit 7 of w and nothing else.
        w, v = self._v(1), self._v(2)
        vdef = self._bin(BinaryOpKind.Or, self._c(0xFFFFFF7F), self._not(w))
        blk, bd = self._block([(v, vdef)])
        for op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
            expr = self._bin(op, self._not(v), self._c(0), bits=1)
            out = self.opt.optimize(expr, block_defs=bd, block=blk, stmt_idx=1)
            assert out is not None and out.op == op
            tested = out.operands[0]
            assert (
                tested.op == BinaryOpKind.And
                and tested.operands[0].likes(self._not(v))
                and tested.operands[1].value == 0x80
            )
            inlined = self._bin(op, self._not(vdef), self._c(0), bits=1)
            want = self._bin(op, self._bin(BinaryOpKind.And, self._not(vdef), self._c(0x80)), self._c(0), bits=1)
            assert equivalent(inlined, want)

    def test_left_alone(self):
        w, v, u = self._v(1), self._v(2), self._v(3)
        blk, bd = self._block(
            [
                (v, self._bin(BinaryOpKind.Or, self._c(0xFFFFFF3F), self._not(w))),
                (u, self._bin(BinaryOpKind.Or, self._c(0xFFFFFF7F), w)),
            ]
        )
        test = lambda e: self._bin(BinaryOpKind.CmpEQ, e, self._c(0), bits=1)
        # the word has two live bits
        assert self.opt.optimize(test(self._not(v)), block_defs=bd, block=blk, stmt_idx=2) is None
        # the test reads the word itself
        assert self.opt.optimize(test(u), block_defs=bd, block=blk, stmt_idx=2) is None
        # the optimization gets no definitions
        assert self.opt.optimize(test(self._not(u))) is None
        assert self.opt.optimize(test(self._not(u)), block_defs=bd, block=blk, stmt_idx=2) is not None


if __name__ == "__main__":
    unittest.main()
