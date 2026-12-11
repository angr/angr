#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr.ailment import Manager
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    Const,
    Convert,
    Extract,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.analyses.decompiler.peephole_optimizations import AffineVVarCancel, XorAllOnes
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestComplementSums(unittest.TestCase):
    def setUp(self):
        self.m = Manager()
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.opt = AffineVVarCancel(self.proj, self.proj.kb, self.m)
        graph = networkx.DiGraph()
        graph.add_node(Block(0x10, 1, statements=[]))
        self.defs = BlockDefs([], all_defs=GraphVVarDefs(graph))

    def v(self, varid, bits=8):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def c(self, value, bits=8):
        return Const(self.m.next_atom(), value & ((1 << bits) - 1), bits)

    def op(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def neg(self, a, op=UnaryOpKind.BitwiseNeg):
        return UnaryOp(self.m.next_atom(), op, a, bits=a.bits)

    def low(self, varid):
        return Extract(self.m.next_atom(), 8, self.v(varid, 64), Const(self.m.next_atom(), 0, 64), "Iend_LE")

    def run_opt(self, expr):
        return self.opt.optimize(expr, block_defs=self.defs)

    def test_subtraction_spelled_with_xor(self):
        # `E + ((E + 21) ^ 0xff) + 1 == -21` where E is the low byte of a variable
        expr = self.op(
            BinaryOpKind.Add,
            self.op(
                BinaryOpKind.Add,
                self.low(1),
                self.op(BinaryOpKind.Xor, self.op(BinaryOpKind.Add, self.low(1), self.c(21)), self.c(0xFF)),
            ),
            self.c(1),
        )
        out = self.run_opt(expr)
        assert isinstance(out, Const) and out.value == (-21) & 0xFF
        assert equivalent(expr, out)

    def test_every_complement_spelling(self):
        x, y = self.v(1), self.v(2)
        spellings = [
            lambda e: self.neg(e),
            lambda e: self.op(BinaryOpKind.Xor, e, self.c(0xFF)),
            lambda e: self.op(BinaryOpKind.Xor, self.c(0xFF), e),
            lambda e: self.neg(e, UnaryOpKind.Neg),
        ]
        for spell in spellings:
            for k in (0, 1, 89, 200):
                for outer in (BinaryOpKind.Add, BinaryOpKind.Sub):
                    # In `y + (x op' ~(x - k))`, x cancels and y stays.
                    expr = self.op(
                        BinaryOpKind.Add, y, self.op(outer, x, spell(self.op(BinaryOpKind.Sub, x, self.c(k))))
                    )
                    out = self.run_opt(expr)
                    if outer == BinaryOpKind.Sub:
                        # `x - (c - x)` keeps 2x, so nothing cancels
                        assert out is None
                        continue
                    assert out is not None and "vvar_1" not in str(out), str(out)
                    assert equivalent(expr, out)

    def test_nested_complements(self):
        # `X + ((X - 89) ^ 0xff)` where X is `E + ~(E + 21) + 1`
        def x():
            return self.op(
                BinaryOpKind.Add,
                self.op(
                    BinaryOpKind.Add,
                    self.low(1),
                    self.op(BinaryOpKind.Xor, self.op(BinaryOpKind.Add, self.low(1), self.c(21)), self.c(0xFF)),
                ),
                self.c(1),
            )

        expr = self.op(
            BinaryOpKind.Add, x(), self.op(BinaryOpKind.Xor, self.op(BinaryOpKind.Sub, x(), self.c(89)), self.c(0xFF))
        )
        out = self.run_opt(expr)
        assert isinstance(out, Const) and out.value == 88
        assert equivalent(expr, out)

    def test_left_alone(self):
        x, y = self.v(1), self.v(2)
        # nothing cancels, so a complement stays a complement
        assert self.run_opt(self.op(BinaryOpKind.Add, self.op(BinaryOpKind.Add, x, self.neg(y)), self.c(1))) is None
        assert self.run_opt(self.op(BinaryOpKind.Add, x, self.neg(self.op(BinaryOpKind.Or, y, self.c(5))))) is None
        # a partial mask is not a complement
        assert self.run_opt(self.op(BinaryOpKind.Add, x, self.op(BinaryOpKind.Xor, x, self.c(0x7F)))) is None
        # the complement is at another width
        wide = self.neg(Convert(self.m.next_atom(), 8, 16, False, x))
        narrow = Convert(self.m.next_atom(), 16, 8, False, wide)
        assert self.run_opt(self.op(BinaryOpKind.Add, x, narrow)) is None

    def test_xor_allones(self):
        opt = XorAllOnes(self.proj, self.proj.kb, self.m)
        for bits in (8, 16, 32, 64):
            x = self.v(1, bits)
            full = (1 << bits) - 1
            for expr in (
                self.op(BinaryOpKind.Xor, x, self.c(full, bits)),
                self.op(BinaryOpKind.Xor, self.c(full, bits), x),
            ):
                out = opt.optimize(expr)
                assert isinstance(out, UnaryOp) and out.op == UnaryOpKind.BitwiseNeg and out.operand.likes(x)
                assert equivalent(expr, out)
            assert opt.optimize(self.op(BinaryOpKind.Xor, x, self.c(full >> 1, bits))) is None
            assert opt.optimize(self.op(BinaryOpKind.Or, x, self.c(full, bits))) is None
        assert opt.optimize(self.op(BinaryOpKind.Xor, self.c(3, 8), self.c(0xFF, 8))) is None


if __name__ == "__main__":
    unittest.main()
