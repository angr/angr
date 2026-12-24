#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr.ailment import Block
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Const,
    Convert,
    Load,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.peephole_optimizations import ITEConstArms, ScaledBitTest
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestScaledBitTest(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = ScaledBitTest(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _neg(self, a):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, a, bits=a.bits)

    def _v(self, varid, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _test(self, e, bit, op=BinaryOpKind.CmpEQ):
        return self._bin(op, self._bin(BinaryOpKind.And, self._c(1 << bit, e.bits), e), self._c(0, e.bits), bits=1)

    def _inline(self, e, defs):
        if isinstance(e, VirtualVariable):
            return defs.get(e.varid, e)
        if isinstance(e, BinaryOp):
            return BinaryOp(e.idx, e.op, [self._inline(o, defs) for o in e.operands], e.signed, bits=e.bits)
        if isinstance(e, UnaryOp):
            return UnaryOp(e.idx, e.op, self._inline(e.operand, defs), bits=e.bits)
        return e

    def _graph(self, stmts):
        blk = Block(0x10, 1, statements=[Assignment(self.m.next_atom(), dst, src) for dst, src in stmts])
        graph = networkx.DiGraph()
        graph.add_node(blk)
        return blk, GraphVVarDefs(graph)

    def _base_bit(self, out):
        # return the base, the bit and the polarity of a canonical test
        assert out.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE) and out.operands[1].value_int == 0
        base, mask = out.operands[0].operands
        return base, mask.value_int.bit_length() - 1, out.op

    def test_every_peel_step(self):
        x = self._v(1, 8)
        # We test every bit of every 8-bit shape in both polarities. The solver checks all 256 values of x.
        shapes = [
            ("neg", lambda: self._neg(x)),
            ("mul", lambda: self._bin(BinaryOpKind.Mul, x, self._c(8, 8))),
            ("mul commuted", lambda: self._bin(BinaryOpKind.Mul, self._c(4, 8), x)),
            ("shl", lambda: self._bin(BinaryOpKind.Shl, x, self._c(3, 8))),
            ("shr", lambda: self._bin(BinaryOpKind.Shr, x, self._c(2, 8))),
            ("and", lambda: self._bin(BinaryOpKind.And, x, self._c(0xA5, 8))),
            ("or", lambda: self._bin(BinaryOpKind.Or, self._c(0xA5, 8), x)),
            ("xor", lambda: self._bin(BinaryOpKind.Xor, x, self._c(0xA5, 8))),
            (
                "nested",
                lambda: self._neg(
                    self._bin(BinaryOpKind.Mul, self._neg(self._bin(BinaryOpKind.Shr, x, self._c(1, 8))), self._c(8, 8))
                ),
            ),
        ]
        fired = set()
        for name, build in shapes:
            for bit in range(8):
                for op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
                    expr = self._test(build(), bit, op)
                    out = self.opt.optimize(expr)
                    if out is None:
                        continue
                    fired.add(name)
                    # the nested shape stops early at a bit that the scale cleared
                    assert self._base_bit(out)[0].likes(x) or name == "nested", (name, bit)
                    assert equivalent(expr, out), (name, bit, op)
        assert fired == {name for name, _ in shapes}
        # We leave alone a bit that the shift moved out, a bit that the mask fixed, and a scale that is not a power
        # of two.
        assert self.opt.optimize(self._test(self._bin(BinaryOpKind.Mul, x, self._c(8, 8)), 1)) is None
        assert self.opt.optimize(self._test(self._bin(BinaryOpKind.Shr, x, self._c(2, 8)), 7)) is None
        assert self.opt.optimize(self._test(self._bin(BinaryOpKind.And, x, self._c(0xA5, 8)), 1)) is None
        assert self.opt.optimize(self._test(self._bin(BinaryOpKind.Or, x, self._c(0xA5, 8)), 0)) is None
        assert self.opt.optimize(self._test(self._bin(BinaryOpKind.Mul, x, self._c(6, 8)), 1)) is None
        assert self.opt.optimize(self._test(x, 3)) is None

    def test_conversions(self):
        x = self._v(1, 8)
        for conv, bit in (
            (Convert(self.m.next_atom(), 8, 32, False, self._neg(x)), 5),
            (Convert(self.m.next_atom(), 8, 32, True, x), 7),
            (self._neg(Convert(self.m.next_atom(), 8, 32, False, x)), 2),
        ):
            expr = self._test(conv, bit)
            out = self.opt.optimize(expr)
            assert out is not None and self._base_bit(out)[0].likes(x)
            assert equivalent(expr, out)
        # an extension bit is not a bit of the operand
        assert self.opt.optimize(self._test(Convert(self.m.next_atom(), 8, 32, True, x), 8)) is None
        y = self._v(2, 32)
        expr = self._test(Convert(self.m.next_atom(), 32, 8, False, self._bin(BinaryOpKind.Shr, y, self._c(20, 8))), 3)
        out = self.opt.optimize(expr)
        assert self._base_bit(out)[0].likes(y) and self._base_bit(out)[1] == 23
        assert equivalent(expr, out)

    def test_scaled_complemented_copy_in_a_variable(self):
        # `v = s * 8;  w = ~v;  c1 = (v & 8) != 0;  c2 = (8 & ~w) == 0`
        # c1 and c2 are the same test.
        a, v, w = self._v(1), self._v(3), self._v(4)
        s = self._bin(
            BinaryOpKind.Add,
            self._bin(BinaryOpKind.Shr, a, self._c(7, 8)),
            self._bin(BinaryOpKind.Shr, a, self._c(11, 8)),
        )
        _, defs = self._graph([(v, self._bin(BinaryOpKind.Mul, s, self._c(8))), (w, self._neg(v))])
        bd = BlockDefs((), all_defs=defs)
        c1 = self._bin(BinaryOpKind.CmpEQ, self._bin(BinaryOpKind.And, v, self._c(8)), self._c(0), bits=1)
        c2 = self._test(self._neg(w), 3)
        out = self.opt.optimize(c2, block_defs=bd)
        assert out is not None and out.op == BinaryOpKind.CmpEQ
        # the base is v, and the computed s stays behind v
        base, bit, _ = self._base_bit(out)
        assert bit == 3 and base.likes(v)
        assert equivalent(self._inline(c2, {4: self._neg(v)}), out)
        assert self.opt.optimize(c1, block_defs=bd) is None
        # the two selects now fold
        ite = ITEConstArms(self.proj, self.proj.kb, self.m)
        sel = lambda c, t, f: ITE(self.m.next_atom(), c, self._c(t, 8), self._c(f, 8))
        folded = ite.optimize(self._bin(BinaryOpKind.Xor, sel(c1, 180, 131), sel(out, 81, 209)), block_defs=bd)
        assert isinstance(folded, ITE) and (folded.iftrue.value_int, folded.iffalse.value_int) == (180 ^ 81, 131 ^ 209)
        # a copy of a copy is followed to the first variable
        x = self._v(5)
        _, defs = self._graph([(v, self._bin(BinaryOpKind.Shl, x, self._c(3, 8))), (w, self._neg(v))])
        out = self.opt.optimize(c2, block_defs=BlockDefs((), all_defs=defs))
        assert self._base_bit(out)[0].likes(x) and self._base_bit(out)[1] == 0
        # without the definition the variable is the base
        out = self.opt.optimize(c2)
        assert self._base_bit(out)[0].likes(w) and self._base_bit(out)[1] == 3

    def test_definitions_that_are_not_followed(self):
        a, v, w = self._v(1), self._v(3), self._v(4)
        f = VirtualVariable(self.m.next_atom(), 7, 64, VirtualVariableCategory.STACK, oident=-840)
        blk, defs = self._graph(
            [
                (f, a),
                (v, self._bin(BinaryOpKind.Mul, f, self._c(8))),
                (w, self._bin(BinaryOpKind.Add, a, self._c(8))),
            ]
        )
        bd = BlockDefs((), all_defs=defs)
        # a sum is not a scaled copy
        assert self.opt.optimize(self._test(w, 3), block_defs=bd) is None
        # The base is a stack variable. We follow it only where its slot is known not to be written in between.
        expr = self._test(v, 3)
        assert self.opt.optimize(expr, block_defs=bd) is None
        blk.statements.append(Assignment(self.m.next_atom(), self._v(9, 1), expr))
        out = self.opt.optimize(expr, block_defs=bd, block=blk, stmt_idx=3)
        assert out is not None and self._base_bit(out)[0].likes(f) and self._base_bit(out)[1] == 0
        # a definition that reads memory is not in the definitions at all
        m = self._v(5)
        _, defs = self._graph([(m, self._bin(BinaryOpKind.Mul, Load(self.m.next_atom(), a, 8, "Iend_LE"), self._c(8)))])
        assert self.opt.optimize(self._test(m, 3), block_defs=BlockDefs((), all_defs=defs)) is None


if __name__ == "__main__":
    unittest.main()
