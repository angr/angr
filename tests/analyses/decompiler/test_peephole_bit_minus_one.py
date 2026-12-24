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
    Call,
    Const,
    Convert,
    StackBaseOffset,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, SideEffectStatement
from angr.analyses.decompiler.peephole_optimizations import BitMinusOneToITE, ITEConstArms, ScaledBitTest
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestBitMinusOneToITE(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = BitMinusOneToITE(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _neg(self, a):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, a, bits=a.bits)

    def _v(self, varid, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _bit64(self):
        # (0x800 & ~x) >> 11
        return self._bin(
            BinaryOpKind.Shr,
            self._bin(BinaryOpKind.And, self._c(0x800), self._neg(self._v(0))),
            self._c(11, 8),
            bits=64,
        )

    def _bit32(self):
        # 1 & Conv(64->32, ~x >> 11)
        sh = self._bin(BinaryOpKind.Shr, self._neg(self._v(0)), self._c(11, 8), bits=64)
        return self._bin(BinaryOpKind.And, self._c(1, 32), Convert(self.m.next_atom(), 64, 32, False, sh))

    def test_mask_of_extracted_bit(self):
        for b, bits in ((self._bit64(), 64), (self._bit32(), 32)):
            for operands in ((self._c((1 << bits) - 1, bits), b), (b, self._c((1 << bits) - 1, bits))):
                e = self._bin(BinaryOpKind.Add, *operands)
                out = self.opt.optimize(e)
                assert isinstance(out, ITE)
                assert isinstance(out.iftrue, Const) and out.iftrue.value == 0
                assert isinstance(out.iffalse, Const) and out.iffalse.value == (1 << bits) - 1
                assert equivalent(e, out)

    def test_stack_slot_given_to_a_call(self):
        # in `s = Conv(1->32, p); f(&s); s + ~0`, the callee may have stored anything in s
        s = VirtualVariable(self.m.next_atom(), 9, 32, VirtualVariableCategory.STACK, oident=-0x10)
        call = Call(self.m.next_atom(), "f", args=[StackBaseOffset(self.m.next_atom(), 64, -0x10)])
        stmts = [
            Assignment(self.m.next_atom(), s, Convert(self.m.next_atom(), 1, 32, False, self._v(1, 1))),
            SideEffectStatement(self.m.next_atom(), call),
        ]
        blk = Block(0x10, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(blk)
        bd = BlockDefs(stmts, all_defs=GraphVVarDefs(graph))
        e = self._bin(BinaryOpKind.Add, s, self._c(0xFFFFFFFF, 32))
        assert isinstance(self.opt.optimize(e, block_defs=bd, block=blk, stmt_idx=1), ITE)
        assert self.opt.optimize(e, block_defs=bd, block=blk, stmt_idx=2) is None

    def test_not_a_single_bit(self):
        x = self._v(0)
        # these are two unknown bits, an unknown bit that is not the lowest, and a constant that is not all ones
        assert (
            self.opt.optimize(
                self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.And, x, self._c(3)), self._c((1 << 64) - 1))
            )
            is None
        )
        assert (
            self.opt.optimize(
                self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.And, x, self._c(2)), self._c((1 << 64) - 1))
            )
            is None
        )
        assert (
            self.opt.optimize(
                self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.And, x, self._c(1)), self._c((1 << 64) - 2))
            )
            is None
        )
        assert self.opt.optimize(self._bin(BinaryOpKind.Add, x, self._c((1 << 64) - 1))) is None

    def test_select_idiom_folds(self):
        # (m & K1) | (~m & K2) with m = bit - 1  ==>  (x & 0x800) != 0 ? K1 : K2
        k1, k2 = 0x1234, 0x77
        e_m = self._bin(BinaryOpKind.Add, self._c((1 << 64) - 1), self._bit64())
        e = self._bin(
            BinaryOpKind.Or,
            self._bin(BinaryOpKind.And, e_m, self._c(k1)),
            self._bin(BinaryOpKind.And, self._neg(e_m), self._c(k2)),
        )

        m = self.opt.optimize(e_m)
        ite = ITEConstArms(self.proj, self.proj.kb, self.m)
        sbt = ScaledBitTest(self.proj, self.proj.kb, self.m)
        cond = sbt.optimize(m.cond)
        assert cond is not None
        m = ITE(m.idx, cond, m.iftrue, m.iffalse)
        lhs = ite.optimize(self._bin(BinaryOpKind.And, m, self._c(k1)))
        rhs = ite.optimize(self._bin(BinaryOpKind.And, ite.optimize(self._neg(m)), self._c(k2)))
        assert isinstance(lhs, ITE) and isinstance(rhs, ITE)
        out = ite.optimize(self._bin(BinaryOpKind.Or, lhs, rhs))
        assert isinstance(out, ITE)
        assert {out.iftrue.value, out.iffalse.value} == {k1, k2}
        assert isinstance(out.cond, BinaryOp) and out.cond.op in {BinaryOpKind.CmpNE, BinaryOpKind.CmpEQ}
        assert equivalent(e, out)


if __name__ == "__main__":
    unittest.main()
