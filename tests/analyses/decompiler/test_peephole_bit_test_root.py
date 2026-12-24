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
    BinaryOp,
    Call,
    Const,
    Convert,
    Load,
    StackBaseOffset,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, SideEffectStatement
from angr.analyses.decompiler.peephole_optimizations import BitTestOfRootVariable
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestBitTestOfRootVariable(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = BitTestOfRootVariable(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _v(self, varid, bits=32):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _not(self, e):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=e.bits)

    def _inline(self, e, defs):
        if isinstance(e, VirtualVariable):
            return self._inline(defs[e.varid], defs) if e.varid in defs else e
        if isinstance(e, BinaryOp):
            return BinaryOp(e.idx, e.op, [self._inline(o, defs) for o in e.operands], e.signed, bits=e.bits)
        if isinstance(e, UnaryOp):
            return UnaryOp(e.idx, e.op, self._inline(e.operand, defs), bits=e.bits)
        return e

    def _defs(self, stmts):
        blk = Block(0x10, 1, statements=[Assignment(self.m.next_atom(), dst, src) for dst, src in stmts])
        graph = networkx.DiGraph()
        graph.add_node(blk)
        return BlockDefs(blk.statements, all_defs=GraphVVarDefs(graph))

    def _test(self, word, k, op=BinaryOpKind.CmpEQ):
        return self._bin(op, self._bin(BinaryOpKind.And, word, self._c(1 << k)), self._c(0), bits=1)

    def test_masked_complement_copies(self):
        w, a, b = self._v(1), self._v(2), self._v(3)
        defs = {2: self._bin(BinaryOpKind.And, self._not(w), self._c(0xFFDFFDFD)), 3: a}
        bd = self._defs([(a, defs[2]), (b, defs[3])])
        for op, want in ((BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE), (BinaryOpKind.CmpNE, BinaryOpKind.CmpEQ)):
            expr = self._test(self._bin(BinaryOpKind.Or, a, b), 6, op)
            out = self.opt.optimize(expr, block_defs=bd)
            assert out is not None and out.op == want
            tested = out.operands[0]
            assert tested.operands[0].likes(w) and tested.operands[1].value == 64
            assert equivalent(self._inline(expr, defs), out)

    def test_shifted_copy(self):
        w, a = self._v(1), self._v(2)
        defs = {2: self._bin(BinaryOpKind.Shr, w, self._c(3, 8))}
        bd = self._defs([(a, defs[2])])
        expr = self._test(a, 2, BinaryOpKind.CmpNE)
        out = self.opt.optimize(expr, block_defs=bd)
        assert out is not None and out.op == BinaryOpKind.CmpNE and out.operands[0].operands[1].value == 32
        assert equivalent(self._inline(expr, defs), out)

    def test_left_alone(self):
        w, u, a, b = self._v(1), self._v(4), self._v(2), self._v(3)
        bd = self._defs(
            [
                (a, self._bin(BinaryOpKind.Or, w, u)),
                (b, self._bin(BinaryOpKind.Add, w, u)),
                (self._v(5), Load(self.m.next_atom(), w, 4, "Iend_LE")),
                (self._v(6), self._not(self._v(5))),
            ]
        )
        # the expression is already a test of the root variable
        assert self.opt.optimize(self._test(w, 6), block_defs=bd) is None
        assert self.opt.optimize(self._test(self._v(5), 6), block_defs=bd) is None
        # the bit depends on two variables
        assert self.opt.optimize(self._test(a, 6), block_defs=bd) is None
        # an intermediate value is not a root
        assert self.opt.optimize(self._test(self._not(b), 6), block_defs=bd) is None
        # a loaded value is a root
        out = self.opt.optimize(self._test(self._v(6), 6), block_defs=bd)
        assert out is not None and out.op == BinaryOpKind.CmpNE and out.operands[0].operands[0].likes(self._v(5))
        assert equivalent(self._test(self._not(self._v(5)), 6), out)
        # the optimization gets no definitions
        assert self.opt.optimize(self._test(a, 6)) is None

    def _block(self, stmts):
        blk = Block(0x10, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(blk)
        return blk, BlockDefs(blk.statements, all_defs=GraphVVarDefs(graph))

    def test_stack_slot_given_to_a_call(self):
        # in `s = Conv(1->32, p); w = load; t = s | w`, bit 1 of t is bit 1 of w only while s still holds 0 or 1
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)
        s = VirtualVariable(self.m.next_atom(), 9, 32, VirtualVariableCategory.STACK, oident=-0x10)
        w, t = self._v(1), self._v(2)
        call = Call(self.m.next_atom(), "f", args=[StackBaseOffset(self.m.next_atom(), 64, -0x10)])
        sdef = asg(s, Convert(self.m.next_atom(), 1, 32, False, self._v(3, 1)))
        wdef = asg(w, Load(self.m.next_atom(), self._c(0x3000, 64), 4, "Iend_LE"))
        tdef = asg(t, self._bin(BinaryOpKind.Or, s, w))
        escape = SideEffectStatement(self.m.next_atom(), call)

        blk, bd = self._block([sdef, wdef, tdef, escape])
        out = self.opt.optimize(self._test(t, 1, BinaryOpKind.CmpNE), block_defs=bd, block=blk, stmt_idx=4)
        assert out is not None and out.operands[0].operands[0].likes(w)
        blk, bd = self._block([sdef, wdef, escape, tdef])
        assert self.opt.optimize(self._test(t, 1, BinaryOpKind.CmpNE), block_defs=bd, block=blk, stmt_idx=4) is None

    def test_root_defined_twice(self):
        # in `w = load; v = ~w; w = load`, the w in the definition of v is not the w at the test
        w, v = self._v(1), self._v(2)
        ld = lambda a: Load(self.m.next_atom(), self._c(a, 64), 4, "Iend_LE")
        blk, bd = self._block(
            [Assignment(self.m.next_atom(), d, e) for d, e in ((w, ld(0x4000)), (v, self._not(w)), (w, ld(0x4008)))]
        )
        assert self.opt.optimize(self._test(v, 6), block_defs=bd, block=blk, stmt_idx=3) is None


if __name__ == "__main__":
    unittest.main()
