#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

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
from angr.analyses.decompiler.peephole_optimizations import ITEConstArms
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestITEConstArmsThroughDefs(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = ITEConstArms(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _v(self, varid, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _s(self, varid, off, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.STACK, oident=off)

    def _ite(self, cond, a, b, bits=8):
        return ITE(self.m.next_atom(), cond, self._c(a, bits), self._c(b, bits))

    def _bit0(self, e):
        return self._bin("CmpNE", self._bin("And", e, self._c(1)), self._c(0), bits=1)

    def _inline(self, e, defs):
        # Return e with each variable replaced by its expression in defs, which maps a varid to an expression.
        if isinstance(e, VirtualVariable):
            return defs.get(e.varid, e)
        if isinstance(e, BinaryOp):
            return BinaryOp(e.idx, e.op, [self._inline(o, defs) for o in e.operands], e.signed, bits=e.bits)
        if isinstance(e, ITE):
            return ITE(e.idx, self._inline(e.cond, defs), e.iftrue, e.iffalse)
        return e

    def _graph(self, stmts):
        blk = Block(0x10, 1, statements=[Assignment(self.m.next_atom(), dst, src) for dst, src in stmts])
        graph = networkx.DiGraph()
        graph.add_node(blk)
        return blk, GraphVVarDefs(graph)

    def test_conditions_equal_through_a_definition(self):
        x, y, v = self._v(1), self._v(2), self._v(3)
        s = self._bin("Add", self._bin("Shr", x, self._c(7, 8)), y)
        _, defs = self._graph([(v, s)])
        bd = BlockDefs((), all_defs=defs)
        # One condition names the variable. The other condition is the definition with commuted operands.
        s2 = self._bin("Add", y, self._bin("Shr", x, self._c(7, 8)))
        for op in ("Xor", "Add", "Sub", "And", "Or"):
            expr = self._bin(op, self._ite(self._bit0(v), 180, 131), self._ite(self._bit0(s2), 81, 209))
            out = self.opt.optimize(expr, block_defs=bd)
            assert isinstance(out, ITE) and isinstance(out.iftrue, Const) and isinstance(out.iffalse, Const), op
            assert equivalent(self._inline(expr, {3: s}), self._inline(out, {3: s})), op
        # nothing folds without the definitions or for another variable
        expr = self._bin("Xor", self._ite(self._bit0(v), 180, 131), self._ite(self._bit0(s2), 81, 209))
        assert self.opt.optimize(expr) is None
        expr = self._bin("Xor", self._ite(self._bit0(self._v(4)), 180, 131), self._ite(self._bit0(s2), 81, 209))
        assert self.opt.optimize(expr, block_defs=bd) is None

    def test_variable_defined_as_a_select(self):
        x, w = self._v(1), self._v(5, 8)
        cond = self._bit0(x)
        sel = self._ite(cond, 124, 144)
        blk, defs = self._graph([(w, sel)])
        bd = BlockDefs(blk.statements, all_defs=defs)
        for build in (
            lambda o: self._bin("Xor", o, self._c(181, 8)),
            lambda o: self._bin("Sub", self._c(78, 8), o),
            lambda o: self._bin("Xor", o, self._ite(self._bit0(x), 3, 9)),
            lambda o: UnaryOp(self.m.next_atom(), "Neg", o, bits=8),
            lambda o: UnaryOp(self.m.next_atom(), "BitwiseNeg", o, bits=8),
            lambda o: Convert(self.m.next_atom(), 8, 64, False, o),
            lambda o: Convert(self.m.next_atom(), 8, 64, True, o),
        ):
            out = self.opt.optimize(build(w), block_defs=bd)
            assert isinstance(out, ITE) and out.cond.likes(cond)
            assert equivalent(build(sel), out)
        # a variable that is not a select is left alone
        assert self.opt.optimize(self._bin("Xor", x, self._c(181)), block_defs=bd) is None
        # a select defined in another block is not copied
        assert self.opt.optimize(self._bin("Xor", w, self._c(181, 8)), block_defs=BlockDefs((), all_defs=defs)) is None

    def test_definition_in_the_block_being_rewritten(self):
        x, w, u = self._v(1), self._v(5, 8), self._v(6, 8)
        sel = self._ite(self._bit0(x), 124, 144)
        other = self._bin("Xor", Convert(self.m.next_atom(), 64, 8, False, x), self._c(3, 8))
        bd = BlockDefs([Assignment(self.m.next_atom(), w, sel), Assignment(self.m.next_atom(), u, other)])
        expr = self._bin("Xor", w, self._c(181, 8))
        out = self.opt.optimize(expr, block_defs=bd)
        assert isinstance(out, ITE)
        assert equivalent(self._bin("Xor", sel, self._c(181, 8)), out)
        # a definition of this block is not a select yet, so we ask to run again
        self.opt.fixpoint_reached = True
        assert self.opt.optimize(self._bin("Xor", u, self._c(181, 8)), block_defs=bd) is None
        assert self.opt.fixpoint_reached is False

    def test_variable_defined_twice_is_not_followed(self):
        # `x = z; v = (x >> 7) + y; x = y`
        # The x of the definition is not the x at the use.
        x, y, v = self._v(1), self._v(2), self._v(3)
        s = self._bin("Add", self._bin("Shr", x, self._c(7, 8)), y)
        _, defs = self._graph([(x, self._v(4)), (v, s), (x, y)])
        expr = self._bin("Xor", self._ite(self._bit0(v), 180, 131), self._ite(self._bit0(s), 81, 209))
        assert self.opt.optimize(expr, block_defs=BlockDefs((), all_defs=defs)) is None

    def test_condition_that_reads_memory_stays_in_place(self):
        x, w = self._v(1), self._v(5, 8)
        cond = self._bit0(Load(self.m.next_atom(), x, 8, "Iend_LE"))
        bd = BlockDefs([Assignment(self.m.next_atom(), w, self._ite(cond, 124, 144))])
        assert self.opt.optimize(self._bin("Xor", w, self._c(181, 8)), block_defs=bd) is None

    def test_stack_variable_needs_a_known_read_location(self):
        f, w = self._s(7, -840), self._v(5, 8)
        sel = self._ite(self._bit0(f), 124, 144)
        blk, defs = self._graph([(f, self._v(1)), (w, sel)])
        blk.statements.append(Assignment(self.m.next_atom(), self._v(8, 8), self._bin("Xor", w, self._c(181, 8))))
        bd = BlockDefs(blk.statements, all_defs=defs)
        expr = blk.statements[2].src
        # the slot may be written without SSA seeing the write when the read location is unknown
        assert self.opt.optimize(expr, block_defs=bd) is None
        out = self.opt.optimize(expr, block_defs=bd, block=blk, stmt_idx=2)
        assert isinstance(out, ITE)
        assert equivalent(self._bin("Xor", sel, self._c(181, 8)), out)


if __name__ == "__main__":
    unittest.main()
