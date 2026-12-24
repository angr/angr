#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import random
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
    Load,
    StackBaseOffset,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, SideEffectStatement
from angr.analyses.decompiler.peephole_optimizations import ITEConstArms
from angr.analyses.decompiler.peephole_optimizations.vm_bool_select import _f_chain, _f_not, _f_same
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
        return self._bin(BinaryOpKind.CmpNE, self._bin(BinaryOpKind.And, e, self._c(1)), self._c(0), bits=1)

    def _inline(self, e, defs):
        # Return e with each variable replaced by its expression in defs, which maps a varid to an expression.
        if isinstance(e, VirtualVariable):
            return defs.get(e.varid, e)
        if isinstance(e, BinaryOp):
            return BinaryOp(e.idx, e.op, [self._inline(o, defs) for o in e.operands], e.signed, bits=e.bits)
        if isinstance(e, UnaryOp):
            return UnaryOp(e.idx, e.op, self._inline(e.operand, defs), bits=e.bits)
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
        s = self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.Shr, x, self._c(7, 8)), y)
        _, defs = self._graph([(v, s)])
        bd = BlockDefs((), all_defs=defs)
        # One condition names the variable. The other condition is the definition with commuted operands.
        s2 = self._bin(BinaryOpKind.Add, y, self._bin(BinaryOpKind.Shr, x, self._c(7, 8)))
        for op in (BinaryOpKind.Xor, BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.And, BinaryOpKind.Or):
            expr = self._bin(op, self._ite(self._bit0(v), 180, 131), self._ite(self._bit0(s2), 81, 209))
            out = self.opt.optimize(expr, block_defs=bd)
            assert isinstance(out, ITE) and isinstance(out.iftrue, Const) and isinstance(out.iffalse, Const), op
            assert equivalent(self._inline(expr, {3: s}), self._inline(out, {3: s})), op
        # nothing folds without the definitions or for another variable
        expr = self._bin(BinaryOpKind.Xor, self._ite(self._bit0(v), 180, 131), self._ite(self._bit0(s2), 81, 209))
        assert self.opt.optimize(expr) is None
        expr = self._bin(
            BinaryOpKind.Xor, self._ite(self._bit0(self._v(4)), 180, 131), self._ite(self._bit0(s2), 81, 209)
        )
        assert self.opt.optimize(expr, block_defs=bd) is None

    def test_conditions_testing_the_same_bit_formula(self):
        # We compare bit 6 of ~w, where `w = ~((x | C) ^ (y | C))` and C is clear at bit 6, with bit 6 of `x ^ y`
        # under a doubled mask.
        bits = 8
        x, y, f, w = (self._v(i, bits) for i in (1, 2, 3, 4))
        c = lambda v: self._c(v, bits)
        neg = lambda e: UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=bits)
        test = lambda e: self._bin(BinaryOpKind.CmpNE, e, c(0), bits=1)
        wdef = neg(
            self._bin(BinaryOpKind.Xor, self._bin(BinaryOpKind.Or, x, c(0x82)), self._bin(BinaryOpKind.Or, y, c(0x82)))
        )
        _, defs = self._graph([(w, wdef)])
        bd = BlockDefs((), all_defs=defs)
        c1 = test(
            self._bin(
                BinaryOpKind.And, self._bin(BinaryOpKind.And, neg(f), self._bin(BinaryOpKind.And, c(64), neg(w))), c(64)
            )
        )
        c2 = test(
            self._bin(
                BinaryOpKind.And,
                self._bin(
                    BinaryOpKind.And, neg(f), self._bin(BinaryOpKind.And, self._bin(BinaryOpKind.Xor, y, x), c(64))
                ),
                c(64),
            )
        )
        for op in (BinaryOpKind.Or, BinaryOpKind.And, BinaryOpKind.Add, BinaryOpKind.Xor):
            expr = self._bin(op, self._ite(c1, 0, 0x5F, bits), self._ite(c2, 0, 0x5F, bits))
            out = self.opt.optimize(expr, block_defs=bd)
            assert isinstance(out, ITE) and isinstance(out.iftrue, Const) and isinstance(out.iffalse, Const), op
            assert equivalent(self._inline(expr, {4: wdef}), self._inline(out, {4: wdef})), op
        # the exclusive or is written with And and Or, behind two more definitions
        p, q = self._v(5, bits), self._v(6, bits)
        pdef, qdef = self._bin(BinaryOpKind.And, neg(x), c(0x7D)), self._bin(BinaryOpKind.And, neg(y), c(0x7D))
        _, defs2 = self._graph([(p, pdef), (q, qdef)])
        bd2 = BlockDefs((), all_defs=defs2)
        inner = self._bin(
            BinaryOpKind.And,
            self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Or, x, c(0x82)), y),
            self._bin(BinaryOpKind.Or, q, p),
        )
        c3 = test(
            self._bin(
                BinaryOpKind.And, self._bin(BinaryOpKind.And, neg(f), self._bin(BinaryOpKind.And, c(64), inner)), c(64)
            )
        )
        for a, b in ((c3, c2), (c2, c3)):
            expr = self._bin(BinaryOpKind.And, self._ite(a, 0, 0x5F, bits), self._ite(b, 0, 0x5F, bits))
            out = self.opt.optimize(expr, block_defs=bd2)
            assert isinstance(out, ITE) and isinstance(out.iftrue, Const)
            sub = {5: pdef, 6: qdef}
            assert equivalent(self._inline(expr, sub), self._inline(out, sub))
        # `(x | y) & (~x | y)` is not `x ^ y`
        _, defs3 = self._graph([(p, pdef), (q, self._bin(BinaryOpKind.And, y, c(0x7D)))])
        expr = self._bin(BinaryOpKind.And, self._ite(c3, 0, 0x5F, bits), self._ite(c2, 0, 0x5F, bits))
        assert self.opt.optimize(expr, block_defs=BlockDefs((), all_defs=defs3)) is None
        # another bit of w, the complement of the formula, or a constant set at the tested bit is another condition
        expr = self._bin(BinaryOpKind.Or, self._ite(c1, 0, 0x5F, bits), self._ite(c2, 0, 0x5F, bits))
        assert self.opt.optimize(expr) is None
        for other in (
            test(
                self._bin(
                    BinaryOpKind.And,
                    self._bin(BinaryOpKind.And, neg(f), self._bin(BinaryOpKind.And, c(32), neg(w))),
                    c(32),
                )
            ),
            test(
                self._bin(
                    BinaryOpKind.And, self._bin(BinaryOpKind.And, neg(f), self._bin(BinaryOpKind.And, c(64), w)), c(64)
                )
            ),
            test(
                self._bin(
                    BinaryOpKind.And,
                    self._bin(BinaryOpKind.And, neg(f), self._bin(BinaryOpKind.And, c(2), neg(w))),
                    c(2),
                )
            ),
        ):
            expr = self._bin(BinaryOpKind.Or, self._ite(other, 0, 0x5F, bits), self._ite(c2, 0, 0x5F, bits))
            assert self.opt.optimize(expr, block_defs=bd) is None

    def test_low_bit_of_a_sum_held_in_a_variable(self):
        # With `v = (w >> 7) + (w >> 3)`, we compare bit 0 of v with bit 0 of the exclusive or.
        bits = 8
        w, v, u = (self._v(i, bits) for i in (1, 2, 3))
        c = lambda n: self._c(n, bits)
        test = lambda e: self._bin(BinaryOpKind.CmpNE, self._bin(BinaryOpKind.And, e, c(1)), c(0), bits=1)
        hi, lo = (lambda: self._bin(BinaryOpKind.Shr, w, c(7))), (lambda: self._bin(BinaryOpKind.Shr, w, c(3)))
        for op in (BinaryOpKind.Add, BinaryOpKind.Sub):
            vdef = self._bin(op, hi(), lo())
            _, defs = self._graph(
                [(v, vdef), (u, self._bin(BinaryOpKind.Add, hi(), self._bin(BinaryOpKind.Shr, w, c(2))))]
            )
            bd = BlockDefs((), all_defs=defs)
            expr = self._bin(
                BinaryOpKind.Xor,
                self._ite(test(self._bin(BinaryOpKind.Xor, lo(), hi())), 180, 131, bits),
                self._ite(test(v), 81, 209, bits),
            )
            out = self.opt.optimize(expr, block_defs=bd)
            assert isinstance(out, ITE) and (out.iftrue.value_int, out.iffalse.value_int) == (180 ^ 81, 131 ^ 209)
            assert equivalent(self._inline(expr, {2: vdef}), self._inline(out, {2: vdef}))
            # nothing folds for another sum or for a higher bit of the same sum
            other = self._bin(
                BinaryOpKind.Xor,
                self._ite(test(self._bin(BinaryOpKind.Xor, lo(), hi())), 180, 131, bits),
                self._ite(test(u), 81, 209, bits),
            )
            assert self.opt.optimize(other, block_defs=bd) is None
            t2 = lambda e: self._bin(BinaryOpKind.CmpNE, self._bin(BinaryOpKind.And, e, c(2)), c(0), bits=1)
            high = self._bin(
                BinaryOpKind.Xor,
                self._ite(t2(self._bin(BinaryOpKind.Xor, lo(), hi())), 180, 131, bits),
                self._ite(t2(v), 81, 209, bits),
            )
            assert self.opt.optimize(high, block_defs=bd) is None

    def test_formula_spelling_keeps_the_truth_table(self):
        rng = random.Random(7)
        leaves = [("leaf", self._v(i, 1)) for i in (1, 2, 3)]

        def gen(d):
            if d == 0 or rng.random() < 0.25:
                return rng.choice(leaves)
            k = rng.choice(["not", "and", "or", "xor"])
            return ("not", gen(d - 1)) if k == "not" else (k, [gen(d - 1) for _ in range(rng.choice([2, 2, 3]))])

        def ev(f, env):
            if f[0] == "leaf":
                return env[f[1].varid]
            if f[0] == "not":
                return not ev(f[1], env)
            vs = [ev(t, env) for t in f[1]]
            return all(vs) if f[0] == "and" else any(vs) if f[0] == "or" else sum(vs) % 2 == 1

        def spell(f):
            if f[0] == "leaf":
                return f
            return _f_not(spell(f[1])) if f[0] == "not" else _f_chain(f[0], [spell(t) for t in f[1]])

        envs = [dict(zip((1, 2, 3), bits)) for bits in itertools.product((False, True), repeat=3)]
        matched = 0
        for _ in range(3000):
            a, b = gen(4), gen(4)
            sa, sb = spell(a), spell(b)
            assert all(ev(a, e) == ev(sa, e) for e in envs)
            if _f_same(sa, sb):
                matched += 1
                assert all(ev(a, e) == ev(b, e) for e in envs)
        assert matched > 20

    def test_variable_defined_as_a_select(self):
        x, w = self._v(1), self._v(5, 8)
        cond = self._bit0(x)
        sel = self._ite(cond, 124, 144)
        blk, defs = self._graph([(w, sel)])
        bd = BlockDefs(blk.statements, all_defs=defs)
        for build in (
            lambda o: self._bin(BinaryOpKind.Xor, o, self._c(181, 8)),
            lambda o: self._bin(BinaryOpKind.Sub, self._c(78, 8), o),
            lambda o: self._bin(BinaryOpKind.Xor, o, self._ite(self._bit0(x), 3, 9)),
            lambda o: UnaryOp(self.m.next_atom(), UnaryOpKind.Neg, o, bits=8),
            lambda o: UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, o, bits=8),
            lambda o: Convert(self.m.next_atom(), 8, 64, False, o),
            lambda o: Convert(self.m.next_atom(), 8, 64, True, o),
        ):
            out = self.opt.optimize(build(w), block_defs=bd)
            assert isinstance(out, ITE) and out.cond.likes(cond)
            assert equivalent(build(sel), out)
        # a variable that is not a select is left alone
        assert self.opt.optimize(self._bin(BinaryOpKind.Xor, x, self._c(181)), block_defs=bd) is None
        # a select defined in another block is not copied
        assert (
            self.opt.optimize(self._bin(BinaryOpKind.Xor, w, self._c(181, 8)), block_defs=BlockDefs((), all_defs=defs))
            is None
        )

    def test_definition_in_the_block_being_rewritten(self):
        x, w, u = self._v(1), self._v(5, 8), self._v(6, 8)
        sel = self._ite(self._bit0(x), 124, 144)
        other = self._bin(BinaryOpKind.Xor, Convert(self.m.next_atom(), 64, 8, False, x), self._c(3, 8))
        bd = BlockDefs([Assignment(self.m.next_atom(), w, sel), Assignment(self.m.next_atom(), u, other)])
        expr = self._bin(BinaryOpKind.Xor, w, self._c(181, 8))
        out = self.opt.optimize(expr, block_defs=bd)
        assert isinstance(out, ITE)
        assert equivalent(self._bin(BinaryOpKind.Xor, sel, self._c(181, 8)), out)
        # a definition of this block is not a select yet, so we ask to run again
        self.opt.fixpoint_reached = True
        assert self.opt.optimize(self._bin(BinaryOpKind.Xor, u, self._c(181, 8)), block_defs=bd) is None
        assert self.opt.fixpoint_reached is False

    def test_variable_defined_twice_is_not_followed(self):
        # `x = z; v = (x >> 7) + y; x = y`
        # The x of the definition is not the x at the use.
        x, y, v = self._v(1), self._v(2), self._v(3)
        s = self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.Shr, x, self._c(7, 8)), y)
        _, defs = self._graph([(x, self._v(4)), (v, s), (x, y)])
        expr = self._bin(BinaryOpKind.Xor, self._ite(self._bit0(v), 180, 131), self._ite(self._bit0(s), 81, 209))
        assert self.opt.optimize(expr, block_defs=BlockDefs((), all_defs=defs)) is None

    def test_bit_formula_over_an_escaped_stack_slot(self):
        # `s = Conv(1->32, p); f(&s)`
        # Bit 1 of `s | x` is bit 1 of x only while s still holds 0 or 1.
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)
        s, x, t = self._s(7, -0x10, 32), self._v(1, 32), self._v(2, 32)
        bit1 = lambda e: self._bin(
            BinaryOpKind.CmpNE, self._bin(BinaryOpKind.And, e, self._c(2, 32)), self._c(0, 32), bits=1
        )
        sdef = asg(s, Convert(self.m.next_atom(), 1, 32, False, self._v(3, 1)))
        call = Call(self.m.next_atom(), "f", args=[StackBaseOffset(self.m.next_atom(), 64, -0x10)])
        escape = SideEffectStatement(self.m.next_atom(), call)
        merged = lambda: self._bin(BinaryOpKind.Or, s, x)

        def fold(stmts, word, idx):
            blk = Block(0x10, 1, statements=stmts)
            graph = networkx.DiGraph()
            graph.add_node(blk)
            bd = BlockDefs(blk.statements, all_defs=GraphVVarDefs(graph))
            expr = self._bin(BinaryOpKind.Xor, self._ite(bit1(word), 0x11, 0x22), self._ite(bit1(x), 0x11, 0x44))
            return self.opt.optimize(expr, block_defs=bd, block=blk, stmt_idx=idx)

        assert isinstance(fold([sdef, escape], merged(), 1), ITE)
        assert fold([sdef, escape], merged(), 2) is None
        # through a copy, what counts is where the copy reads the slot
        assert isinstance(fold([sdef, asg(t, merged()), escape], t, 3), ITE)
        assert fold([sdef, escape, asg(t, merged())], t, 3) is None

    def test_condition_that_reads_memory_stays_in_place(self):
        x, w = self._v(1), self._v(5, 8)
        cond = self._bit0(Load(self.m.next_atom(), x, 8, "Iend_LE"))
        bd = BlockDefs([Assignment(self.m.next_atom(), w, self._ite(cond, 124, 144))])
        assert self.opt.optimize(self._bin(BinaryOpKind.Xor, w, self._c(181, 8)), block_defs=bd) is None

    def test_stack_variable_needs_a_known_read_location(self):
        f, w = self._s(7, -840), self._v(5, 8)
        sel = self._ite(self._bit0(f), 124, 144)
        blk, defs = self._graph([(f, self._v(1)), (w, sel)])
        blk.statements.append(
            Assignment(self.m.next_atom(), self._v(8, 8), self._bin(BinaryOpKind.Xor, w, self._c(181, 8)))
        )
        bd = BlockDefs(blk.statements, all_defs=defs)
        expr = blk.statements[2].src
        # the slot may be written without SSA seeing the write when the read location is unknown
        assert self.opt.optimize(expr, block_defs=bd) is None
        out = self.opt.optimize(expr, block_defs=bd, block=blk, stmt_idx=2)
        assert isinstance(out, ITE)
        assert equivalent(self._bin(BinaryOpKind.Xor, sel, self._c(181, 8)), out)


if __name__ == "__main__":
    unittest.main()
