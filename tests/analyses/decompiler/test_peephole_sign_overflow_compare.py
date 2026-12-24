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
from angr.ailment.expression import BinaryOp, Const, Convert, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.peephole_optimizations import (
    ComplementCompare,
    OrderedOrEqual,
    SignOverflowCompare,
    SignOverflowCompareOfCopies,
)
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent


class TestSignOverflowCompare(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.lt = SignOverflowCompare(self.proj, self.proj.kb, self.m)
        self.le = OrderedOrEqual(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits):
        return Const(self.m.next_atom(), v & ((1 << bits) - 1), bits)

    def _v(self, varid, bits):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=8 * varid)

    def _bin(self, op, a, b, bits=None, signed=False):
        return BinaryOp(self.m.next_atom(), op, [a, b], signed, bits=bits or a.bits)

    def _neg(self, e):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=e.bits)

    def _sign(self, e, ge=False):
        return self._bin(BinaryOpKind.CmpGE if ge else BinaryOpKind.CmpLT, e, self._c(0, e.bits), 1, signed=True)

    def _differ(self, r, ov, form):
        """Build one of the forms of `sign(r) != sign(ov)`."""
        if form == 0:
            return self._bin(BinaryOpKind.CmpNE, self._sign(r), self._sign(ov), 1)
        if form == 1:
            return self._bin(BinaryOpKind.CmpEQ, self._sign(r, True), self._sign(ov), 1)
        if form == 2:
            return self._bin(BinaryOpKind.Xor, self._sign(ov, True), self._sign(r, True), 1)
        either = self._bin(BinaryOpKind.LogicalOr, self._sign(ov, True), self._sign(r, True), 1)
        return self._bin(
            BinaryOpKind.LogicalAnd, either, self._bin(BinaryOpKind.LogicalOr, self._sign(r), self._sign(ov), 1), 1
        )

    def _add_ov(self, x, y, s, which=0):
        return self._bin(
            BinaryOpKind.And,
            self._neg(self._bin(BinaryOpKind.Xor, x, y)),
            self._bin(BinaryOpKind.Xor, (x, y)[which], s),
        )

    def _sub_ov(self, x, y, d, which=0):
        return self._bin(
            BinaryOpKind.And, self._bin(BinaryOpKind.Xor, x, y), self._bin(BinaryOpKind.Xor, (x, y)[which], d)
        )

    def _operands(self, bits):
        v, w = self._v(1, bits), self._v(2, bits)
        top = 1 << (bits - 1)
        yield from ((v, w), (self._neg(v), w), (v, self._neg(w)))
        for c in (0, 16, top, 2 * top - 1):
            yield self._c(c, bits), v
            yield v, self._c(c, bits)

    def test_sf_ne_of(self):
        rng = random.Random(0)
        for bits in (8, 32):
            for x, y in self._operands(bits):
                for sub, comp, which in itertools.product((False, True), (False, True), (0, 1)):
                    if sub and which:
                        continue
                    res = self._bin(BinaryOpKind.Sub if sub else BinaryOpKind.Add, x, y)
                    ov = (self._sub_ov if sub else self._add_ov)(x, y, res, which)
                    r = self._neg(res) if comp else res
                    if rng.random() < 0.5:
                        r = self._bin(BinaryOpKind.And, r, r)
                    expr = self._differ(r, ov, rng.randrange(4))
                    if rng.random() < 0.5:
                        expr = self._bin(BinaryOpKind.CmpEQ, self._sign(r), self._sign(ov), 1)
                    out = self.lt.optimize(expr)
                    assert (
                        out is not None
                        and out.op in (BinaryOpKind.CmpLT, BinaryOpKind.CmpGE, BinaryOpKind.CmpLE, BinaryOpKind.CmpGT)
                        and out.signed
                    ), expr
                    assert out.depth <= 3
                    assert equivalent(expr, out), expr

    def test_every_spelling(self):
        x, y = self._v(1, 32), self._v(2, 32)
        d = self._bin(BinaryOpKind.Sub, x, y)
        for form in range(4):
            out = self.lt.optimize(self._differ(d, self._sub_ov(x, y, d), form))
            assert out.op == BinaryOpKind.CmpLT and out.signed and out.operands[0].likes(x) and out.operands[1].likes(y)
        both = self._bin(BinaryOpKind.LogicalAnd, self._sign(d), self._sign(self._sub_ov(x, y, d)), 1)
        neither = self._bin(BinaryOpKind.LogicalAnd, self._sign(d, True), self._sign(self._sub_ov(x, y, d), True), 1)
        out = self.lt.optimize(self._bin(BinaryOpKind.LogicalOr, both, neither, 1))
        assert out.op == BinaryOpKind.CmpGE and out.signed and out.operands[0].likes(x) and out.operands[1].likes(y)
        below = self._bin(BinaryOpKind.CmpLE, d, self._c(-1, 32), 1, signed=True)
        above = self._bin(BinaryOpKind.CmpGT, self._sub_ov(x, y, d), self._c(-1, 32), 1, signed=True)
        out = self.lt.optimize(self._bin(BinaryOpKind.CmpEQ, below, above, 1))
        assert out.op == BinaryOpKind.CmpLT and out.signed and out.operands[0].likes(x) and out.operands[1].likes(y)
        # The pipeline leaves the result as `4 - v` for `~v + 5`, and as `v - 5` for the complement.
        v, five = self._v(1, 32), self._c(5, 32)
        s = self._bin(BinaryOpKind.Sub, self._c(4, 32), v)
        ov = self._add_ov(self._neg(v), five, s)
        expr = self._bin(
            BinaryOpKind.CmpNE, self._sign(ov, True), self._sign(self._bin(BinaryOpKind.Sub, v, five), True), 1
        )
        out = self.lt.optimize(expr)
        assert (
            out.op == BinaryOpKind.CmpLT and out.signed and out.operands[0].likes(v) and out.operands[1].value_int == 5
        )
        assert equivalent(expr, out)

    def test_zero_extended_sign_tests(self):
        # The flags are kept as words, `zext((v - 19) <s 0) == zext(OF of (v + 1) - 20)`.
        zext = lambda b, signed=False: Convert(self.m.next_atom(), 1, 32, signed, b)
        v = self._v(1, 32)
        a, b = self._bin(BinaryOpKind.Add, v, self._c(1, 32)), self._c(20, 32)
        d = self._bin(BinaryOpKind.Sub, v, self._c(19, 32))
        for op, want in ((BinaryOpKind.CmpEQ, BinaryOpKind.CmpGE), (BinaryOpKind.CmpNE, BinaryOpKind.CmpLT)):
            expr = self._bin(op, zext(self._sign(d)), zext(self._sign(self._sub_ov(a, b, d))), 1)
            out = self.lt.optimize(expr)
            assert out is not None and out.op == want and out.signed, expr
            assert out.operands[0].likes(a) and out.operands[1].value_int == 20
            assert equivalent(expr, out)
        # a sign extension is not peeled
        expr = self._bin(
            BinaryOpKind.CmpEQ, zext(self._sign(d), True), zext(self._sign(self._sub_ov(a, b, d)), True), 1
        )
        assert self.lt.optimize(expr) is None

    def test_sf_ne_of_refusals(self):
        x, y, z = self._v(1, 32), self._v(2, 32), self._v(3, 32)
        s, d = self._bin(BinaryOpKind.Add, x, y), self._bin(BinaryOpKind.Sub, x, y)
        ne = lambda a, b: self._bin(BinaryOpKind.CmpNE, a, b, 1)
        # We refuse the overflow of another sum, the overflow of the subtrahend, an unsigned test, and a test against
        # another constant.
        assert (
            self.lt.optimize(ne(self._sign(s), self._sign(self._add_ov(x, z, self._bin(BinaryOpKind.Add, x, z)))))
            is None
        )
        assert self.lt.optimize(ne(self._sign(s), self._sign(self._add_ov(x, z, s)))) is None
        assert self.lt.optimize(ne(self._sign(d), self._sign(self._sub_ov(x, y, d, 1)))) is None
        assert self.lt.optimize(ne(self._sign(d), self._sign(self._add_ov(x, y, d)))) is None
        ov = self._add_ov(x, y, s)
        either = self._bin(BinaryOpKind.LogicalOr, self._sign(s), self._sign(ov), 1)
        assert (
            self.lt.optimize(
                self._bin(
                    BinaryOpKind.LogicalAnd,
                    either,
                    self._bin(BinaryOpKind.LogicalOr, self._sign(s, True), self._sign(ov), 1),
                    1,
                )
            )
            is None
        )
        assert self.lt.optimize(ne(self._bin(BinaryOpKind.CmpLT, s, self._c(0, 32), 1), self._sign(ov))) is None
        assert (
            self.lt.optimize(ne(self._bin(BinaryOpKind.CmpLT, s, self._c(1, 32), 1, signed=True), self._sign(ov)))
            is None
        )

    def test_copies_of_one_variable(self):
        # With `w = v; u = w`, we compare the sign of `16 + v` with the overflow of `16 + u`.
        opt = SignOverflowCompareOfCopies(self.proj, self.proj.kb, self.m)
        v, w, u, x = (self._v(i, 32) for i in (1, 2, 3, 4))
        c = self._c(16, 32)
        stmts = [Assignment(self.m.next_atom(), w, v), Assignment(self.m.next_atom(), u, w)]
        stmts.append(Assignment(self.m.next_atom(), x, self._neg(v)))
        blk = Block(0x10, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(blk)
        bd = BlockDefs(blk.statements, all_defs=GraphVVarDefs(graph))

        def spelled(a, b):
            # every read is its own expression
            a, b0, b1 = self._v(a.varid, 32), self._v(b.varid, 32), self._v(b.varid, 32)
            return self._differ(
                self._bin(BinaryOpKind.Add, c, a), self._add_ov(c, b0, self._bin(BinaryOpKind.Add, c, b1), 1), 0
            )

        expr = spelled(v, u)
        assert self.lt.optimize(expr) is None
        out = opt.optimize(expr, block_defs=bd, block=blk, stmt_idx=3)
        assert out is not None and out.signed and out.operands[0].likes(v)
        assert equivalent(spelled(v, v), out)
        # nothing folds for two values, without definitions, or with nothing to read through
        assert opt.optimize(spelled(v, x), block_defs=bd, block=blk, stmt_idx=3) is None
        assert opt.optimize(expr) is None
        assert opt.optimize(spelled(v, v), block_defs=bd, block=blk, stmt_idx=3) is None
        # we leave one copy throughout to SignOverflowCompare, which keeps the name of the copy
        assert opt.optimize(spelled(u, u), block_defs=bd, block=blk, stmt_idx=3) is None
        assert self.lt.optimize(spelled(u, u)).operands[0].likes(u)

    def test_ordered_or_equal(self):
        for bits in (8, 32):
            a, b = self._v(1, bits), self._v(2, bits)
            zero = self._c(0, bits)
            for p, q in ((a, b), (b, a), (a, self._c(5, bits)), (self._c(0xEF, bits), a), (a, zero)):
                eqs = [
                    lambda op, p=p, q=q: self._bin(op, p, q, 1),
                    lambda op, p=p, q=q: self._bin(op, q, p, 1),
                    lambda op, p=p, q=q, zero=zero: self._bin(op, self._bin(BinaryOpKind.Sub, p, q), zero, 1),
                    lambda op, p=p, q=q, zero=zero: self._bin(op, self._bin(BinaryOpKind.Xor, q, p), zero, 1),
                    lambda op, p=p, q=q, zero=zero: self._bin(
                        op, self._neg(self._bin(BinaryOpKind.Add, self._neg(p), q)), zero, 1
                    ),
                    lambda op, p=p, q=q, zero=zero: self._bin(
                        op, self._neg(self._bin(BinaryOpKind.Add, p, self._neg(q))), zero, 1
                    ),
                ]
                for signed, eq, flip in itertools.product((False, True), eqs, (False, True)):
                    for logic, eq_op, order, merged in (
                        (BinaryOpKind.LogicalOr, BinaryOpKind.CmpEQ, BinaryOpKind.CmpLT, BinaryOpKind.CmpLE),
                        (BinaryOpKind.LogicalOr, BinaryOpKind.CmpEQ, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE),
                        (BinaryOpKind.LogicalAnd, BinaryOpKind.CmpNE, BinaryOpKind.CmpGE, BinaryOpKind.CmpGT),
                        (BinaryOpKind.LogicalAnd, BinaryOpKind.CmpNE, BinaryOpKind.CmpLE, BinaryOpKind.CmpLT),
                    ):
                        operands = [self._bin(order, p, q, 1, signed=signed), eq(eq_op)]
                        expr = self._bin(logic, *(operands[::-1] if flip else operands), 1)
                        out = self.le.optimize(expr)
                        assert out is not None and out.op == merged and out.signed == signed, expr
                        assert equivalent(expr, out), expr

    def test_the_vm_spelling_of_less_or_equal(self):
        # `~(c + v)` is `~c - v`, and `SF != OF || ZF` of it is `~c <= v`
        v, c = self._v(1, 32), self._c(16, 32)
        s = self._bin(BinaryOpKind.Add, c, v)
        r = self._bin(BinaryOpKind.And, self._neg(s), self._neg(s))
        less = self._bin(BinaryOpKind.CmpNE, self._sign(r), self._sign(self._add_ov(c, v, s)), 1)
        expr = self._bin(BinaryOpKind.LogicalOr, less, self._bin(BinaryOpKind.CmpEQ, r, self._c(0, 32), 1), 1)
        lt = self.lt.optimize(less)
        out = self.le.optimize(self._bin(BinaryOpKind.LogicalOr, lt, expr.operands[1], 1))
        assert (
            out.op == BinaryOpKind.CmpGE
            and out.signed
            and out.operands[0].likes(v)
            and out.operands[1].value_int == 0xFFFFFFEF
        )
        assert equivalent(expr, out)

    def test_ordered_or_equal_refusals(self):
        a, b, c = self._v(1, 32), self._v(2, 32), self._v(3, 32)
        zero = self._c(0, 32)
        lt = self._bin(BinaryOpKind.CmpLT, a, b, 1, signed=True)
        for eq in (
            self._bin(BinaryOpKind.CmpEQ, a, c, 1),
            self._bin(BinaryOpKind.CmpNE, a, b, 1),
            self._bin(BinaryOpKind.CmpEQ, self._bin(BinaryOpKind.Add, a, b), zero, 1),
            self._bin(BinaryOpKind.CmpEQ, self._neg(self._bin(BinaryOpKind.Add, a, b)), zero, 1),
            self._bin(BinaryOpKind.CmpEQ, self._bin(BinaryOpKind.Sub, a, b), self._c(1, 32), 1),
        ):
            assert self.le.optimize(self._bin(BinaryOpKind.LogicalOr, lt, eq, 1)) is None
        assert (
            self.le.optimize(self._bin(BinaryOpKind.LogicalAnd, lt, self._bin(BinaryOpKind.CmpEQ, a, b, 1), 1)) is None
        )

    def test_complement_compare(self):
        opt = ComplementCompare(self.proj, self.proj.kb, self.m)
        a, b = self._v(1, 8), self._v(2, 8)
        na, nb, c = self._neg(a), self._neg(b), self._c(0xFA, 8)
        for op, signed in itertools.product(
            (BinaryOpKind.CmpLT, BinaryOpKind.CmpLE, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE), (False, True)
        ):
            for p, q in ((na, nb), (na, c), (c, nb), (self._bin(BinaryOpKind.Xor, a, self._c(0xFF, 8)), nb)):
                expr = self._bin(op, p, q, 1, signed=signed)
                out = opt.optimize(expr)
                assert out is not None and out.depth < expr.depth and out.signed == signed, expr
                assert equivalent(expr, out), expr
            for p, q in ((na, b), (a, c), (c, c), (a, b)):
                assert opt.optimize(self._bin(op, p, q, 1, signed=signed)) is None
        assert opt.optimize(self._bin(BinaryOpKind.Add, na, nb)) is None
        assert opt.optimize(self._bin(BinaryOpKind.CmpEQ, na, nb, 1)) is None


if __name__ == "__main__":
    unittest.main()
