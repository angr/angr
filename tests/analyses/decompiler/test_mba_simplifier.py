#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Register, UnaryOp, UnaryOpKind
from angr.ailment.manager import Manager
from angr.analyses.decompiler.mba_simplifier import (
    ComposedMBASimplifier,
    LinearMBASolver,
    MBATemplateSimplifier,
)

BITS = 64


class TestMBATemplateSimplifier(unittest.TestCase):
    def setUp(self):
        self.m = Manager()
        self.s = MBATemplateSimplifier(ail_manager=self.m)
        self.x = Register(self.m.next_atom(), 16, BITS)
        self.y = Register(self.m.next_atom(), 24, BITS)

    def _c(self, v):
        return Const(self.m.next_atom(), v, BITS)

    def _b(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=BITS)

    def _u(self, op, a):
        return UnaryOp(self.m.next_atom(), op, a)

    def test_recognises_the_classic_identities(self):
        x, y = self.x, self.y
        cases = [
            # (x ^ y) + 2*(x & y)  ==  x + y
            (
                self._b(
                    BinaryOpKind.Add,
                    self._b(BinaryOpKind.Xor, x, y),
                    self._b(BinaryOpKind.Mul, self._c(2), self._b(BinaryOpKind.And, x, y)),
                ),
                BinaryOpKind.Add,
            ),
            # (x | y) + (x & y)  ==  x + y
            (
                self._b(BinaryOpKind.Add, self._b(BinaryOpKind.Or, x, y), self._b(BinaryOpKind.And, x, y)),
                BinaryOpKind.Add,
            ),
            # (x | y) - (x & y)  ==  x ^ y
            (
                self._b(BinaryOpKind.Sub, self._b(BinaryOpKind.Or, x, y), self._b(BinaryOpKind.And, x, y)),
                BinaryOpKind.Xor,
            ),
            # x + y - 2*(x & y)  ==  x ^ y
            (
                self._b(
                    BinaryOpKind.Sub,
                    self._b(BinaryOpKind.Add, x, y),
                    self._b(BinaryOpKind.Mul, self._c(2), self._b(BinaryOpKind.And, x, y)),
                ),
                BinaryOpKind.Xor,
            ),
            # (x & ~y) | (~x & y)  ==  x ^ y
            (
                self._b(
                    BinaryOpKind.Or,
                    self._b(BinaryOpKind.And, x, self._u(UnaryOpKind.BitwiseNeg, y)),
                    self._b(BinaryOpKind.And, self._u(UnaryOpKind.BitwiseNeg, x), y),
                ),
                BinaryOpKind.Xor,
            ),
        ]
        for expr, expected_op in cases:
            out = self.s.simplify(expr)
            assert out is not None, f"{expr} was not recognised"
            assert out.op == expected_op, f"{expr} -> {out}, expected a {expected_op}"

    def test_leaves_a_non_identity_alone(self):
        # `x + (x & y)` is not any of the templates, so we must not rewrite it into a template
        expr = self._b(
            BinaryOpKind.Add, self.x, self._b(BinaryOpKind.And, self.x, self._b(BinaryOpKind.Or, self.x, self.y))
        )
        assert self.s.simplify(expr) is None

    def test_refuses_expressions_outside_the_mba_fragment(self):
        # a shift is not in the MBA fragment, so we do not analyse the subtree
        shifted = self._b(BinaryOpKind.Shl, self.x, self._c(3))
        expr = self._b(BinaryOpKind.Add, self._b(BinaryOpKind.Xor, self.x, self.y), shifted)
        assert self.s.simplify(expr) is None

    def test_refuses_mixed_widths(self):
        narrow = Register(self.m.next_atom(), 32, 32)
        expr = BinaryOp(
            self.m.next_atom(), BinaryOpKind.Add, [self._b(BinaryOpKind.Xor, self.x, self.y), narrow], False, bits=BITS
        )
        assert self.s.simplify(expr) is None

    def test_small_expressions_are_left_alone(self):
        # the template would not be smaller than the expression
        assert self.s.simplify(self._b(BinaryOpKind.Xor, self.x, self.y)) is None

    def test_every_rewrite_is_proved(self):
        """A rewrite only happens after the solver agrees, and the counter must reflect that."""
        expr = self._b(
            BinaryOpKind.Add, self._b(BinaryOpKind.Or, self.x, self.y), self._b(BinaryOpKind.And, self.x, self.y)
        )
        assert self.s.simplify(expr) is not None
        assert self.s.simplified == 1
        assert self.s.verified_away == 0


class TestLinearMBASolver(unittest.TestCase):
    """Synthesis finds the simplest equivalent expression."""

    def setUp(self):
        self.m = Manager()
        self.s = LinearMBASolver(ail_manager=self.m)
        self.x = Register(self.m.next_atom(), 16, BITS)
        self.y = Register(self.m.next_atom(), 24, BITS)
        self.z = Register(self.m.next_atom(), 32, BITS)

    def _c(self, v):
        return Const(self.m.next_atom(), v, BITS)

    def _b(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=BITS)

    def _u(self, op, a):
        return UnaryOp(self.m.next_atom(), op, a)

    def test_synthesises_the_classic_identities(self):
        x, y = self.x, self.y
        cases = [
            (
                self._b(
                    BinaryOpKind.Add,
                    self._b(BinaryOpKind.Xor, x, y),
                    self._b(BinaryOpKind.Add, self._b(BinaryOpKind.And, x, y), self._b(BinaryOpKind.And, x, y)),
                ),
                BinaryOpKind.Add,
            ),
            (
                self._b(BinaryOpKind.Add, self._b(BinaryOpKind.Or, x, y), self._b(BinaryOpKind.And, x, y)),
                BinaryOpKind.Add,
            ),
            (
                self._b(BinaryOpKind.Sub, self._b(BinaryOpKind.Or, x, y), self._b(BinaryOpKind.And, x, y)),
                BinaryOpKind.Xor,
            ),
        ]
        for expr, expected in cases:
            out = self.s.synthesize(expr)
            assert out is not None, f"{expr} was not reduced"
            assert out.op == expected, f"{expr} -> {out}"

    def test_unwraps_a_double_negation(self):
        # -(~x) - 1 == x
        expr = self._b(BinaryOpKind.Sub, self._u(UnaryOpKind.Neg, self._u(UnaryOpKind.BitwiseNeg, self.x)), self._c(1))
        out = self.s.synthesize(expr)
        assert out is not None and out.likes(self.x)

    def test_never_trades_arithmetic_for_boolean(self):
        """
        `(x ^ y) + z + 1` and `z - ~(x ^ y)` are equal. The second expression has fewer nodes, but it is the more
        obfuscated one. The cost model must not pick the second expression.
        """
        expr = self._b(
            BinaryOpKind.Add, self._b(BinaryOpKind.Xor, self.x, self.y), self._b(BinaryOpKind.Add, self.z, self._c(1))
        )
        assert self.s.synthesize(expr) is None

    def test_cost_prices_boolean_above_arithmetic(self):
        arithmetic = self._b(BinaryOpKind.Add, self.x, self.y)
        boolean = self._b(BinaryOpKind.Xor, self.x, self.y)
        assert LinearMBASolver._cost_of(boolean) > LinearMBASolver._cost_of(arithmetic)

    def test_refuses_more_variables_than_it_can_enumerate(self):
        w = Register(self.m.next_atom(), 40, BITS)
        expr = self._b(
            BinaryOpKind.Add,
            self._b(BinaryOpKind.Xor, self.x, self.y),
            self._b(BinaryOpKind.Add, self._b(BinaryOpKind.And, self.z, w), self._c(1)),
        )
        assert self.s.synthesize(expr) is None


class TestComposedMBASimplifier(unittest.TestCase):
    """We compose the definition chain, so that a value is characterised by its behaviour and not by its shape."""

    def _graph(self):
        import networkx

        from angr.ailment.block import Block
        from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
        from angr.ailment.statement import Assignment

        m = Manager()

        def vvar(varid, bits=8):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=varid)

        def c(v, bits=8):
            return Const(m.next_atom(), v, bits)

        def b(op, x, y, bits=8):
            return BinaryOp(m.next_atom(), op, [x, y], False, bits=bits)

        # `v1 = input ^ 0x5a ; v2 = v1 + 7 ; v3 = (v2 - 7) ^ 0x5a` is an obfuscated identity
        src = vvar(100)
        stmts = [
            Assignment(m.next_atom(), vvar(1), b(BinaryOpKind.Xor, src, c(0x5A)), ins_addr=0x1000),
            Assignment(m.next_atom(), vvar(2), b(BinaryOpKind.Add, vvar(1), c(7)), ins_addr=0x1004),
            Assignment(
                m.next_atom(),
                vvar(3),
                b(BinaryOpKind.Xor, b(BinaryOpKind.Sub, vvar(2), c(7)), c(0x5A)),
                ins_addr=0x1008,
            ),
        ]
        block = Block(0x1000, 12, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(block)
        return graph, m, vvar(3), str(src)

    def test_composes_a_chain_into_its_behaviour(self):
        graph, m, target, input_name = self._graph()
        c = ComposedMBASimplifier(graph, ail_manager=m)
        got = c.characterize(target)
        assert got is not None, "the chain was not characterised"
        names, table, space = got
        assert names == [input_name]
        assert space == 256
        assert table == list(range(256)), "the chain is an identity and the table should say so"

    def test_finds_the_true_inputs_through_definitions(self):
        graph, m, target, input_name = self._graph()
        c = ComposedMBASimplifier(graph, ail_manager=m)
        assert c._inputs_of(target, frozenset()) == {input_name}

    def test_evaluation_agrees_with_the_chain(self):
        graph, m, target, input_name = self._graph()
        c = ComposedMBASimplifier(graph, ail_manager=m)
        for probe in (0, 1, 0x5A, 0x7F, 0xFF):
            assert c.evaluate(target, {input_name: probe}, {}) == probe


class TestComposedSynthesis(unittest.TestCase):
    """Tests of synthesis that is driven by the composed behaviour and not by the shape of one subtree."""

    def _chain(self, obfuscate):
        import networkx

        from angr.ailment.block import Block
        from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
        from angr.ailment.statement import Assignment

        m = Manager()

        def vvar(varid, bits=8):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=varid)

        def c(v, bits=8):
            return Const(m.next_atom(), v, bits)

        def b(op, x, y):
            return BinaryOp(m.next_atom(), op, [x, y], False, bits=8)

        src = vvar(100)
        stmts = [Assignment(m.next_atom(), vvar(1), obfuscate(src, b, c), ins_addr=0x1000)]
        block = Block(0x1000, 4, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(block)
        return graph, m, vvar(1), src

    def test_sees_through_a_chain_to_the_input(self):
        # `((x ^ 0x5a) + 7 - 7) ^ 0x5a == x` in one long expression
        def obf(x, b, c):
            return b(
                BinaryOpKind.Xor,
                b(BinaryOpKind.Sub, b(BinaryOpKind.Add, b(BinaryOpKind.Xor, x, c(0x5A)), c(7)), c(7)),
                c(0x5A),
            )

        graph, m, target, src = self._chain(obf)
        s = ComposedMBASimplifier(graph, ail_manager=m)
        out = s.simplify(target)
        assert out is not None, "the chain was not seen through"
        assert out.likes(src), f"expected the input back, got {out}"

    def test_recovers_an_addition_hidden_in_boolean_form(self):
        # `(x ^ 0x33) + 0x33` is not x but is affine, so the search should find a cheaper expression
        def obf(x, b, c):
            return b(BinaryOpKind.Add, b(BinaryOpKind.Xor, b(BinaryOpKind.Xor, x, c(0x33)), c(0x33)), c(5))

        graph, m, target, _src = self._chain(obf)
        s = ComposedMBASimplifier(graph, ail_manager=m)
        out = s.simplify(target)
        assert out is not None
        assert LinearMBASolver._cost_of(out) < s._composed_cost(target)

    def test_refuses_when_the_space_was_only_sampled(self):
        """A match on samples is not a proof, so we must not act on the match."""
        import networkx

        from angr.ailment.block import Block
        from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
        from angr.ailment.statement import Assignment

        m = Manager()
        wide_in = VirtualVariable(m.next_atom(), 200, 64, VirtualVariableCategory.REGISTER, oident=200)
        dst = VirtualVariable(m.next_atom(), 201, 64, VirtualVariableCategory.REGISTER, oident=201)
        # a 64-bit value whose whole width matters is too large to enumerate
        src = BinaryOp(m.next_atom(), BinaryOpKind.Mul, [wide_in, Const(m.next_atom(), 0x9E3779B9, 64)], False, bits=64)
        block = Block(0x1000, 4, statements=[Assignment(m.next_atom(), dst, src, ins_addr=0x1000)])
        graph = networkx.DiGraph()
        graph.add_node(block)
        s = ComposedMBASimplifier(graph, ail_manager=m)
        assert s.simplify(dst) is None


class TestComposedCaching(unittest.TestCase):
    """The same chain is reached thousands of times, and we must only solve the chain once."""

    def _graph(self):
        import networkx

        from angr.ailment.block import Block
        from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
        from angr.ailment.statement import Assignment

        m = Manager()

        def vvar(varid, bits=8):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=varid)

        def c(v):
            return Const(m.next_atom(), v, 8)

        def b(op, x, y):
            return BinaryOp(m.next_atom(), op, [x, y], False, bits=8)

        src = vvar(100)
        obf = b(
            BinaryOpKind.Xor,
            b(BinaryOpKind.Sub, b(BinaryOpKind.Add, b(BinaryOpKind.Xor, src, c(0x5A)), c(7)), c(7)),
            c(0x5A),
        )
        block = Block(0x1000, 4, statements=[Assignment(m.next_atom(), vvar(1), obf, ins_addr=0x1000)])
        graph = networkx.DiGraph()
        graph.add_node(block)
        return graph, m, vvar(1)

    def test_repeated_lookups_hit_the_cache(self):
        graph, m, target = self._graph()
        s = ComposedMBASimplifier(graph, ail_manager=m)
        first = s.simplify(target)
        assert first is not None
        before = s.cache_hits
        for _ in range(5):
            s.simplify(target)
        assert s.cache_hits > before, "the chain was solved again instead of being cached"

    def test_each_use_gets_its_own_atoms(self):
        """
        A cache hit must return a fresh copy. If several locations share one expression object, the SSA bookkeeping
        sees one definition in two places.
        """
        graph, m, target = self._graph()
        s = ComposedMBASimplifier(graph, ail_manager=m)
        a = s.simplify(target)
        b = s.simplify(target)
        assert a is not None and b is not None
        assert a is not b, "the cache handed out the same object twice"
        assert a.likes(b), "the two copies should still be the same expression"

    def test_a_short_signature_match_is_checked_in_full(self):
        """The subsample only gives a shortlist. We may only return a candidate that agrees on every point."""
        graph, m, target = self._graph()
        s = ComposedMBASimplifier(graph, ail_manager=m)
        out = s.simplify(target)
        assert out is not None
        _names, table, space = s.characterize(target)
        assert space == 256
        for point, expected in zip(s._last_points, table):
            assert s.evaluate(out, point, {}) == expected, "accepted a candidate that is not equal"


if __name__ == "__main__":
    unittest.main()
