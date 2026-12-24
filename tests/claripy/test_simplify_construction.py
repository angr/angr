from __future__ import annotations

import unittest

from angr import claripy


class TestSimplifyConstruction(unittest.TestCase):
    """AST-building entry points that bind their operation result before
    wrapping it (`chop`, `Concat`) simplify it, so a concrete result is folded
    and interned rather than returned as a raw `Extract`/`Concat`."""

    def test_concat_of_concrete_folds(self):
        c = claripy.Concat(claripy.BVV(0, 32), claripy.BVV(0x1337, 32))
        self.assertEqual(c.op, "BVV")
        self.assertEqual(c.concrete_value, 0x1337)
        # interned: equal to the directly-built constant
        self.assertIs(c, claripy.BVV(0x1337, 64))

    def test_chop_of_concrete_folds(self):
        bytes_ = claripy.BVV(0x41424344, 32).chop(8)
        self.assertEqual([b.op for b in bytes_], ["BVV"] * 4)
        self.assertEqual([b.concrete_value for b in bytes_], [0x41, 0x42, 0x43, 0x44])

    def test_chop_isolates_concrete_from_symbolic(self):
        # The concrete high half must come back concrete even when concatenated
        # with a symbolic low half (the chopped pieces are simplified).
        v = claripy.Concat(claripy.BVV(0xAABBCCDD, 32), claripy.BVS("s", 32))
        hi = v.chop(8)[0]
        self.assertFalse(hi.symbolic)
        self.assertEqual(hi.concrete_value, 0xAA)


class TestAddSubConstantFolding(unittest.TestCase):
    """Folding a constant into a (const - x) operand must keep x negated."""

    def test_const_plus_const_minus_sym(self):
        x = claripy.BVS("x", 32)
        for expr in (claripy.BVV(10, 32) + (claripy.BVV(3, 32) - x), (claripy.BVV(3, 32) - x) + claripy.BVV(10, 32)):
            self.assertEqual(expr.op, "__sub__")
            self.assertIs(expr.args[1], x)
            self.assertEqual(expr.args[0].concrete_value, 13)
            s = claripy.Solver()
            s.add(x == 4)
            self.assertEqual(list(s.eval(expr, 1)), [9])


class TestNestedIf(unittest.TestCase):
    """`If()` drops the inner branch of a nested If on the same condition, as the `If()` of claripy did."""

    def test_bv(self):
        c = claripy.BoolS("c")
        a, b, d = claripy.BVS("a", 64), claripy.BVS("b", 64), claripy.BVS("d", 64)
        self.assertIs(claripy.If(c, claripy.If(c, a, b), d), claripy.If(c, a, d))
        self.assertIs(claripy.If(c, d, claripy.If(c, a, b)), claripy.If(c, d, b))
        self.assertIs(claripy.If(c, claripy.If(claripy.Not(c), a, b), d), claripy.If(c, b, d))
        # a two-slot select of a two-slot conditional store reads back the stored value
        self.assertIs(claripy.If(c, claripy.If(c, a, b), claripy.If(c, d, a)), a)

    def test_bool(self):
        c, a, b, d = (claripy.BoolS(n) for n in "cabd")
        self.assertIs(claripy.If(c, claripy.If(c, a, b), d), claripy.If(c, a, d))


class TestDivisionByZeroCache(unittest.TestCase):
    """An operator raises on a division by a zero constant, even when `simplify()` cached a form of the operand."""

    def test_operator_raises_after_simplify(self):
        y, w = claripy.BVS("y", 32), claripy.BVS("w", 32)
        zero = claripy.BVV(0, 32)
        e = claripy.ast.BV("__and__", (claripy.ast.BV("__floordiv__", (y, zero)), zero))
        # `simplify()` keeps divisions by zero
        self.assertIs(claripy.simplify(e), zero)
        with self.assertRaises(ZeroDivisionError):
            _ = e | w
        with self.assertRaises(ZeroDivisionError):
            _ = e.args[0] + w
