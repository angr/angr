from __future__ import annotations

import operator
import unittest

from angr import claripy

a, b, c = (claripy.BVS(n, 32, explicit_name=True) for n in "abc")


def shape(e) -> str:
    """
    The structure of an AST as an S-expression.
    """
    if not isinstance(e, claripy.ast.Base):
        return str(e)
    if e.op == "BVS":
        return e.args[0]
    if e.op == "BVV":
        return hex(e.args[0])
    return "(" + " ".join([e.op.strip("_"), *map(shape, e.args)]) + ")"


# (expression builder, the result with linear simplification, the result without linear simplification)
CANCELLATION = [
    (lambda: a + a, "(mul a 0x2)", "(add a a)"),
    (lambda: a - a, "0x0", "0x0"),
    (lambda: a * 3 - a, "(mul a 0x2)", "(sub (mul a 0x3) a)"),
    (lambda: a + b - b, "a", "(sub (add a b) b)"),
    (lambda: -(a - b) - b, "(neg a)", "(sub (neg (sub a b)) b)"),
    (lambda: -(a + a), "(neg (mul a 0x2))", "(neg (add a a))"),
    (lambda: a + b + a, "(add (mul a 0x2) b)", "(add a b a)"),
    (lambda: (a + 1) - (a + 2), "0xffffffff", "(sub (add a 0x1) (add a 0x2))"),
    (lambda: a - (b + c) + c, "(sub a b)", "(add (sub a (add b c)) c)"),
    (lambda: a * 2 + a * 3, "(mul a 0x5)", "(add (mul a 0x2) (mul a 0x3))"),
    (lambda: (a ^ b) + (a ^ b), "(mul (xor a b) 0x2)", "(add (xor a b) (xor a b))"),
    (lambda: a * 0x80000000 + a * 0x80000000, "0x0", "(add (mul a 0x80000000) (mul a 0x80000000))"),
    (lambda: 5 - (7 + a) + a + 7, "0x5", "(add (sub 0x5 (add a 0x7)) a 0x7)"),
    (lambda: a - (-a), "(mul a 0x2)", "(sub a (neg a))"),
    # nothing cancels
    (lambda: a + b - c, "(sub (add a b) c)", "(sub (add a b) c)"),
    (lambda: operator.neg(-a), "a", "a"),
]

NARROWING = [
    (
        lambda: ((a ^ b) + 1)[7:0],
        "(Extract 7 0 (add (xor a b) 0x1))",
        "(add (xor (Extract 7 0 a) (Extract 7 0 b)) 0x1)",
    ),
    (
        lambda: ((a ^ b) - c)[7:0],
        "(Extract 7 0 (sub (xor a b) c))",
        "(sub (xor (Extract 7 0 a) (Extract 7 0 b)) (Extract 7 0 c))",
    ),
    (
        lambda: (claripy.Concat(a[23:0], b[7:0]) + 1)[7:0],
        "(Extract 7 0 (add (Concat (Extract 23 0 a) (Extract 7 0 b)) 0x1))",
        "(add (Extract 7 0 b) 0x1)",
    ),
    (lambda: (a * b + 1)[15:0], "(Extract 15 0 (add (mul a b) 0x1))", "(add (Extract 15 0 (mul a b)) 0x1)"),
    (
        lambda: (a + (b & c))[15:0],
        "(Extract 15 0 (add a (and b c)))",
        "(add (Extract 15 0 a) (and (Extract 15 0 b) (Extract 15 0 c)))",
    ),
    (
        lambda: ((a + b) + (a ^ c))[7:0],
        "(Extract 7 0 (add a b (xor a c)))",
        "(add (Extract 7 0 a) (Extract 7 0 b) (xor (Extract 7 0 a) (Extract 7 0 c)))",
    ),
    (
        lambda: ((a << 3) - b)[7:0],
        "(Extract 7 0 (sub (lshift a 0x3) b))",
        "(sub (Extract 7 0 (lshift a 0x3)) (Extract 7 0 b))",
    ),
    # every operand is a leaf or an extension
    (lambda: (a + 1)[7:0], "(add (Extract 7 0 a) 0x1)", "(add (Extract 7 0 a) 0x1)"),
    (lambda: (a - 0x25)[15:0], "(sub (Extract 15 0 a) 0x25)", "(sub (Extract 15 0 a) 0x25)"),
    (lambda: (a + b)[7:0], "(add (Extract 7 0 a) (Extract 7 0 b))", "(add (Extract 7 0 a) (Extract 7 0 b))"),
    (lambda: (claripy.ZeroExt(24, a[7:0]) + 1)[7:0], "(add (Extract 7 0 a) 0x1)", "(add (Extract 7 0 a) 0x1)"),
]


class TestSimplifyLinearSwitch(unittest.TestCase):
    def _check(self, cases, enabled):
        with claripy.linear_simplification(enabled):
            for idx, case in enumerate(cases):
                with self.subTest(case=idx, enabled=enabled):
                    e = case[0]()
                    self.assertEqual(shape(e), case[1 if enabled else 2])
                    self.assertIs(claripy.simplify(e), e)

    def test_cancellation_enabled(self):
        self._check(CANCELLATION, True)

    def test_cancellation_disabled(self):
        self._check(CANCELLATION, False)

    def test_narrowing_enabled(self):
        self._check(NARROWING, True)

    def test_narrowing_disabled(self):
        self._check(NARROWING, False)

    def test_disabled_by_default(self):
        self.assertFalse(claripy.get_linear_simplification())
        self.assertEqual(shape(a + a), "(add a a)")

    def test_setting_is_restored(self):
        before = claripy.get_linear_simplification()
        with claripy.linear_simplification(not before):
            self.assertEqual(claripy.get_linear_simplification(), not before)
            with claripy.linear_simplification(before):
                self.assertEqual(claripy.get_linear_simplification(), before)
            self.assertEqual(claripy.get_linear_simplification(), not before)
        self.assertEqual(claripy.get_linear_simplification(), before)

        with self.assertRaises(ValueError), claripy.linear_simplification(not before):
            raise ValueError
        self.assertEqual(claripy.get_linear_simplification(), before)

        self.assertEqual(claripy.set_linear_simplification(not before), before)
        self.assertEqual(claripy.set_linear_simplification(before), not before)

    def test_cached_forms_follow_the_setting(self):
        x, y = claripy.BVS("x", 32), claripy.BVS("y", 32)
        with claripy.linear_simplification(False):
            kept = (x + y) - y
            self.assertEqual(kept.op, "__sub__")
            wide = ((x ^ y) + 1)[7:0]
            self.assertEqual(wide.op, "__add__")
        with claripy.linear_simplification(True):
            # the forms that were cached without linear simplification are not reused
            self.assertIs(claripy.simplify(kept), x)
            self.assertIs(kept + 1, x + 1)
            self.assertIs((x + y) - y, x)
            narrow = ((x ^ y) + 1)[7:0]
            self.assertEqual(narrow.op, "Extract")
            self.assertIs(claripy.simplify(claripy.ast.BV("Extract", (7, 0, (x ^ y) + 1))), narrow)
        with claripy.linear_simplification(False):
            self.assertIs(claripy.simplify(kept), kept)
            self.assertIs((x + y) - y, kept)
            self.assertIs(claripy.simplify(narrow), wide)
            self.assertIs(((x ^ y) + 1)[7:0], wide)
            # a parent of a form that was cached with linear simplification is simplified again
            self.assertIs(claripy.simplify(claripy.ast.BV("__add__", (narrow, x[7:0]))), wide + x[7:0])


if __name__ == "__main__":
    unittest.main()
