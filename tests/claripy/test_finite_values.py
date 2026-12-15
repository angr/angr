from __future__ import annotations

import unittest

from angr import claripy


class TestFiniteValues(unittest.TestCase):
    @staticmethod
    def _address(key):
        return 0x1000 + (claripy.ZeroExt(64 - key.size(), key) << 2)

    def test_exhaustive_address_disjunction(self):
        x = claripy.BVS("x", 4)
        y = claripy.BVS("y", 4)
        addr = self._address(x)
        tests = [addr == 0x1000 + 4 * i for i in range(16)]
        self.assertTrue(claripy.Or(*reversed(tests)).is_true())
        for other in (tests[1], addr == 0x1040, self._address(y) == 0x1000):
            # Replacing one key by a duplicate, an impossible address, or
            # a test on another selector must not hide the missing entry.
            partial = claripy.Or(*tests[1:], other)
            self.assertFalse(partial.is_true())
            self.assertFalse(claripy.Solver().satisfiable(extra_constraints=[partial, x == 0, y == 1]))

        tagged = x.annotate(claripy.SimplificationAvoidanceAnnotation())
        self.assertFalse(claripy.Or(*(tagged == i for i in range(16))).is_true())

    def test_wrapping_and_colliding_addresses(self):
        word = claripy.BVS("packed", 128)
        key = word[67:60]
        wide = claripy.ZeroExt(56, key)
        expr = 0xFFFFFFFFFFFFFFF8 + (wide << 2)
        expected = {(4 * i - 8) % (1 << 64) for i in range(256)}
        for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite):
            with self.subTest(solver=make):
                s = make()
                self.assertEqual(set(s.eval(expr, 256)), expected)
                self.assertEqual(s.min(expr), min(expected))
                self.assertEqual(s.max(expr), max(expected))
                self.assertEqual(set(s.eval(key << 6, 4)), {0, 64, 128, 192})
                self.assertEqual(set(s.eval(key * 32, 9)), set(range(0, 256, 32)))
                self.assertEqual(set(s.eval(claripy.LShR(key, 6), 5)), set(range(4)))
                self.assertEqual(set(s.eval(claripy.SignExt(8, key), 257)), {i & 0xFFFF for i in range(-128, 128)})
                self.assertEqual(s.eval(expr, 0), [])
                sample = s.eval(expr, 5)
                self.assertEqual(len(set(sample)), 5)
                self.assertLessEqual(set(sample), expected)

    def test_sparse_table_and_first_match(self):
        x = claripy.BVS("index", 3)
        addr = self._address(x)
        v = claripy.BVV(0xEE, 8)
        # The first 0x1000 arm is shadowed by the outermost one. The
        # impossible address and repeated value do not add solutions.
        for key, value in ((0, 1), (0x80, 2), (2, 3), (3, 3), (0, 4)):
            v = claripy.If(addr == 0x1000 + 4 * key, claripy.BVV(value, 8), v)
        s = claripy.Solver()
        self.assertEqual(set(s.eval(v, 9)), {3, 4, 0xEE})
        self.assertEqual((s.min(v), s.max(v)), (3, 0xEE))
        self.assertEqual(set(s.eval(~(v ^ 0xB6), 3)), {(~(a ^ 0xB6)) & 255 for a in (3, 4, 0xEE)})
        rows = {(i, {0: 4, 2: 3, 3: 3}.get(i, 0xEE)) for i in range(8)}
        self.assertEqual(set(s.batch_eval([x, v], 9)), rows)

    def test_nonconstant_and_mixed_arms(self):
        x, y = claripy.BVS("x", 3), claripy.BVS("y", 3)
        s = claripy.Solver()
        expr = claripy.If(x == 1, y, claripy.If(y == 2, claripy.BVV(3, 3), x))
        self.assertEqual(set(s.eval(expr, 9)), set(range(8)))
        expr = claripy.If(x == 1, claripy.BVV(1, 3), claripy.If(y == 1, claripy.BVV(2, 3), claripy.BVV(3, 3)))
        self.assertEqual(set(s.eval(expr, 9)), {1, 2, 3})

    def test_overlapping_fields(self):
        word = claripy.BVS("word", 32)
        lo = word[3:0]
        hi = word[7:4]
        shifted = claripy.LShR(claripy.ZeroExt(32, word), 4)[3:0]
        s = claripy.Solver()
        independent = lo ^ (hi * 2) ^ 1
        self.assertEqual(set(s.eval(independent, 17)), set(range(16)))
        self.assertEqual(set(s.eval(shifted ^ (lo * 2), 17)), set(range(16)))
        # Three bits overlap, even though the slices are syntactically distinct.
        repeated = lo ^ (word[4:1] << 1)
        self.assertEqual(set(s.eval(repeated, 17)), {0, 1})
        self.assertEqual(s.max(repeated), 1)
        indirect = lo ^ claripy.If(lo == 1, claripy.BVV(1, 4), claripy.BVV(0, 4))
        self.assertEqual(set(s.eval(indirect, 17)), set(range(16)) - {1})
        # The top three bits after this shift are fixed zeroes.
        padding = claripy.LShR(claripy.ZeroExt(32, word), 31)[3:0]
        self.assertEqual(set(s.eval(padding, 17)), {0, 1})

    def test_path_constraints_scopes_and_branches(self):
        key = claripy.BVS("n", 4)
        addr = self._address(key)
        for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite):
            with self.subTest(solver=make):
                parent = make()
                self.assertEqual(len(parent.eval(addr, 17)), 16)
                child = parent.branch()
                child.add([key >= 2, key < 7, key != 5])
                expected = {0x1008, 0x100C, 0x1010, 0x1018}
                self.assertEqual(set(child.eval(addr, 17)), expected)
                self.assertEqual((child.min(addr), child.max(addr)), (min(expected), max(expected)))
                self.assertEqual(parent.eval(addr, 17, extra_constraints=[key == 4]), [0x1010])
                self.assertEqual(parent.min(addr, extra_constraints=[key == 4]), 0x1010)
                self.assertEqual(set(child.eval(addr, 17, extra_constraints=[key > 3])), {0x1010, 0x1018})
                self.assertEqual(child.eval(addr, 17, extra_constraints=[key < 1]), [])
                self.assertEqual(set(child.eval(addr, 17)), expected)
                child.add(key == 5)
                self.assertEqual(child.eval(addr, 17), [])
                self.assertEqual(len(parent.eval(addr, 17)), 16)
                self.assertFalse(parent.constraints)


if __name__ == "__main__":
    unittest.main()
