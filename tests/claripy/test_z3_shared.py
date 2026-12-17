from __future__ import annotations

import unittest

from angr import claripy


class TestZ3SharedExpressions(unittest.TestCase):
    def test_shared_integer_rounds(self):
        seed = claripy.BVS("seed", 32)
        word = seed
        for _ in range(16):
            mixed = word * 1664525 + 1013904223
            word = mixed ^ claripy.LShR(mixed, 16)

        def reference(x):
            for _ in range(16):
                x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
                x ^= x >> 16
            return x

        for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite):
            with self.subTest(solver=make):
                solver = make()
                solver.add(seed == 0xC001)
                expected = reference(0xC001)
                self.assertEqual(solver.eval(word, 1), [expected])
                self.assertFalse(solver.satisfiable(extra_constraints=[word != expected]))
                self.assertEqual(solver.batch_eval([seed, word], 2), [(0xC001, expected)])
                solver.add(word == expected)
                solver.simplify()
                self.assertTrue(solver.satisfiable())
                self.assertEqual(solver.eval(seed, 1), [0xC001])

    def test_conversion_is_local_to_the_query(self):
        x, y = claripy.BVS("x", 16), claripy.BVS("y", 16)
        shared = x + y
        expr = claripy.If(x < y, shared ^ 0x80, shared * 2)
        solver = claripy.SolverCacheless()
        for a, b in ((0, 1), (0xFFFD, 3), (0xFFFF, 0xFFFF), (1, 2)):
            expected = ((a + b) ^ 0x80 if a < b else (a + b) * 2) & 0xFFFF
            rows = solver.batch_eval([x, y, expr], 1, extra_constraints=[x == a, y == b])
            self.assertEqual(rows, [(a, b, expected)])
        self.assertFalse(solver.constraints)


if __name__ == "__main__":
    unittest.main()
