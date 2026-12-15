from __future__ import annotations

import unittest

from angr import claripy


class TestByteModels(unittest.TestCase):
    def test_packet_and_branch(self):
        packet = claripy.BVS("packet", 136)
        head, *middle, last = packet.chop(8)
        parent = claripy.SolverComposite()
        parent.add([head == 12, *(b != 10 for b in middle), last == 34])
        self.assertTrue(parent.satisfiable())
        word = parent.eval(packet, 1)[0]
        data = word.to_bytes(17, "big")
        self.assertEqual((data[0], data[-1]), (12, 34))
        self.assertNotIn(10, data[1:-1])

        child = parent.branch()
        child.add(middle[7] != data[8])
        self.assertTrue(child.satisfiable())
        self.assertNotIn(child.eval(middle[7], 1)[0], (10, data[8]))
        child.add(last != 34)
        self.assertFalse(child.satisfiable())
        self.assertEqual(child.eval(packet, 1), [])
        self.assertTrue(parent.satisfiable(extra_constraints=[packet == word]))
        self.assertFalse(parent.satisfiable(extra_constraints=[head != 12]))

    def test_independent_bytes_in_one_query(self):
        a, b, free = (claripy.BVS("byte", 8) for _ in range(3))
        packet = claripy.Concat(a, b, free)
        s = claripy.SolverComposite()
        s.add([a == 0x12, b == 0x34])
        ((word, x, y, z),) = s.batch_eval([packet, a, b, free], 1)
        self.assertEqual((x, y), (0x12, 0x34))
        self.assertEqual(word, 0x123400 | z)
        self.assertTrue(s.satisfiable(extra_constraints=[free != z]))
        s.add(free == 0x56)
        self.assertEqual(s.eval(packet, 2), [0x123456])

    def test_failed_guess_is_a_cache_miss(self):
        x = claripy.BVS("input", 8)
        s = claripy.Solver()
        s.add([x != 0, x != 255])
        self.assertTrue(s.satisfiable())
        choices = s.eval(x, 3)
        self.assertEqual(len(set(choices)), 3)
        self.assertTrue(all(0 < v < 255 for v in choices))
        s.add(x == 0)
        self.assertFalse(s.satisfiable())
        self.assertEqual(s.eval(x, 1), [])

    def test_unsupported_and_overlapping_constraints(self):
        packet = claripy.BVS("input", 24)
        a, b, c = packet.chop(8)
        s = claripy.Solver()
        s.add([a != 0, b == 0x12, c == 0x34])
        self.assertTrue(s.satisfiable())
        s.add([a + b == 0x56, packet[11:4] == 0x23])
        self.assertEqual(s.eval(packet, 2), [0x441234])
        s.add(packet[16:9] == 0)
        self.assertFalse(s.satisfiable())

    def test_ground_terms_that_need_the_backend(self):
        x, y = claripy.BVS("x", 8), claripy.BVS("y", 8)
        terms = [x == 120, y == 0]
        exprs = [x, x // y, claripy.SDiv(x, y)]
        reference, cached = claripy.SolverCacheless(), claripy.Solver()
        reference.add(terms)
        cached.add(terms)
        self.assertTrue(cached.satisfiable())
        expected = reference.batch_eval(exprs, 1)
        self.assertEqual(cached.batch_eval(exprs, 1), expected)
        self.assertEqual(cached.batch_eval(exprs, 1), expected)


if __name__ == "__main__":
    unittest.main()
