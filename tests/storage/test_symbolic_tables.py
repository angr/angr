from __future__ import annotations

import unittest

import angr
from angr import claripy
from tests.common import minimal_project


class TestSymbolicTables(unittest.TestCase):
    def test_all_keys_and_one_value_per_key(self):
        state = minimal_project().factory.blank_state()
        base = 0x4000
        table = [(i * i + 7) % 251 for i in range(256)]
        state.memory.store(base, b"".join(v.to_bytes(4, "little") for v in table))
        x = claripy.BVS("index", 8)
        seen = []

        def observe(s):
            seen.append(set(s.inspect.attrs.address_concretization_result))

        state.inspect.b("address_concretization", when=angr.BP_AFTER, action=observe)
        addr = base + (claripy.ZeroExt(56, x) << 2)
        value = state.memory.load(addr, 4, endness=state.arch.memory_endness)
        self.assertEqual(seen, [set(range(base, base + 1024, 4))])
        self.assertFalse(state.solver.constraints)
        self.assertEqual(set(state.solver.eval_upto(value, 257)), set(table))
        for i in (0, 1, 127, 128, 255):
            self.assertEqual(state.solver.eval_upto(value, 2, extra_constraints=[x == i]), [table[i]])

    def test_inspector_can_restrict_the_domain(self):
        state = minimal_project().factory.blank_state()
        state.memory.store(0x4000, bytes(range(16)))
        x = claripy.BVS("index", 4)

        def restrict(s):
            s.inspect.attrs.address_concretization_result = [0x4000, 0x4006, 0x400F]

        state.inspect.b("address_concretization", when=angr.BP_AFTER, action=restrict)
        v = state.memory.load(0x4000 + claripy.ZeroExt(60, x), 1)
        self.assertEqual(set(state.solver.eval_upto(v, 17)), {0, 6, 15})
        self.assertEqual(set(state.solver.eval_upto(x, 17)), {0, 6, 15})
        self.assertFalse(state.solver.satisfiable(extra_constraints=[x == 1]))

    def test_two_reads_with_a_shared_variable(self):
        state = minimal_project().factory.blank_state()
        state.memory.store(0x4000, bytes(i * 2 for i in range(16)))
        state.memory.store(0x4100, bytes(15 - i for i in range(16)))
        word = claripy.BVS("word", 8)
        first = state.memory.load(0x4000 + claripy.ZeroExt(60, word[7:4]), 1)
        index = first[3:0] ^ word[3:0]
        result = state.memory.load(0x4100 + claripy.ZeroExt(60, index), 1)
        self.assertFalse(state.solver.constraints)
        self.assertEqual(set(state.solver.eval_upto(result, 17)), set(range(16)))
        for value in (0x00, 0x01, 0x75, 0xFF):
            expected = 15 - ((((value >> 4) * 2) ^ value) & 15)
            self.assertEqual(state.solver.eval_upto(result, 2, extra_constraints=[word == value]), [expected])

    def test_symbolic_store_keeps_each_possible_write(self):
        state = minimal_project().factory.blank_state(add_options={angr.options.SYMBOLIC_WRITE_ADDRESSES})
        state.memory.store(0x4000, bytes(8))
        key = claripy.BVS("key", 3)
        addr = 0x4000 + claripy.ZeroExt(61, key)
        state.memory.store(addr, claripy.BVV(0xAA, 8))
        row = state.memory.load(0x4000, 8)
        for i in range(8):
            expected = bytes(i) + b"\xaa" + bytes(7 - i)
            self.assertEqual(state.solver.eval(row, cast_to=bytes, extra_constraints=[key == i]), expected)


if __name__ == "__main__":
    unittest.main()
