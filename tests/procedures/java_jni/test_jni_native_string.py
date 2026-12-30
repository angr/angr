# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr.procedures.java_jni import JNISimProcedure


class _DummyJNIStringProc(JNISimProcedure):
    return_ty = "reference"


class TestJNINativeString(unittest.TestCase):
    def _make_proc(self) -> tuple[angr.Project, angr.SimState, _DummyJNIStringProc]:
        proj = angr.load_shellcode(b"\xc3", arch="AMD64", load_address=0x400000)
        state = proj.factory.blank_state()
        proc = _DummyJNIStringProc(project=proj)
        proc.state = state
        return proj, state, proc

    def test_store_concrete_string_allocates_bytes_and_terminates_at_end(self):
        proj, state, proc = self._make_proc()
        sentinel_addr = 8 * 8
        state.memory.store(sentinel_addr, claripy.BVV(0xAA, 8))

        addr = proc._store_string_in_native_memory(claripy.StringV("SOSNEAKY"))
        self.assertIsNotNone(proj.loader.find_object_containing(addr))
        self.assertEqual(proc._load_string_from_native_memory(claripy.BVV(addr, 64)), "SOSNEAKY")
        self.assertEqual(state.solver.eval(state.memory.load(addr + 8, 1)), 0)
        # Must not clobber low virtual address `length` (0x40) with NUL
        self.assertEqual(state.solver.eval(state.memory.load(sentinel_addr, 1)), 0xAA)

    def test_store_unbounded_symbolic_string_uses_buf_symbolic_bytes_in_zero_backed_extern(self):
        proj, state, proc = self._make_proc()
        sym_str = claripy.StringS("cmd_line_arg")
        state.solver.add(sym_str != claripy.StringV(""))

        addr = proc._store_string_in_native_memory(sym_str)
        buf_len = state.libc.buf_symbolic_bytes
        self.assertIsNotNone(proj.loader.find_object_containing(addr))
        self.assertEqual(state.solver.eval(state.memory.load(addr + buf_len, 1)), 0)

        target = b"SOSNEAKY\x00"
        loaded = state.memory.load(addr, len(target))
        self.assertTrue(state.solver.satisfiable(extra_constraints=(loaded == claripy.BVV(target),)))
        state.solver.add(loaded == claripy.BVV(target))
        self.assertEqual(proc._load_string_from_native_memory(claripy.BVV(addr, 64)), "SOSNEAKY")

    def test_store_fixed_and_zero_length_symbolic_strings(self):
        _, state, proc = self._make_proc()

        fixed_str = claripy.StringS("fixed_len_arg")
        state.solver.add(claripy.StrLen(fixed_str) == 5)
        addr_fixed = proc._store_string_in_native_memory(fixed_str)
        self.assertTrue(state.memory.load(addr_fixed, 5).symbolic)
        self.assertFalse(state.memory.load(addr_fixed + 5, 1).symbolic)
        self.assertEqual(state.solver.eval(state.memory.load(addr_fixed + 5, 1)), 0)

        empty_sym = claripy.StringS("zero_len_arg")
        state.solver.add(claripy.StrLen(empty_sym) == 0)
        explicit_buf = proc._allocate_native_memory(size=4)
        state.memory.store(explicit_buf, claripy.BVV(b"ABCD"))
        ret_addr = proc._store_string_in_native_memory(empty_sym, addr=claripy.BVV(explicit_buf, 64))
        self.assertEqual(ret_addr, explicit_buf)
        self.assertEqual(state.solver.eval(state.memory.load(explicit_buf, 1)), 0)
        self.assertEqual(state.solver.eval(state.memory.load(explicit_buf + 1, 1)), ord("B"))


if __name__ == "__main__":
    unittest.main()
