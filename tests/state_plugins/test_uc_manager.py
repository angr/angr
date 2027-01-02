# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr.errors import SimUCManagerAllocationError


class TestUCManager(unittest.TestCase):
    def test_copy_preserves_ast_alloc_depth_and_allows_assign(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        state = proj.factory.blank_state(addr=0x400000)

        sym_ptr = claripy.BVS("uc_ptr", 64)
        state.uc_manager.set_alloc_depth(sym_ptr, 1)
        self.assertEqual(state.uc_manager.get_alloc_depth(sym_ptr), 1)

        forked = state.copy()
        self.assertEqual(forked.uc_manager.get_alloc_depth(sym_ptr), 1)

        region_ptr = forked.uc_manager.assign(sym_ptr)
        region_addr = forked.solver.eval(region_ptr)
        self.assertEqual(forked.uc_manager.get_alloc_depth(region_addr), 1)

    def test_copy_isolates_sibling_alloc_depths_and_regions(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        base = proj.factory.blank_state(addr=0x400000)

        sym_root = claripy.BVS("uc_root", 64)
        base.uc_manager.set_alloc_depth(sym_root, 0)

        branch_a = base.copy()
        branch_b = base.copy()

        ptr_a = branch_a.uc_manager.assign(sym_root)
        addr_a = branch_a.solver.eval(ptr_a)
        sym_child = claripy.BVS("uc_child", 64)
        branch_a.uc_manager.set_alloc_depth(sym_child, 2)

        self.assertEqual(branch_a.uc_manager.get_alloc_depth(addr_a), 0)
        self.assertIsNone(branch_b.uc_manager.get_alloc_depth(addr_a))
        self.assertIsNone(branch_b.uc_manager.get_alloc_depth(sym_child))
        self.assertEqual(branch_b.uc_manager.get_alloc_depth(sym_root), 0)

    def test_copy_preserves_custom_limits_and_enforces_cap(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        state = proj.factory.blank_state(addr=0x400000)
        state.uc_manager._max_alloc_depth = 2
        state.uc_manager._region_size = 0x2000

        sym_deep = claripy.BVS("uc_deep", 64)
        state.uc_manager.set_alloc_depth(sym_deep, 3)

        copied = state.copy()
        self.assertEqual(copied.uc_manager._max_alloc_depth, 2)
        self.assertEqual(copied.uc_manager._region_size, 0x2000)
        with self.assertRaises(SimUCManagerAllocationError):
            copied.uc_manager.assign(sym_deep)


if __name__ == "__main__":
    unittest.main()
