# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr import sim_options as o
from angr.state_plugins import unicorn_engine


class _BlockingCustomAnnotation(claripy.Annotation):
    @property
    def eliminatable(self) -> bool:
        return False

    @property
    def relocatable(self) -> bool:
        return False


class TestUnicornRegionAnnotation(unittest.TestCase):
    def test_process_value_allows_region_annotation_and_blocks_unknown(self):
        proj = angr.load_shellcode(b"\x90", arch="AMD64", load_address=0x400000)
        state = proj.factory.blank_state(
            addr=0x400000,
            add_options=o.unicorn | {o.UNICORN_SYM_REGS_SUPPORT},
        )

        reg_ann = claripy.annotation.RegionAnnotation("uc_buf_0", 0xD0000000)
        concrete_ptr = claripy.BVV(0xD0000000, 64).annotate(reg_ann)
        self.assertIs(state.unicorn._process_value(concrete_ptr, "reg"), concrete_ptr)
        self.assertIs(state.unicorn._process_value(concrete_ptr, "mem"), concrete_ptr)

        sym_field = claripy.BVS("uc_field", 64).annotate(reg_ann)
        state.unicorn.never_concretize.add(next(iter(sym_field.variables)))
        self.assertIs(state.unicorn._process_value(sym_field, "reg"), sym_field)
        self.assertIsNone(state.unicorn._process_value(sym_field, "mem"))

        blocked = claripy.BVV(0x1234, 64).annotate(_BlockingCustomAnnotation())
        self.assertIsNone(state.unicorn._process_value(blocked, "reg"))

    @unittest.skipUnless(
        getattr(getattr(unicorn_engine, "unicornlib", None), "available", True),
        "unicorn is not available",
    )
    def test_unicorn_executes_with_region_annotated_registers(self):
        # 0x400000: add rax, 4; jmp 0x400006 | 0x400006: nop
        code = b"\x48\x83\xc0\x04\xeb\x00\x90"
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x400000)
        state = proj.factory.blank_state(
            addr=0x400000,
            add_options=o.unicorn
            | {
                o.UNICORN_SYM_REGS_SUPPORT,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        reg_ann = claripy.annotation.RegionAnnotation("uc_region_rax", 0xD0001000)
        state.regs.rax = claripy.BVV(0xD0001000, 64).annotate(reg_ann)
        sym_rbx = claripy.BVS("sym_rbx", 64).annotate(reg_ann)
        state.unicorn.never_concretize.update(sym_rbx.variables)
        state.regs.rbx = sym_rbx

        succ = proj.factory.successors(state, extra_stop_points={0x400006})
        self.assertEqual(succ.sort, "Unicorn")
        out = succ.flat_successors[0]
        self.assertEqual(out.addr, 0x400006)
        self.assertEqual(out.solver.eval(out.regs.rax), 0xD0001004)


if __name__ == "__main__":
    unittest.main()
