#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "armel")

NUTTX = "nuttx_cortexm_stripped"
RIOT = os.path.join("decbench", "riot-os_hello-world_O2_stripped.elf")


class TestArmSystemRegisters(unittest.TestCase):
    @staticmethod
    def _decompile(binary: str, func_addr: int, window: int = 0x100) -> str:
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, binary), func_addr, window=window, call_tree_depth=1
        )
        dec = proj.analyses.Decompiler(cfg.functions[func_addr], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text

    @staticmethod
    def _assert_in_order(text: str, snippets: list[str]) -> None:
        pos = 0
        for snippet in snippets:
            pos = text.find(snippet, pos)
            assert pos != -1, f"{snippet} is missing or out of order:\n{text}"
            pos += len(snippet)

    def test_system_register_accesses_become_intrinsic_calls(self):
        # nxsched_process_scheduler in NuttX: mrs r4, basepri; movs r3, #0x80; msr basepri, r3; bl ...; uxtb r4, r4;
        # msr basepri, r4
        # the writes to basepri used to be removed as dead assignments
        # uxtb zero-extends the saved byte, which prints as char. (uint8_t) shows that whichever way a reader
        # extends char: angr reads it as signed, an ARM compiler as unsigned
        text = self._decompile(NUTTX, 0x80100F1)
        self._assert_in_order(
            text, ["= __get_BASEPRI();", "__set_BASEPRI(128);", "sub_80100d5()", "__set_BASEPRI((uint8_t)v"]
        )
        assert "basepri" not in text

    def test_interrupt_masking_becomes_intrinsic_calls(self):
        # sched_arch_idle in RIOT: bl pm_set_lowest; cpsie i; isb; cpsid i
        # cpsie and cpsid used to be dropped
        text = self._decompile(RIOT, 0x8000739)
        self._assert_in_order(text, ["sub_8000eb9()", "__enable_irq();", "__disable_irq();"])

    def test_barriers_become_intrinsic_calls(self):
        # pm_set in RIOT: mrs r2, primask; cpsid i; dsb sy; wfi; isb sy; msr primask, r2
        # VEX lifts each barrier into a fence, which used to be printed as an unsupported instruction
        text = self._decompile(RIOT, 0x8000CB5)
        self._assert_in_order(text, ["__disable_irq();", "__DSB();", "__ISB();", "__set_PRIMASK("])
        assert "unsupported" not in text

        # inode_addref in NuttX: dmb ish; ...; dmb ish
        text = self._decompile(NUTTX, 0x800C2F5)
        assert text.count("__DMB();") == 2

    def test_exclusive_accesses_become_dirty_helpers(self):
        # nxsem_trywait in NuttX: ldrex r3, [r4]; cmp r3, r5; bne ...; strex r2, r0, [r4]; dmb ish; cmp r2, #0
        # the ldrex and strex used to be unsupported statements, and the loaded value was never assigned
        text = self._decompile(NUTTX, 0x8004EDD)
        self._assert_in_order(text, ["= __load_exclusive(a0);", "__store_exclusive(a0, ", "__DMB();"])
        assert text.count("__load_exclusive(a0)") == 2 and text.count("__store_exclusive(a0, ") == 2
        assert "unsupported" not in text

    def test_exclusive_increment_loop_becomes_atomic_call(self):
        # inode_addref in NuttX: dmb ish; adds r0, #12; L: ldrex r3, [r0]; adds r3, #1; strex r2, r3, [r0];
        # cmp r2, #0; bne L; dmb ish
        text = self._decompile(NUTTX, 0x800C2F5)
        self._assert_in_order(text, ["__DMB();", "atomic_fetch_add(a0 + 3, 1);", "__DMB();"])
        assert "while" not in text
        assert "exclusive" not in text


if __name__ == "__main__":
    unittest.main()
