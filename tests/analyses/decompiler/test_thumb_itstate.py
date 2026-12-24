#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

I2C = "i2c_master_read-nucleol152re.elf"
NUCLEO = "Nucleo_read_hyperterminal.elf"
EFM32 = "efm32gg.elf"


# pylint: disable=missing-class-docstring, no-self-use
class TestThumbITState(unittest.TestCase):
    def test_no_stale_itstate_at_thumb_function_entry(self):
        # timeMemEffect() directly follows isTimeMemDone.isra.0(), which ends inside an IT block. LibVEX used to carry
        # that IT state into timeMemEffect()'s entry block, which made the decompiler emit a condition check and a
        # branch over the first instruction.
        bin_path = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x800BB11, window=0x400)

        func = cfg.functions[0x800BB11]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert "armg_calculate_condition" not in text
        assert "itstate" not in text
        assert "LABEL_0x800bb15" not in text

        # the real function body is still there
        assert "timeMemEffect(" in text
        assert len(text.splitlines()) >= 200

    def test_itstate_clears_do_not_hide_jump_only_blocks(self):
        # sensfusion6UpdateQImpl() starts with `if (!(ax == 0.0f && ay == 0.0f && az == 0.0f))`. Each `b` that joins
        # the chain is lifted as `itstate = 0; itstate = 0; goto`, so Clinic used to keep these trampolines, Phoenix
        # could not match the short-circuit condition, and the quaternion update after the if was duplicated.
        bin_path = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x802A3C1, window=0x400, expand_call_tree=False)

        func = cfg.functions[0x802A3C1]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None and dec.clinic is not None
        print_decompilation_result(dec)

        assert 0x802A565 not in {node.addr for node in dec.clinic.graph.nodes}

        text = dec.codegen.text
        assert "||" in text
        assert "goto" not in text
        # accelerometer normalisation and quaternion normalisation; the latter is not duplicated
        assert text.count("invSqrt(") == 2
        assert text.count("return") == 1

    def test_virtualized_edge_from_one_armed_condition_keeps_its_goto(self):
        # owRead(): the final owSyslinkTransfer() failure edge is virtualized after the ITE matcher has folded the
        # cbz into a one-armed ConditionNode. _virtualize_edge() used to see the jump inside that arm, assume it
        # already went to the target, and emit nothing, silently dropping the `return false` path.
        bin_path = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x8016E45, window=0x400, expand_call_tree=False)

        func = cfg.functions[0x8016E45]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert text.count("owSyslinkTransfer(") == 2
        # five ways out of the body: nothing to read, bulk-transfer failure, bulk-transfer completion,
        # final-transfer failure, final-transfer completion
        exits = sum(len(re.findall(rf"\b{kw}\b", text)) for kw in ("break", "return", "goto"))
        assert exits >= 5, text

    def test_stale_itstate_guards_on_every_instruction_of_a_block(self):
        # cos_approx() (betaflight, O0) is preceded by a `b.w` whose second halfword decodes as an IT instruction, so
        # LibVEX guards every instruction of the block with the (stale) ITSTATE. Only the guard on the first
        # instruction used to be removed; the ones on the call and the return stayed as `if (!1) goto`.
        bin_path = os.path.join(test_location, "armel", "decbench_betaflight_STM32F405_O0_stripped.elf")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x8016C85, window=0x400, expand_call_tree=False)

        func = cfg.functions[0x8016C85]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert "goto" not in text
        assert "LABEL_" not in text
        assert "if (" not in text
        assert "sub_8016bad(" in text
        assert text.count("return") == 1

    def _decompile(self, binary: str, func_addr: int, *callees: int) -> str:
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "armel", binary),
            func_addr,
            extra_func_addrs=callees,
            window=0x100,
            expand_call_tree=False,
        )
        dec = proj.analyses.Decompiler(cfg.functions[func_addr], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert "itstate" not in dec.codegen.text
        assert "_ccall" not in dec.codegen.text
        return dec.codegen.text

    def test_stale_itstate_in_relifted_block(self):
        # wait_ms: mov.w r3, #0x3e8; mul r0, r3, r0; b.w wait_us
        # Clinic used to lift the block again without clearing ITSTATE when it rewrote the ITEs of the block
        for binary, func_addr, callee in ((I2C, 0x8003CE1, 0x8003CB1), (NUCLEO, 0x8002869, 0x8002839)):
            with self.subTest(binary=binary):
                text = self._decompile(binary, func_addr, callee)
                assert "wait_us(a0 * 1000);" in text
                assert "if (" not in text

    def test_stale_itstate_that_is_read_twice(self):
        # push {r4, lr}; mrs r4, basepri; movs r3, #0x80; msr basepri, r3; bl 0x800065d
        # PyVEX lifts mrs and msr on its own, and the code after them reads the ITSTATE that the first guard wrote
        text = self._decompile("nuttx_cortexm_stripped", 0x8000695, 0x800065D)
        assert "sub_800065d(" in text
        assert "if (" not in text and "goto" not in text

    def test_stale_itstate_does_not_hide_tail_call(self):
        # mbed::Serial::_getc() and operator delete are a single `b.w`
        text = self._decompile(I2C, 0x80037C7, 0x800399D)
        assert "mbed::SerialBase::_base_getc(a0" in text
        text = self._decompile(NUCLEO, 0x8000A15, 0x8000A0D)
        assert "operatordelete[](" in text

    def test_stale_itstate_does_not_hide_conditional_return(self):
        # __floatunsisf ends with movs.w ip, r0; it eq; bxeq lr
        text = self._decompile(I2C, 0x800E0A5)
        assert re.search(r"if \(a0\)\n\s+goto LABEL_0x800e0bd;\n\s+return a0;", text) is not None
        # teq.w r2, #0; ite ne; teqne r3, #0xff000000; bxeq lr; push {r4, r5, lr}
        text = self._decompile(EFM32, 0x693B)
        assert re.search(r"if \(.*a2.*a3 \^ 0xff000000.*\)\n\s+goto LABEL_0x6947;", text) is not None
        assert "return a0;" in text

    def test_itstate_is_clear_after_a_complete_it_block(self):
        # __b2d: the block at 0x800b0da follows a complete `ite lo` block
        text = self._decompile(I2C, 0x800B049)
        assert "// cc_" not in text
        # gpio_mode: tst r1, #0x10; ite ne; strne r2, [r3, #0x10]; streq r2, [r3, #0x14]
        # the next block is strb r1, [r4, #4]; pop {r4, r5, r6}; b.w pin_mode
        text = self._decompile(EFM32, 0xE79, 0x1671)
        assert re.search(r"\bpin_mode\(\w+, \w+\b", text) is not None
        # the saved registers are restored unconditionally
        assert "[bp-" not in text

    def test_itstate_is_clear_after_a_conditional_branch(self):
        # syncReg: ldr r2, [r3, #0x54]; lsls r2, r2, #0x1f; bmi end; loop: ldr r2, [r3, #0x50]; tst r0, r2; bne loop
        text = self._decompile(EFM32, 0x381)
        assert re.search(r"while \(a0 & \*\(int \*\)0x400c8050\);", text) is not None


if __name__ == "__main__":
    unittest.main()
