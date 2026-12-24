#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from angr.ailment.expression import Const
from angr.ailment.statement import Jump
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "armel")

SDRAM = os.path.join("decbench", "libopencm3_sdram_O2_noinline_stripped.elf")
MSC = "decbench_libopencm3_msc_O2_noinline_stripped.elf"
FREERTOS = "decbench_freertos_RTOSDemo_O2_noinline_stripped.out"
RIOT = os.path.join("decbench", "riot-os_hello-world_O2_stripped.elf")
NUCLEO = "Nucleo_read_hyperterminal.elf"
I2C = "i2c_master_read-nucleol152re.elf"


def decompile(binary: str, func_addr: int, window: int = 0x100) -> str:
    proj, cfg = load_project_with_scoped_cfg(
        os.path.join(test_location, binary), func_addr, window=window, call_tree_depth=1
    )
    dec = proj.analyses.Decompiler(cfg.functions[func_addr], cfg=cfg, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestThumbITBlockITEs(unittest.TestCase):
    def test_both_arms_modify_register(self):
        # usart_set_databits in libopencm3: cmp r1, #8; ite eq; biceq r3, #0x1000; orrne r3, #0x1000; str r3, [r0, #12]
        text = decompile(SDRAM, 0x8000D0D)
        text = text.replace("(unsigned int)", "")
        assert re.search(r"if \(a1 == 8\)\s+a0->field_c = a0->field_c & 0xffffefff;\s+else", text) is not None
        assert "a0->field_c = a0->field_c | 0x1000;" in text

    def test_both_arms_load_constant(self):
        # dwc_poll in libopencm3: cmp r0, #0; ite eq; moveq.w r0, #0x84000000; movne.w r0, #0x88000000
        text = decompile(MSC, 0x8001DF5, window=0x200)
        assert re.search(r"\? 0x88000000 : 0x84000000|\? 0x84000000 : 0x88000000", text) is not None

    def test_signed_modulo_power_of_two(self):
        # console_getc in libopencm3: rsbs r2, r3, #0; and r2, #0x7f; and r3, #0x7f; it pl; rsbpl r3, r2, #0
        text = decompile(SDRAM, 0x800020D)
        assert re.search(r"= \(int\)\(\w+ \+ 1\) % 128;", text) is not None
        assert "?" not in text

    def test_conditional_load(self):
        # usart_set_baudrate in libopencm3: cmp ip, r2; ldr r3, [r3]; itt eq; ldreq r3, [pc, #24]; ldreq r3, [r3]
        text = decompile(SDRAM, 0x8000CE1)
        assert re.search(r"\w+ == 0x40011000 \? ", text) is not None
        # the clock of the other USARTs is only replaced when the comparison holds
        assert "g_2000001c" in text and "g_20000020" in text

    def test_conditional_store(self):
        # uxListRemove in FreeRTOS: cmp r4, r3; it eq; streq r1, [r2, #4]
        text = decompile(FREERTOS, 0x18F5)
        assert re.search(r"if \(v\d+ == a0\)\n\s+v\d+->field_4 = v\d+;", text) is not None

    def test_conditional_store_of_conditional_value(self):
        # usb_standard_get_configuration in libopencm3: ldrh r1, [r3]; cmp r1, #1; itt hi; movhi r1, #1; strhhi r1, [r3]
        text = decompile(MSC, 0x8001491)
        assert re.search(r"if \(1 < \*a3\)\n\s+\*a3 = 1;", text) is not None

    def test_two_byte_it_instructions_form_if_else(self):
        # sched_set_status in RIOT: ldr r4, [r3]; cmp r3, r4; itete eq; moveq r3, #0; ldrne r4, [r4];
        # streq.w r3, [r2, r5, lsl #2]; strne r4, [r3]
        text = decompile(RIOT, 0x8000299)
        assert (
            re.search(r"if \((v\d+) == \*\1\)\n\s+g_2000026c\[\w+\] = 0;\n\s+else\n\s+\*\1 = [^;?]+;", text) is not None
        )
        assert "?" not in text

    def test_arms_at_the_same_address_keep_the_condition(self):
        # us_ticker_set_interrupt: cmp r0, #0; ittt le; ldrle r2, [r3, #0x14]; orrle r2, #2; strle r2, [r3, #0x14]
        # the two arms of the 2-byte ldrle only differ in the block index
        text = decompile(NUCLEO, 0x80020ED)
        assert re.search(r"if \(.* <= 0\)\n\s+(\w+) = \1 \| 2;", text) is not None

    def test_condition_of_store_in_two_byte_it_block(self):
        # HAL_I2C_EnableListen_IT in STM32Cube: lsls r2, r2, #0x1f; ittt pl; ldrpl r2, [r3]; orrpl r2, r2, #1;
        # strpl r2, [r3]
        text = decompile(I2C, 0x8001AC1)
        assert re.search(r"if \(!\(\*(v\d+) & 1\)\)\n\s+\*\1 = \*\1 \| 1;", text) is not None

    def test_block_after_an_it_block_keeps_its_jump(self):
        # HAL_I2C_ER_IRQHandler: ittt eq; ldreq r2, [r3]; orreq r2, #0x200; streq r2, [r3] ends a block, and the next
        # block already exists when the IT block becomes a diamond
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, I2C), 0x8002411, window=0x200, call_tree_depth=1
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x8002411], cfg=cfg, fail_fast=True)
        assert dec.clinic is not None and dec.clinic.cc_graph is not None
        graph = dec.clinic.cc_graph
        for block in graph:
            succs = [succ.addr for succ in graph.successors(block)]
            jump = block.statements[-1] if block.statements else None
            if succs and isinstance(jump, Jump) and isinstance(jump.target, Const):
                assert succs == [jump.target.value], block

    def test_block_after_an_it_block_is_not_a_loop(self):
        # I2C_ITError in STM32Cube: the IT block falls through to 0x8001c70, which is also the target of a branch
        text = decompile(I2C, 0x8001C41, window=0x200)
        assert re.search(r"!= 96 && .* >= 0\)\n\s+a0->field_3d = 32;\n\s+a0->field_30 = 0;", text) is not None
        assert "LABEL_8001c71" not in text

    def test_tail_call_after_conditional_vfp_load(self):
        # cmp r0, #0; it gt; vldrgt s0, [r1]; adds r0, #1; b.w 0x1041
        # LibVEX lifts vldrgt with a conditional exit that skips the load
        code = bytes.fromhex("0028c8bf91ed000a013000f019b8").ljust(0x40, b"\0")
        # 0x1041: str r0, [r1]; bx lr
        code += bytes.fromhex("08607047").ljust(0x20, b"\0")
        # 0x1061: push {r3, lr}; bl 0x1041; pop {r3, pc}
        code += bytes.fromhex("08b5fff7edff08bd")
        proj = angr.load_shellcode(code, "ARMCortexM", load_address=0x1000)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x1001, 0x1041, 0x1061], force_smart_scan=False)
        dec = proj.analyses.Decompiler(cfg.functions[0x1001], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert re.search(r"\bsub_1041\(a0 \+ 1\b", dec.codegen.text) is not None

    def test_two_it_blocks_on_one_condition(self):
        # HAL_I2C_ER_IRQHandler in STM32Cube: lsls r0, r5, #0x17; itttt mi; ldrmi r2, [r4, #0x40]; orrmi r2, r2, #1;
        # strmi r2, [r4, #0x40]; mvnmi r2, #0x100; it mi; strmi r2, [r3, #0x14]
        text = decompile(I2C, 0x8002411, window=0x200)
        assert re.search(r"a0->field_40 = a0->field_40 \| 1;\n\s+v\d+->field_14 = 0xfffffeff;\n\s+}", text) is not None

    def test_flag_helper_conditions_in_two_arms(self):
        # _vfprintf_r in RIOT: cmp r2, #0x6f; ite ne; movne.w lr, #0xa; moveq.w lr, #8
        # LibVEX does not know the entry ITSTATE of this block and leaves both conditions as flag helpers
        text = decompile(RIOT, 0x80025A5, window=0x400)
        assert re.search(r"lr = \(\w+ != 111 \? 10 : 8\);", text) is not None

    def test_register_shift_stays_an_expression(self):
        # nvic_enable_irq in libopencm3: movs r2, #1; lsls r2, r0; str r2, [r3]
        text = decompile(SDRAM, 0x8000E95)
        assert "1 << " in text
        assert "if (" not in text


if __name__ == "__main__":
    unittest.main()
