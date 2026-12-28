#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.factory.block"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring
class TestBlockDelaySlot(unittest.TestCase):
    def test_vex_after_vex_nostmt_keeps_the_final_branch(self):
        # The block at 0x545630 in mips/libc.so.6 ends with `jr $t9` at 0x545660 and its delay slot at 0x545664
        proj = angr.Project(
            os.path.join(test_location, "mips", "libc.so.6"), auto_load_libs=False, translation_cache=False
        )
        for order in [("vex",), ("vex", "vex_nostmt"), ("vex_nostmt", "vex"), ("instructions", "vex")]:
            with self.subTest(order=order):
                block = proj.factory.block(0x545630, size=56)
                for name in order:
                    getattr(block, name)
                assert block.vex.size == block.vex_nostmt.size == block.size == 56
                assert block.vex.instructions == block.instructions == len(block.capstone.insns) == 14
                assert list(block.instruction_addrs)[-2:] == [0x545660, 0x545664]
                assert block.vex.default_exit_target is None


if __name__ == "__main__":
    unittest.main()
