#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import logging
import os
import unittest

import angr
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Extract,
    Insert,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.expression_narrower import EffectiveSizeExtractor
from tests.common import WORKER, bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

l = logging.getLogger(__name__)


class TestNarrowingExpressions(unittest.TestCase):
    def test_insert_base_is_a_full_width_use(self):
        # the base of an Insert is consumed at full width: every byte outside the inserted range is
        # preserved into the result. EffectiveSizeExtractor used to skip the base entirely, so a vvar
        # whose only other uses were narrow (e.g. an ah-style Extract) was narrowed below the width
        # of the Insert base and zero-extended back, destroying the preserved bytes:
        #     v1 = a0->field_10; a0->field_10 = _INSERT(v1, 1, v1 & 239);   // v1 narrowed to char
        # instead of the full-width read-modify-write of field_10.
        base = VirtualVariable(1, 44, 64, VirtualVariableCategory.REGISTER, oident=16)
        ah_vvar = VirtualVariable(4, 44, 64, VirtualVariableCategory.REGISTER, oident=16)
        ah_read = Extract(3, 8, ah_vvar, Const(5, 1, 64), "Iend_LE")
        value = BinaryOp(2, BinaryOpKind.And, [ah_read, Const(6, 239, 8)], False, bits=8)
        dst = VirtualVariable(7, 48, 64, VirtualVariableCategory.REGISTER, oident=16)
        stmt = Assignment(9, dst, Insert(8, base, Const(10, 1, 64), value, "Iend_LE"))

        walker = EffectiveSizeExtractor()
        walker.walk_statement(stmt)

        occurrences = walker.vvar_effective_bits[44]
        # the Insert-base occurrence must be recorded as a full-width use...
        assert occurrences[base.idx] == (0, 64)
        # ...while the byte-1 Extract occurrence stays narrow
        assert occurrences[ah_vvar.idx] == (8, 16)
        assert 44 in walker.vvars_used_as_insert_base

    def test_zeroing_upper_register_lane_reads_only_lower_lane(self):
        # i386 movsd into xmm0 writes a zero into the upper 8 bytes: v1 = Insert(v0, 8, 0<64>). Only the low 8
        # bytes of v0 survive into v1, so this use must not keep a 16-byte phi web from being narrowed to 8 bytes
        base = VirtualVariable(1, 44, 128, VirtualVariableCategory.REGISTER, oident=160)
        dst = VirtualVariable(3, 48, 128, VirtualVariableCategory.REGISTER, oident=160)
        stmt = Assignment(5, dst, Insert(4, base, Const(2, 8, 64), Const(6, 0, 64), "Iend_LE"))

        walker = EffectiveSizeExtractor()
        walker.walk_statement(stmt)
        assert walker.vvar_effective_bits[44] == {base.idx: (0, 64)}

    def test_upper_stack_argument_store_keeps_the_slot_width(self):
        # A high-word store to a stack argument followed by an eight-byte copy needs the entire slot.
        slot = (VirtualVariableCategory.STACK, 48)
        base = VirtualVariable(1, 44, 64, VirtualVariableCategory.PARAMETER, oident=slot)
        dst = VirtualVariable(3, 48, 64, VirtualVariableCategory.STACK, oident=48)
        for word in (0, 113):
            with self.subTest(word=word):
                stmt = Assignment(5, dst, Insert(4, base, Const(2, 4, 64), Const(6, word, 32), "Iend_LE"))
                walker = EffectiveSizeExtractor()
                walker.walk_statement(stmt)
                assert walker.vvar_effective_bits[44] == {base.idx: (0, 64)}

    def test_shared_node_keeps_widest_use(self):
        # v + Conv(8->32, Conv(32->8, v)) where both occurrences of v are the same AIL node (same idx): the
        # narrow use must not hide the full-width one
        v = VirtualVariable(1, 44, 32, VirtualVariableCategory.REGISTER, oident=16)
        low_byte = Convert(3, 8, 32, False, Convert(2, 32, 8, False, v))
        dst = VirtualVariable(5, 48, 32, VirtualVariableCategory.REGISTER, oident=16)
        stmt = Assignment(6, dst, BinaryOp(4, BinaryOpKind.Add, [low_byte, v], False, bits=32))

        walker = EffectiveSizeExtractor()
        walker.walk_statement(stmt)
        assert walker.vvar_effective_bits[44] == {v.idx: (0, 32)}

    def test_floating_point_arithmetic_uses_its_operands_at_full_width(self):
        # the low half of an integer product depends only on the low halves of the operands; the low half of a
        # floating-point product depends on every bit of them
        for op, expected in ((BinaryOpKind.Mul, (0, 32)), (BinaryOpKind.MulF, (0, 64))):
            v = VirtualVariable(1, 44, 64, VirtualVariableCategory.REGISTER, oident=16)
            w = VirtualVariable(2, 45, 64, VirtualVariableCategory.REGISTER, oident=24)
            product = BinaryOp(3, op, [v, w], False, bits=64)
            dst = VirtualVariable(5, 48, 32, VirtualVariableCategory.REGISTER, oident=32)
            stmt = Assignment(7, dst, Extract(4, 32, product, Const(6, 0, 64), "Iend_LE"))

            walker = EffectiveSizeExtractor()
            walker.walk_statement(stmt)
            assert walker.vvar_effective_bits[44] == {v.idx: expected}, op

    def test_narrowing_expressions_after_making_callsite_only(self):
        # narrowing expressions before making callsites may incorrectly remove some definitions that the calls use
        # in this test case, the definition of ecx at block 0x4066E5 will be replaced by cl, but ecx is actually used
        # by the call at 0x4066F8
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "131252a8059fdbb12d77cd4711e597c45bb48e6d4bc3ddc808697a5e0488ff2c"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(
            show_progressbar=not WORKER,
            fail_fast=True,
            normalize=True,
            start_at_entry=False,
            regions=[(0x406480, 0x406480 + 5000)],
        )

        func = cfg.functions[0x406480]
        assert func is not None
        dec = proj.analyses.Decompiler(func, cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        # should not crash!


if __name__ == "__main__":
    unittest.main()
