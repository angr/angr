#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr import ailment
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, ConditionalJump, Return, SideEffectStatement, Store
from angr.analyses.decompiler.ail_simplifier import _possible_bits
from angr.analyses.decompiler.presets.vm import vm_simplification_options
from angr.knowledge_plugins.functions import Function


class TestFlagBitsIntoConditions(unittest.TestCase):
    """
    AILSimplifier rewrites a branch test of the bits of a materialized flags value to the terms that may set the bits.
    """

    def setUp(self):
        self.proj = angr.load_shellcode(b"\xc3", "AMD64")
        self.idx = iter(range(100, 1_000_000))
        self.x = VirtualVariable(next(self.idx), 1, 32, VirtualVariableCategory.STACK, oident=-24)

    def _c(self, v, bits):
        return Const(next(self.idx), v, bits)

    def _op(self, op, a, b, bits):
        return BinaryOp(next(self.idx), op, [a, b], False, bits=bits)

    def _flag(self, cond, shift):
        b = Convert(next(self.idx), 1, 64, False, cond)
        return b if shift == 0 else self._op(BinaryOpKind.Mul, b, self._c(1 << shift, 64), 64)

    def _flags(self):
        # build the rflags of `cmp x, 5` in the form that the ccall rewriter emits
        diff = self._op(BinaryOpKind.Sub, self.x, self._c(5, 32), 32)
        low = self._op(BinaryOpKind.Xor, Convert(next(self.idx), 32, 8, False, diff), self._c(0, 8), 8)
        lookup = self._op(BinaryOpKind.Shr, self._c(38505, 64), self._op(BinaryOpKind.And, low, self._c(15, 8), 8), 64)
        pf = self._op(BinaryOpKind.Mul, self._op(BinaryOpKind.And, lookup, self._c(1, 64), 64), self._c(4, 64), 64)
        af = self._op(BinaryOpKind.And, self._op(BinaryOpKind.Xor, diff, self.x, 32), self._c(16, 32), 32)
        af = Convert(next(self.idx), 32, 64, False, af)
        terms = [
            self._flag(self._op(BinaryOpKind.CmpLT, self.x, self._c(5, 32), 1), 0),
            pf,
            af,
            self._flag(self._op(BinaryOpKind.CmpEQ, self.x, self._c(5, 32), 1), 6),
            self._flag(self._op(BinaryOpKind.CmpLT, diff, self._c(0, 32), 1), 7),
        ]
        value = terms[0]
        for t in terms[1:]:
            value = self._op(BinaryOpKind.Or, value, t, 64)
        return value

    def _cond(
        self,
        mask,
        vm_deobfuscation=True,
        test=None,
        negated=False,
        slot_escapes=None,
        before=(),
        after=(),
        value=None,
    ):
        if slot_escapes is None:
            flags = VirtualVariable(next(self.idx), 2, 64, VirtualVariableCategory.TMP, oident=2)
            use = lambda: VirtualVariable(next(self.idx), 2, 64, VirtualVariableCategory.TMP, oident=2)
        else:
            # the flags value lives in a stack slot
            flags = VirtualVariable(next(self.idx), 2, 64, VirtualVariableCategory.STACK, oident=-0x40)
            use = lambda: VirtualVariable(next(self.idx), 2, 64, VirtualVariableCategory.STACK, oident=-0x40)
        if test is None:
            test = self._op(
                BinaryOpKind.CmpEQ,
                self._op(BinaryOpKind.And, Convert(next(self.idx), 64, 32, False, use()), self._c(mask, 32), 32),
                self._c(0, 32),
                1,
            )
        else:
            test = test(use)
        if value is None:
            value = self._flags()
        if negated:
            value = UnaryOp(next(self.idx), UnaryOpKind.BitwiseNeg, value, bits=64)
        head = Block(
            0x401000,
            0x10,
            statements=[
                *before,
                Assignment(0, flags, value, ins_addr=0x401000),
                # the VM saves the flags in its context, and this second use keeps the definition a variable
                Store(1, self._c(0x500000, 64), use(), 8, "Iend_LE", ins_addr=0x401004),
                *([] if not slot_escapes else [self._escape()]),
                *after,
                ConditionalJump(3, test, self._c(0x402000, 64), self._c(0x403000, 64), ins_addr=0x401008),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        for addr in (0x402000, 0x403000):
            graph.add_edge(head, Block(addr, 1, statements=[Return(0, [], ins_addr=addr)], idx=0))
        simp = self.proj.analyses.AILSimplifier(
            Function(self.proj.kb.functions, 0x401000),
            func_graph=graph,
            ail_manager=ailment.Manager(),
            remove_dead_memdefs=False,
            simplification_options=vm_simplification_options() if vm_deobfuscation else None,
        )
        return next(b for b in simp.func_graph if b.addr == 0x401000).statements[-1]

    def _escape(self, offset=-0x40):
        # a call that receives the address of a stack slot, which is the slot of the flags value by default
        addr = StackBaseOffset(next(self.idx), 64, offset)
        return SideEffectStatement(
            next(self.idx), Call(next(self.idx), "f", args=[addr], bits=64), ins_addr=0x401006
        )

    def _pointer_store(self):
        ptr = VirtualVariable(next(self.idx), 5, 64, VirtualVariableCategory.REGISTER, oident=72)
        return Store(next(self.idx), ptr, self._c(0, 32), 4, "Iend_LE", ins_addr=0x401007)

    def test_terms_of_a_register_flags_value_read_a_written_stack_slot(self):
        # the terms read x, and a call that receives the address of x runs between the definition and the branch
        for negated in (False, True):
            cond = str(self._cond(64, negated=negated, after=[self._escape(-24)]).condition)
            assert "vvar_2" in cond and "CmpEQ 5" not in cond
        # a call that receives the address of an incoming argument does not write x
        cond = str(self._cond(64, after=[self._escape(0x10)]).condition)
        assert "vvar_2" not in cond and "CmpEQ 5" in cond

    def test_terms_read_a_stack_slot_written_through_a_pointer(self):
        # the address of x escaped before the definition, and a store through a pointer may write x before the branch
        cond = str(self._cond(64, before=[self._escape(-24)], after=[self._pointer_store()]).condition)
        assert "vvar_2" in cond and "CmpEQ 5" not in cond
        # a write before the definition does not matter, because the definition reads x after the write
        cond = str(self._cond(64, before=[self._escape(-24), self._pointer_store()]).condition)
        assert "vvar_2" not in cond and "CmpEQ 5" in cond

    def test_flags_in_a_stack_slot(self):
        cond = str(self._cond(64, slot_escapes=False).condition)
        assert "vvar_2" not in cond and "CmpEQ 5" in cond
        # a call may write the slot between the definition and the branch
        cond = str(self._cond(64, slot_escapes=True).condition)
        assert "vvar_2" in cond and "CmpEQ 5" not in cond

    def test_possible_bits_of_mul_by_zero(self):
        # a Mul by 0 is not a shift, because `bit_length() - 1` is -1
        bits = _possible_bits(self._op(BinaryOpKind.Mul, self.x, self._c(0, 32), 32))
        assert bits == 0xFFFFFFFF

    def _cmpf(self):
        a = VirtualVariable(next(self.idx), 6, 64, VirtualVariableCategory.REGISTER, oident=224)
        b = VirtualVariable(next(self.idx), 7, 64, VirtualVariableCategory.REGISTER, oident=256)
        return BinaryOp(next(self.idx), BinaryOpKind.CmpF, [a, b], False, bits=32)

    def test_possible_bits_of_comparisons(self):
        assert _possible_bits(self._cmpf()) == 0x45
        cmpord = BinaryOp(next(self.idx), BinaryOpKind.CmpORD, [self.x, self._c(0, 32)], False, bits=32)
        assert _possible_bits(cmpord) == 0xE
        assert _possible_bits(self._op(BinaryOpKind.CmpEQ, self.x, self._c(5, 32), 1)) == 1

    def test_flag_test_of_a_cmpf_term_reads_the_cmpf_term(self):
        # CmpF may set bit 6, so `v & 64` reads the CmpF term
        value = self._op(
            BinaryOpKind.Or,
            Convert(next(self.idx), 32, 64, False, self._cmpf()),
            self._flag(self._op(BinaryOpKind.CmpEQ, self.x, self._c(5, 32), 1), 7),
            64,
        )
        for negated in (False, True):
            cond = str(self._cond(64, negated=negated, value=value).condition)
            assert "CmpF" in cond and "CmpEQ 5" not in cond

    def test_zero_flag_test_reads_its_term(self):
        cond = str(self._cond(64).condition)
        assert "vvar_2" not in cond
        assert "CmpEQ 5" in cond and "CmpLT" not in cond and "38505" not in cond

    def test_stock_flag_test_reads_the_flags_value(self):
        cond = str(self._cond(64, vm_deobfuscation=False).condition)
        assert "vvar_2" in cond and "CmpEQ 5" not in cond

    def test_sign_flag_test_reads_its_term(self):
        cond = str(self._cond(128).condition)
        assert "vvar_2" not in cond and "CmpLT 0" in cond and "CmpEQ 5" not in cond

    def test_parity_flag_test_reads_its_term(self):
        # The lookup of PF shifts by a variable amount. The `& 1` of the lookup still confines PF to one bit.
        cond = str(self._cond(4).condition)
        assert "vvar_2" not in cond and "38505" in cond and "CmpEQ 5" not in cond

    def test_complemented_zero_flag_test_reads_its_term(self):
        # `v = ~flags` keeps the complement of every term, so a test of bit 6 reads the complement of ZF
        cond = str(self._cond(64, negated=True).condition)
        assert "vvar_2" not in cond
        assert "5" in cond and "CmpLT" not in cond and "38505" not in cond

    def test_complemented_test_of_two_flags_keeps_the_flags_value(self):
        # `~flags & 0x41` reads the complements of CF and ZF, which no peephole simplifies
        assert "vvar_2" in str(self._cond(0x41, negated=True).condition)
        cond = str(self._cond(0x41).condition)
        assert "vvar_2" not in cond and "CmpEQ 5" in cond and "38505" not in cond

    def test_shifted_flag_test_is_left_to_the_bit_reader(self):
        # FlagsWordBitThroughVVar reads `(flags >> 7) & 1` as a boolean
        def test(use):
            bit = self._op(BinaryOpKind.And, self._op(BinaryOpKind.Shr, use(), self._c(7, 8), 64), self._c(1, 64), 64)
            return self._op(BinaryOpKind.CmpNE, bit, self._c(0, 64), 1)

        cond = str(self._cond(0, test=test).condition)
        assert "vvar_2" in cond

    def test_masked_out_flags_value_is_dropped(self):
        # `((~flags & 0xf7ea) & 0x8d5) >> 11 & 1` reads no bit of `~flags`
        def test(use):
            merged = self._op(
                BinaryOpKind.And,
                self._op(
                    BinaryOpKind.And,
                    UnaryOp(next(self.idx), UnaryOpKind.BitwiseNeg, use(), bits=64),
                    self._c(0xFFFFFFFFFFFFF7EA, 64),
                    64,
                ),
                self._c(0x8D5, 64),
                64,
            )
            bit = self._op(BinaryOpKind.And, self._op(BinaryOpKind.Shr, merged, self._c(11, 8), 64), self._c(1, 64), 64)
            return self._op(BinaryOpKind.CmpNE, bit, self._c(0, 64), 1)

        cond = str(self._cond(0, test=test, negated=True).condition)
        assert "vvar_2" not in cond and "CmpEQ 5" not in cond and "38505" not in cond

    def test_merge_mask_keeps_the_flags_value(self):
        # `((flags & ~0x815) | w) & 64` merges two flags words, and FlagsWordBitThroughVVar reads the merge
        def test(use):
            merged = self._op(
                BinaryOpKind.Or,
                self._op(BinaryOpKind.And, use(), self._c(0xFFFFFFFFFFFFF7EA, 64), 64),
                VirtualVariable(next(self.idx), 3, 64, VirtualVariableCategory.TMP, oident=3),
                64,
            )
            masked = self._op(BinaryOpKind.And, merged, self._c(64, 64), 64)
            return self._op(BinaryOpKind.CmpNE, masked, self._c(0, 64), 1)

        assert "vvar_2" in str(self._cond(0, test=test).condition)

    def test_full_width_use_keeps_the_flags_value(self):
        # every bit of `flags != 0` matters, so no term can be dropped
        def test(use):
            return self._op(BinaryOpKind.CmpNE, use(), self._c(0, 64), 1)

        cond = str(self._cond(0, test=test).condition)
        assert "vvar_2" in cond

    def test_multi_bit_use_under_a_complement_keeps_the_flags_value(self):
        # several bits of `~flags` reach a comparison, and the terms of these bits would not simplify
        def test(use):
            masked = self._op(
                BinaryOpKind.And, UnaryOp(next(self.idx), UnaryOpKind.BitwiseNeg, use(), bits=64), self._c(0x15, 64), 64
            )
            return BinaryOp(next(self.idx), BinaryOpKind.CmpGE, [masked, self._c(0x11, 64)], False, bits=1)

        cond = str(self._cond(0, test=test).condition)
        assert "vvar_2" in cond


if __name__ == "__main__":
    unittest.main()
