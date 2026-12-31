# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr.ailment.expression import BinaryOp, BinaryOpKind, Call, Const, Expression, Symbol, Tmp
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations.vector_rol_ror import VectorRolRorRewriter


def _shift(op: BinaryOpKind, a: Expression, amount: Expression, lane_bits: int = 32) -> BinaryOp:
    return BinaryOp(None, op, [a, amount], False, bits=a.bits, vector_count=a.bits // lane_bits, vector_size=lane_bits)


def _or(a: Expression, b: Expression) -> BinaryOp:
    return BinaryOp(None, BinaryOpKind.Or, [a, b], False, bits=a.bits)


def _decompile(code: bytes) -> str:
    proj = angr.load_shellcode(code, arch="AMD64", start_offset=0, load_address=0x400000)
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000])
    dec = proj.analyses.Decompiler(proj.kb.functions[0x400000], cfg=cfg.model)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestVectorRolRorRewriter(unittest.TestCase):
    def setUp(self):
        proj = angr.load_shellcode(b"\xc3", arch="AMD64")
        self.opt = VectorRolRorRewriter(proj, proj.kb, ail_manager=Manager(), func_addr=0)
        self.x = Tmp(1, 1, 256)
        self.y = Tmp(2, 2, 256)

    def _amount(self, value: int) -> Const:
        return Const(None, value, 8)

    def test_shr_first_is_ror(self):
        expr = _or(
            _shift(BinaryOpKind.ShrNV, self.x, self._amount(12)), _shift(BinaryOpKind.ShlNV, self.x, self._amount(20))
        )
        r = self.opt.optimize(expr)
        assert isinstance(r, BinaryOp) and r.op == BinaryOpKind.RorNV
        assert (r.bits, r.vector_count, r.vector_size) == (256, 8, 32)
        assert r.operands[0] == self.x
        assert isinstance(r.operands[1], Const) and r.operands[1].value == 12

    def test_shl_first_is_rol(self):
        expr = _or(
            _shift(BinaryOpKind.ShlNV, self.x, self._amount(20)), _shift(BinaryOpKind.ShrNV, self.x, self._amount(12))
        )
        r = self.opt.optimize(expr)
        assert isinstance(r, BinaryOp) and r.op == BinaryOpKind.RolNV
        assert (r.bits, r.vector_count, r.vector_size) == (256, 8, 32)
        assert r.operands[0] == self.x
        assert isinstance(r.operands[1], Const) and r.operands[1].value == 20

    def test_64_bit_lanes(self):
        expr = _or(
            _shift(BinaryOpKind.ShrNV, self.x, self._amount(9), 64),
            _shift(BinaryOpKind.ShlNV, self.x, self._amount(55), 64),
        )
        r = self.opt.optimize(expr)
        assert isinstance(r, BinaryOp) and r.op == BinaryOpKind.RorNV
        assert (r.vector_count, r.vector_size) == (4, 64)

    def test_not_a_rotate(self):
        shr, shl, sar = BinaryOpKind.ShrNV, BinaryOpKind.ShlNV, BinaryOpKind.SarNV
        call = Call(None, Symbol(None, "f"), args=[], bits=256)
        for lhs, rhs in (
            # the amounts do not add up to the lane size
            (_shift(shr, self.x, self._amount(12)), _shift(shl, self.x, self._amount(19))),
            (_shift(shr, self.x, self._amount(12)), _shift(shl, self.x, self._amount(52))),
            (_shift(shr, self.x, self._amount(32)), _shift(shl, self.x, self._amount(0))),
            # different sources
            (_shift(shr, self.x, self._amount(12)), _shift(shl, self.y, self._amount(20))),
            # different lane sizes
            (_shift(shr, self.x, self._amount(12), 64), _shift(shl, self.x, self._amount(20), 32)),
            (_shift(shr, self.x, self._amount(12), 64), _shift(shl, self.x, self._amount(52), 32)),
            # not a pair of logical shifts in opposite directions
            (_shift(shr, self.x, self._amount(12)), _shift(shr, self.x, self._amount(20))),
            (_shift(sar, self.x, self._amount(12)), _shift(shl, self.x, self._amount(20))),
            # the amount is not a constant
            (_shift(shr, self.x, Tmp(3, 3, 8)), _shift(shl, self.x, self._amount(20))),
            # the source has a call
            (_shift(shr, call, self._amount(12)), _shift(shl, call, self._amount(20))),
        ):
            assert self.opt.optimize(_or(lhs, rhs)) is None, (lhs, rhs)

        xor = BinaryOp(
            None,
            BinaryOpKind.Xor,
            [_shift(shr, self.x, self._amount(12)), _shift(shl, self.x, self._amount(20))],
            False,
            bits=256,
        )
        assert self.opt.optimize(xor) is None


class TestVectorRotateDecompilation(unittest.TestCase):
    def test_avx2_shift_or_idiom(self):
        # vmovdqu ymm0, [rdi]
        # vpsrld ymm1, ymm0, 12
        # vpslld ymm0, ymm0, 20
        # vpor ymm0, ymm1, ymm0
        # vmovdqu [rsi], ymm0
        # vzeroupper
        # ret
        text = _decompile(bytes.fromhex("c5fe6f07c5f572d00cc5fd72f014c5f5ebc0c5fe7f06c5f877c3"))
        assert "RorNV(*a0, 12)" in text, text
        assert "ShrNV" not in text and "ShlNV" not in text, text

    def test_sse2_shift_or_idiom(self):
        # movdqa xmm1, xmm0
        # pslld xmm0, 7
        # psrld xmm1, 25
        # por xmm0, xmm1
        # ret
        text = _decompile(bytes.fromhex("660f6fc8660f72f007660f72d119660febc1c3"))
        assert "_mm_rol_epi32(a0, 7)" in text, text


if __name__ == "__main__":
    unittest.main()
