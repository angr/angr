#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr import claripy
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Load,
    Phi,
    Register,
    VEXCCallExpression,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Store
from angr.analyses.decompiler.ccall_rewriters import CCALL_REWRITERS
from angr.analyses.decompiler.ccall_rewriters.flags_word import _FAMILIES, FlagsWordBuilder
from angr.analyses.decompiler.peephole_optimizations import ExpandMaskedFlagsWord
from angr.analyses.decompiler.peephole_optimizations.known_bits import known_bits
from angr.engines.vex.claripy.ccall import data, pc_calculate_rdata_all
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import equivalent, to_claripy


class TestFlagsWord(unittest.TestCase):
    """Z3 checks that the rebuilt flags word equals angr's model of the VEX helper for every operand value."""

    def _check(self, platform):
        m = Manager()
        bits = data[platform]["size"]
        deps = [Register(m.next_atom(), off, bits) for off in (16, 24, 32)]
        sym = [to_claripy(d) for d in deps]
        ops = dict(_FAMILIES[platform])
        ops[data[platform]["OpTypes"]["G_CC_OP_COPY"]] = ("COPY", bits)
        for op_v in sorted(ops):
            out = FlagsWordBuilder(m, platform, {}).build(op_v, *deps, m.next_atom())
            assert out is not None and out.bits == bits
            ref = pc_calculate_rdata_all(None, op_v, *sym, platform=platform)
            assert equivalent(out, ref), (platform, ops[op_v])

    def test_x86(self):
        self._check("X86")

    def test_amd64(self):
        self._check("AMD64")

    def test_known_bits_of_flags_words_are_sound(self):
        m = Manager()
        deps = [Register(m.next_atom(), off, 32) for off in (16, 24, 32)]
        for op_v in sorted({**_FAMILIES["X86"], 0: None}):
            ccall = VEXCCallExpression(
                m.next_atom(), "x86g_calculate_eflags_all", (Const(m.next_atom(), op_v, 32), *deps), 32
            )
            z, o = known_bits(ccall)
            ref = to_claripy(ccall)
            s = claripy.Solver()
            assert not s.satisfiable(extra_constraints=[ref & z != 0]), op_v
            assert not s.satisfiable(extra_constraints=[ref & o != o]), op_v

    def test_masked_flags_word_is_expanded(self):
        proj = angr.load_shellcode(b"\x90", "X86")
        m = Manager()
        opt = ExpandMaskedFlagsWord(proj, proj.kb, m)
        deps = [Register(m.next_atom(), off, 32) for off in (16, 24, 32)]
        for op_v in (3, 6, 15, 18, 24, 27):
            ccall = VEXCCallExpression(
                m.next_atom(), "x86g_calculate_eflags_all", (Const(m.next_atom(), op_v, 32), *deps), 32
            )
            expr = BinaryOp(m.next_atom(), BinaryOpKind.And, [ccall, Const(m.next_atom(), 0x40, 32)], False, bits=32)
            out = opt.optimize(expr)
            assert out is not None and equivalent(expr, out), op_v
        # the whole word and bits outside the flags stay a ccall
        outside = BinaryOp(m.next_atom(), BinaryOpKind.And, [ccall, Const(m.next_atom(), 0x10000, 32)], False, bits=32)
        assert opt.optimize(outside) is None

    def test_masked_flags_word_from_block_local_definition(self):
        proj = angr.load_shellcode(b"\x90", "X86")
        m = Manager()
        opt = ExpandMaskedFlagsWord(proj, proj.kb, m)
        c = lambda v, bits=32: Const(m.next_atom(), v, bits)
        reg = Register(m.next_atom(), 16, 32)
        load = Load(m.next_atom(), c(0x404000), 4, "Iend_LE")
        vvar = VirtualVariable(m.next_atom(), 7, 32, VirtualVariableCategory.TMP, oident=7)
        store = Store(m.next_atom(), c(0x404000), c(1), 4, "Iend_LE")
        call = Call(m.next_atom(), "f", args=[], bits=32)

        def run(d1, between=(), cond_extra=None):
            ccall = VEXCCallExpression(m.next_atom(), "x86g_calculate_eflags_all", (c(6), d1, c(0), c(0)), 32)
            masked = BinaryOp(m.next_atom(), BinaryOpKind.And, [vvar, c(0x40)], False, bits=32)
            cond = BinaryOp(m.next_atom(), BinaryOpKind.CmpEQ, [masked, c(0)], False, bits=1)
            if cond_extra is not None:
                cond = BinaryOp(m.next_atom(), BinaryOpKind.LogicalAnd, [cond, cond_extra], False, bits=1)
            stmts = [Assignment(m.next_atom(), vvar, ccall), *between, ConditionalJump(m.next_atom(), cond, c(1), c(2))]
            block = Block(0x1000, 1, statements=stmts)
            out = opt.optimize(masked, stmt_idx=len(stmts) - 1, block=block, block_defs=BlockDefs(stmts))
            return ccall, out

        ccall, out = run(reg)
        assert out is not None
        assert equivalent(BinaryOp(m.next_atom(), BinaryOpKind.And, [ccall, c(0x40)], False, bits=32), out)
        # a load in the definition reads the same memory if no write precedes the use
        assert run(load)[1] is not None
        assert run(load, between=[Assignment(m.next_atom(), Register(m.next_atom(), 24, 32), reg)])[1] is not None
        # a store or a call before or in the use statement may change what the load reads
        opt.fixpoint_reached = True
        assert run(load, between=[store])[1] is None
        # the store may be removed later, so the use is not at its fixpoint
        assert opt.fixpoint_reached is False
        assert run(load, between=[Assignment(m.next_atom(), Register(m.next_atom(), 24, 32), call)])[1] is None
        assert run(load, cond_extra=BinaryOp(m.next_atom(), BinaryOpKind.CmpEQ, [call, c(0)], False, bits=1))[1] is None
        # we do not copy a definition that contains a call
        assert run(call)[1] is None

    def test_masked_flags_word_through_copies_phis_and_pushed_image(self):
        # v2 = eflags(SUBL, v1, 1); v3 = v2 | 0x202 | 0x200000 (the pushfd image); v4 = v3, v5 = v3; v6 = phi(v4, v5)
        proj = angr.load_shellcode(b"\x90", "X86")
        m = Manager()
        opt = ExpandMaskedFlagsWord(proj, proj.kb, m)
        c = lambda v: Const(m.next_atom(), v, 32)
        v = lambda i: VirtualVariable(m.next_atom(), i, 32, VirtualVariableCategory.TMP, oident=i)
        ccall = VEXCCallExpression(m.next_atom(), "x86g_calculate_eflags_all", (c(6), v(1), c(1), c(0)), 32)
        image = BinaryOp(
            m.next_atom(),
            BinaryOpKind.Or,
            [BinaryOp(m.next_atom(), BinaryOpKind.Or, [v(2), c(0x202)], False, bits=32), c(0x200000)],
            False,
            bits=32,
        )
        a = Block(
            0x10,
            1,
            statements=[
                Assignment(m.next_atom(), v(2), ccall),
                Assignment(m.next_atom(), v(3), image),
                Assignment(m.next_atom(), v(4), v(3)),
            ],
        )
        b = Block(0x20, 1, statements=[Assignment(m.next_atom(), v(5), v(3))])
        phi = Phi(m.next_atom(), 32, [((0x10, 0), v(4)), ((0x20, 0), v(5))])
        j = Block(0x30, 1, statements=[Assignment(m.next_atom(), v(6), phi)])
        graph = networkx.DiGraph([(a, b), (a, j), (b, j)])
        bd = BlockDefs([], all_defs=GraphVVarDefs(graph))
        for mask in (0x40, 0x80, 0x800):
            masked = BinaryOp(m.next_atom(), BinaryOpKind.And, [v(6), c(mask)], False, bits=32)
            out = opt.optimize(masked, block_defs=bd)
            want = BinaryOp(m.next_atom(), BinaryOpKind.And, [ccall, c(mask)], False, bits=32)
            assert out is not None and equivalent(want, out)
        # the pushfd image sets bit 9, so a test of bit 9 is not a flag of the ccall
        bit9 = BinaryOp(m.next_atom(), BinaryOpKind.And, [v(6), c(0x200)], False, bits=32)
        assert opt.optimize(bit9, block_defs=bd) is None

    def test_x86_rewriter_folds_constant_thunk(self):
        proj = angr.load_shellcode(b"\x90", "X86")
        m = Manager()
        c = lambda v: Const(m.next_atom(), v, 32)
        # LOGICL on 64 gives ZF = 0, PF = 0 and SF = 0
        ccall = VEXCCallExpression(m.next_atom(), "x86g_calculate_eflags_all", (c(15), c(64), c(0), c(0)), 32)
        out = CCALL_REWRITERS["X86"](ccall, proj, m, rewrite_flags_all=True).result
        assert out is not None
        assert claripy.simplify(to_claripy(out)).concrete_value == 0
        ccall = VEXCCallExpression(m.next_atom(), "x86g_calculate_eflags_all", (c(6), c(5), c(5), c(0)), 32)
        out = CCALL_REWRITERS["X86"](ccall, proj, m, rewrite_flags_all=True).result
        # SUBL of 5 - 5 sets ZF and PF
        assert claripy.simplify(to_claripy(out)).concrete_value == 0x44
        # a stock run keeps the ccall
        assert CCALL_REWRITERS["X86"](ccall, proj, m).result is None


if __name__ == "__main__":
    unittest.main()
