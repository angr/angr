#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from unittest import mock

import networkx

import angr
from angr import claripy
from angr.ailment import Block
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Call,
    Const,
    Convert,
    Load,
    Phi,
    Register,
    StackBaseOffset,
    UnaryOp,
    VEXCCallExpression,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, SideEffectStatement, Store
from angr.analyses.decompiler.peephole_optimizations import (
    KnownBitsAndMask,
    KnownBitsOrUnderMask,
    ScaledCmpZero,
    ShiftedCmpZero,
)
from angr.analyses.decompiler.peephole_optimizations.known_bits import known_bits
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .ail_equivalence import to_claripy


class TestKnownBits(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "X86")
        self.m = Manager()

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v, bits)

    def _r(self, off, bits=32):
        return Register(self.m.next_atom(), off, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _flag(self, cond, value):
        return self._bin(BinaryOpKind.Mul, Convert(self.m.next_atom(), 1, 32, False, cond), self._c(value))

    def _vvar(self, varid):
        return VirtualVariable(self.m.next_atom(), varid, 32, VirtualVariableCategory.REGISTER, oident=8)

    def _flags_word(self, x):
        # Build `PF | ZF | SF` of a LOGIC result as the flags rewriter writes it.
        parity = self._bin(
            BinaryOpKind.Mul,
            self._bin(
                BinaryOpKind.And,
                self._bin(BinaryOpKind.Shr, self._c(0x9669), self._bin(BinaryOpKind.And, x, self._c(15)), 32),
                self._c(1),
            ),
            self._c(4),
        )
        zf = self._flag(BinaryOp(self.m.next_atom(), BinaryOpKind.CmpEQ, [x, self._c(0)], False, bits=1), 64)
        sf = self._flag(BinaryOp(self.m.next_atom(), BinaryOpKind.CmpLT, [x, self._c(0)], True, bits=1), 128)
        return self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Or, parity, zf), sf)

    def test_known_bits_are_sound(self):
        x, y = self._r(16), self._r(24)
        shapes = [
            self._flags_word(x),
            self._bin(BinaryOpKind.Or, self._flags_word(x), self._c(0x202)),
            self._bin(
                BinaryOpKind.Add,
                self._flag(BinaryOp(self.m.next_atom(), BinaryOpKind.CmpNE, [x, y], False, bits=1), 0x800),
                self._bin(BinaryOpKind.And, y, self._c(0xFF)),
            ),
            self._bin(
                BinaryOpKind.Xor,
                self._bin(BinaryOpKind.Shl, self._bin(BinaryOpKind.And, x, self._c(0xF0)), self._c(4, 8)),
                self._c(0xF),
            ),
            Convert(self.m.next_atom(), 16, 32, True, self._bin(BinaryOpKind.Or, self._r(16, 16), self._c(0x8000, 16))),
            Convert(self.m.next_atom(), 16, 32, False, self._r(16, 16)),
            UnaryOp(
                self.m.next_atom(), UnaryOpKind.BitwiseNeg, self._bin(BinaryOpKind.And, x, self._c(0xFF00)), bits=32
            ),
            ITE(
                self.m.next_atom(),
                BinaryOp(self.m.next_atom(), BinaryOpKind.CmpEQ, [x, y], False, bits=1),
                self._c(0x10),
                self._c(0x30),
            ),
            self._bin(BinaryOpKind.Concat, self._c(0x7F, 16), self._r(24, 16), bits=32),
            ITE(
                self.m.next_atom(),
                BinaryOp(
                    self.m.next_atom(),
                    BinaryOpKind.CmpNE,
                    [self._bin(BinaryOpKind.And, x, self._c(0x400)), self._c(0x800)],
                    False,
                    bits=1,
                ),
                self._c(0x10),
                y,
            ),
            ITE(
                self.m.next_atom(),
                BinaryOp(
                    self.m.next_atom(),
                    BinaryOpKind.CmpEQ,
                    [self._bin(BinaryOpKind.Or, x, self._c(1)), self._c(0)],
                    False,
                    bits=1,
                ),
                y,
                self._c(0x30),
            ),
            BinaryOp(
                self.m.next_atom(),
                BinaryOpKind.CmpEQ,
                [self._bin(BinaryOpKind.And, self._c(0xF0), self._c(0x30)), self._c(0x30)],
                False,
                bits=1,
            ),
        ]
        for e in shapes:
            z, o = known_bits(e)
            assert z & o == 0
            ce = to_claripy(e)
            s = claripy.Solver()
            assert not s.satisfiable(extra_constraints=[ce & z != 0]), e
            assert not s.satisfiable(extra_constraints=[ce & o != o]), e
        assert known_bits(shapes[-3]) == (0xFFFFFFEF, 0x10)
        assert known_bits(shapes[-2]) == (0xFFFFFFCF, 0x30)
        assert known_bits(shapes[-1]) == (0, 1)
        # we claim nothing where a carry can happen
        assert known_bits(self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.And, x, self._c(1)), self._c(1))) == (0, 0)

    def test_overflow_test_of_a_logic_flags_word_is_zero(self):
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        call = Call(self.m.next_atom(), "RegOpenKeyExA", args=[], bits=32)
        flags = self._vvar(1)
        merged = self._vvar(2)
        b0 = Block(0x1000, 1, statements=[Assignment(self.m.next_atom(), flags, self._flags_word(call))])
        b1 = Block(
            0x2000,
            1,
            statements=[
                Assignment(self.m.next_atom(), merged, self._bin(BinaryOpKind.Or, self._vvar(1), self._c(0x202)))
            ],
        )
        graph = networkx.DiGraph()
        graph.add_edge(b0, b1)
        defs = BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))
        out = opt.optimize(self._bin(BinaryOpKind.And, self._c(0x800), self._vvar(2)), block_defs=defs)
        assert isinstance(out, Const) and out.value == 0
        out = opt.optimize(self._bin(BinaryOpKind.And, self._vvar(2), self._c(0x200)), block_defs=defs)
        assert isinstance(out, Const) and out.value == 0x200
        # the zero flag depends on the call
        assert opt.optimize(self._bin(BinaryOpKind.And, self._vvar(2), self._c(0x40)), block_defs=defs) is None
        # we claim nothing without definitions
        assert opt.optimize(self._bin(BinaryOpKind.And, self._vvar(2), self._c(0x800))) is None

    def test_or_operand_known_zero_under_the_mask(self):
        opt = KnownBitsOrUnderMask(self.proj, self.proj.kb, self.m)
        # CC_OP_COPY keeps the modelled flags 0x8d5 of its operand, so the copy has no ID bit
        copy = VEXCCallExpression(
            self.m.next_atom(), "x86g_calculate_eflags_all", (self._c(0), self._r(16), self._c(0), self._c(0)), 32
        )
        b0 = Block(0x1000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(1), copy)])
        b1 = Block(0x2000, 1, statements=[])
        graph = networkx.DiGraph()
        graph.add_edge(b0, b1)
        defs = BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))
        y = self._r(24)
        merged = lambda: self._bin(BinaryOpKind.Or, self._vvar(1), self._bin(BinaryOpKind.Or, y, self._vvar(1)))
        masked = lambda mask: self._bin(BinaryOpKind.And, merged(), self._c(mask))
        out = opt.optimize(masked(0x200000), block_defs=defs)
        assert out is not None and out.op == BinaryOpKind.And
        assert out.operands[0].likes(y) and out.operands[1].value == 0x200000
        # the copy may set the zero flag
        assert opt.optimize(masked(0x200040), block_defs=defs) is None
        # we claim nothing without definitions
        assert opt.optimize(masked(0x200000)) is None
        # the rewrite holds for every value that the copy can have
        copied = claripy.BVS("copied", 32) & 0x8D5
        subst = lambda e: to_claripy(e).replace(claripy.BVS("vvar1_32", 32, explicit_name=True), copied)
        s = claripy.Solver()
        for mask in (0x200000, 0x240400):
            before, after = masked(mask), opt.optimize(masked(mask), block_defs=defs)
            assert not s.satisfiable(extra_constraints=[subst(before) != subst(after)])

    def test_loop_carried_flags_word(self):
        # a VM saves the flags with ID set and DF clear, and merges new condition flags into them on every iteration
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        call = Call(self.m.next_atom(), "rand", args=[], bits=32)
        entry = self._bin(BinaryOpKind.Or, self._flags_word(self._r(16)), self._c(0x200202))
        b0 = Block(0x1000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(1), entry)])
        phi = Phi(self.m.next_atom(), 32, [((0x1000, 1), self._vvar(1)), ((0x3000, 1), self._vvar(4))])
        b1 = Block(0x2000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(3), phi)])
        kept = self._bin(BinaryOpKind.And, self._vvar(3), self._c(0xFFFFF72A))
        new_flags = self._bin(BinaryOpKind.And, self._flags_word(call), self._c(0x8D5))
        b2 = Block(
            0x3000,
            1,
            statements=[Assignment(self.m.next_atom(), self._vvar(4), self._bin(BinaryOpKind.Or, kept, new_flags))],
        )
        graph = networkx.DiGraph()
        graph.add_edges_from([(b0, b1), (b1, b2), (b2, b1)])
        defs = BlockDefs(b2.statements, all_defs=GraphVVarDefs(graph))
        bit = lambda v, n: self._bin(
            BinaryOpKind.And, self._bin(BinaryOpKind.Shr, self._vvar(v), self._c(n, 8)), self._c(1)
        )
        for v in (3, 4):
            out = opt.optimize(bit(v, 21), block_defs=defs)
            assert isinstance(out, Const) and out.value == 1
            out = opt.optimize(bit(v, 10), block_defs=defs)
            assert isinstance(out, Const) and out.value == 0
        # the zero flag differs between the paths
        assert opt.optimize(bit(3, 6), block_defs=defs) is None

    def test_phi_with_an_unknown_source(self):
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        b0 = Block(0x1000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(1), self._c(0x200000))])
        phi = Phi(self.m.next_atom(), 32, [((0x1000, 1), self._vvar(1)), ((0x3000, 1), None)])
        b1 = Block(0x2000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(3), phi)])
        graph = networkx.DiGraph()
        graph.add_edges_from([(b0, b1)])
        defs = BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))
        assert opt.optimize(self._bin(BinaryOpKind.And, self._vvar(3), self._c(0x200000)), block_defs=defs) is None
        phi = Phi(self.m.next_atom(), 32, [((0x1000, 1), self._vvar(1)), ((0x3000, 1), self._vvar(5))])
        b1 = Block(0x2000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(3), phi)])
        b2 = Block(0x3000, 1, statements=[Assignment(self.m.next_atom(), self._vvar(5), self._r(16))])
        graph = networkx.DiGraph()
        graph.add_edges_from([(b0, b1), (b2, b1)])
        defs = BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))
        assert opt.optimize(self._bin(BinaryOpKind.And, self._vvar(3), self._c(0x200000)), block_defs=defs) is None

    def _svar(self, varid):
        return VirtualVariable(self.m.next_atom(), varid, 32, VirtualVariableCategory.STACK, oident=-0x10)

    def _escape(self):
        # a call that receives the address of the stack slot
        addr = StackBaseOffset(self.m.next_atom(), 32, -0x10)
        return SideEffectStatement(self.m.next_atom(), Call(self.m.next_atom(), "f", args=[addr]))

    def test_stack_variable_rewritten_by_a_call(self):
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)
        stmts = [
            asg(self._svar(1), self._c(0x200)),
            asg(self._vvar(2), self._bin(BinaryOpKind.Or, self._svar(1), self._r(16))),
            self._escape(),
            asg(self._vvar(3), self._bin(BinaryOpKind.Or, self._svar(1), self._r(16))),
        ]
        b0 = Block(0x1000, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(b0)
        defs = BlockDefs(b0.statements, all_defs=GraphVVarDefs(graph))
        test = lambda v, idx: opt.optimize(
            self._bin(BinaryOpKind.And, v, self._c(0x200)), block_defs=defs, block=b0, stmt_idx=idx
        )
        # before the call, the slot holds the value of its definition
        out = test(self._svar(1), 2)
        assert isinstance(out, Const) and out.value == 0x200
        # after the call, the slot may hold another value
        assert test(self._svar(1), 4) is None
        # a copy keeps the value of the slot where the copy was made
        out = test(self._vvar(2), 4)
        assert isinstance(out, Const) and out.value == 0x200
        assert test(self._vvar(3), 4) is None
        # we claim nothing for an unknown read location
        assert opt.optimize(self._bin(BinaryOpKind.And, self._svar(1), self._c(0x200)), block_defs=defs) is None

    def test_stack_variable_read_in_a_rewritten_block(self):
        # the block that we simplify has lost statements that the block in the graph still holds
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)
        stmts = [
            asg(self._vvar(2), self._vvar(2)),
            asg(self._svar(1), self._c(0x200)),
            self._escape(),
            asg(self._vvar(3), self._r(16)),
        ]
        b0 = Block(0x1000, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(b0)
        work = b0.copy(statements=[*stmts[1:3], asg(self._vvar(3), self._r(24))])
        defs = BlockDefs(work.statements, all_defs=GraphVVarDefs(graph))
        test = lambda idx: opt.optimize(
            self._bin(BinaryOpKind.And, self._svar(1), self._c(0x200)), block_defs=defs, block=work, stmt_idx=idx
        )
        out = test(1)
        assert isinstance(out, Const) and out.value == 0x200
        assert test(2) is None

    def test_stack_phi_rewritten_by_a_call(self):
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)

        def build(escape_in_loop, escape_after_phi):
            b0 = Block(0x1000, 1, idx=0, statements=[asg(self._svar(1), self._c(0x200))])
            phi = Phi(self.m.next_atom(), 32, [((0x1000, 0), self._svar(1)), ((0x3000, 0), self._svar(4))])
            b1 = Block(
                0x2000, 1, idx=0, statements=[asg(self._svar(3), phi)] + ([self._escape()] if escape_after_phi else [])
            )
            body = [asg(self._svar(4), self._bin(BinaryOpKind.Or, self._svar(3), self._c(1)))]
            b2 = Block(0x3000, 1, idx=0, statements=body + ([self._escape()] if escape_in_loop else []))
            graph = networkx.DiGraph()
            graph.add_edges_from([(b0, b1), (b1, b2), (b2, b1)])
            defs = BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))
            e = self._bin(BinaryOpKind.And, self._svar(3), self._c(0x200))
            return opt.optimize(e, block_defs=defs, block=b1, stmt_idx=len(b1.statements))

        out = build(False, False)
        assert isinstance(out, Const) and out.value == 0x200
        # the source coming around the loop is rewritten before the phi reads it
        assert build(True, False) is None
        # the slot of the phi is rewritten before the read
        assert build(False, True) is None

    def _store_cases(self):
        """
        Map each case name to the statements between the definition of the slot at -0x10 and the read of the slot,
        and to whether these statements may write the slot.
        """
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)
        sbo = lambda off: StackBaseOffset(self.m.next_atom(), 32, off)
        store = lambda addr, value: Store(
            self.m.next_atom(), addr, value if isinstance(value, StackBaseOffset) else self._c(value), 4, "Iend_LE"
        )
        index = lambda: self._bin(BinaryOpKind.Mul, self._bin(BinaryOpKind.And, self._vvar(6), self._c(3)), self._c(4))
        ptr = lambda: self._vvar(7)
        other = lambda off, bits: VirtualVariable(
            self.m.next_atom(), 8, bits, VirtualVariableCategory.STACK, oident=off
        )
        glob = lambda: self._c(0x4000)
        pick = lambda: ITE(self.m.next_atom(), self._vvar(9), self._c(0x8), self._c(0x10), bits=32)
        return {
            # a[0] = ..; a[i & 3] = 2
            "indexed frame store": ([store(self._bin(BinaryOpKind.Add, sbo(-0x10), index()), 2)], True),
            "indexed store off the slot": (
                [
                    store(
                        self._bin(
                            BinaryOpKind.Add,
                            UnaryOp(self.m.next_atom(), UnaryOpKind.Reference, self._svar(1), bits=32),
                            index(),
                        ),
                        2,
                    )
                ],
                True,
            ),
            "indexed store from a lower local": (
                [
                    store(
                        self._bin(BinaryOpKind.Add, sbo(-0x20), self._bin(BinaryOpKind.Mul, self._vvar(6), self._c(4))),
                        2,
                    )
                ],
                True,
            ),
            # These cases store to `t[i & 3]` with t four words below s, or to `s[i & 3]` with s two words above.
            # The index is at most 12.
            "bounded indexed store from a lower local": (
                [store(self._bin(BinaryOpKind.Add, sbo(-0x20), index()), 2)],
                False,
            ),
            "bounded indexed store from a higher local": (
                [store(self._bin(BinaryOpKind.Add, sbo(-0x8), index()), 2)],
                False,
            ),
            "bounded indexed store reaching the slot": (
                [store(self._bin(BinaryOpKind.Add, sbo(-0x1C), index()), 2)],
                True,
            ),
            "bounded index in a register": (
                [asg(ptr(), index()), store(self._bin(BinaryOpKind.Add, sbo(-0x20), ptr()), 2)],
                False,
            ),
            "bounded index and a negative offset": (
                [
                    store(
                        self._bin(
                            BinaryOpKind.Add, self._bin(BinaryOpKind.Add, sbo(-0x8), index()), self._c(0xFFFFFFF8)
                        ),
                        2,
                    )
                ],
                True,
            ),
            "sign-extended index": (
                [
                    store(
                        self._bin(
                            BinaryOpKind.Add,
                            sbo(-0x20),
                            Convert(
                                self.m.next_atom(),
                                8,
                                32,
                                True,
                                Convert(self.m.next_atom(), 32, 8, False, self._vvar(6)),
                            ),
                        ),
                        2,
                    )
                ],
                True,
            ),
            # p = c ? &s : &t; *p = 2
            "store through a pointer to the slot": (
                [asg(ptr(), ITE(self.m.next_atom(), self._vvar(9), sbo(-0x10), sbo(-0x14), bits=32)), store(ptr(), 2)],
                True,
            ),
            # gp = &s; *gp = 2
            "store through a global pointer": (
                [store(glob(), sbo(-0x10)), store(Load(self.m.next_atom(), glob(), 4, "Iend_LE"), 2)],
                True,
            ),
            "overlapping narrow stack variable": ([asg(other(-0x10, 8), self._c(2, 8))], True),
            "overlapping wide stack variable": ([asg(other(-0x14, 64), self._c(2, 64))], True),
            # none of the following cases can reach the slot
            "store to another slot": ([store(sbo(-0x20), 2)], False),
            "store to a global": ([store(glob(), 2)], False),
            "store through a pointer, nothing escaped": ([store(ptr(), 2)], False),
            "store through a pointer, another object escaped": ([asg(ptr(), sbo(0x8)), store(ptr(), 2)], False),
            "another stack variable": ([asg(other(-0x14, 32), self._c(2))], False),
            # the index is one of two constants
            "store at one of two slots, one of them this one": (
                [store(self._bin(BinaryOpKind.Add, sbo(-0x20), pick()), 2)],
                True,
            ),
            "store at one of two other slots": ([store(self._bin(BinaryOpKind.Add, sbo(-0x30), pick()), 2)], False),
            "store at one of two other slots, index in a register": (
                [asg(ptr(), pick()), store(self._bin(BinaryOpKind.Add, sbo(-0x30), ptr()), 2)],
                False,
            ),
            # a missing stack phi may leave the read on the old version
            "next version of the slot": ([asg(other(-0x10, 32), self._c(2))], True),
            # unsigned a[4]; a[0] = ..; p = a + 4; *--p = 2
            "store below an escaped higher address": (
                [asg(ptr(), sbo(-0x8)), store(self._bin(BinaryOpKind.Sub, ptr(), self._c(8)), 2)],
                True,
            ),
            # a[0] = ..; f(&a[2])
            "call with a higher address": (
                [SideEffectStatement(self.m.next_atom(), Call(self.m.next_atom(), "f", args=[sbo(-0x8)], bits=32))],
                True,
            ),
            # The frame base is one past the last local.
            # `q = base; *(q - 0x10) = 2; f(base); base[n]; base[-(i & 3) - 1]`
            "store below the escaped frame base": (
                [asg(ptr(), sbo(0)), store(self._bin(BinaryOpKind.Sub, ptr(), self._c(0x10)), 2)],
                True,
            ),
            "call with the frame base": (
                [SideEffectStatement(self.m.next_atom(), Call(self.m.next_atom(), "f", args=[sbo(0)], bits=32))],
                True,
            ),
            "indexed store from the frame base": (
                [
                    store(
                        self._bin(
                            BinaryOpKind.Add,
                            sbo(0),
                            self._bin(
                                BinaryOpKind.Mul,
                                Convert(
                                    self.m.next_atom(),
                                    8,
                                    32,
                                    True,
                                    Convert(self.m.next_atom(), 32, 8, False, self._vvar(6)),
                                ),
                                self._c(4),
                            ),
                        ),
                        2,
                    )
                ],
                True,
            ),
            "indexed store below the frame base": (
                [store(self._bin(BinaryOpKind.Sub, self._bin(BinaryOpKind.Sub, sbo(0), index()), self._c(4)), 2)],
                True,
            ),
            "bounded indexed store from the frame base": (
                [store(self._bin(BinaryOpKind.Add, sbo(0), index()), 2)],
                False,
            ),
        }

    def _read_after(self, opt, definition, read, between):
        stmts = [Assignment(self.m.next_atom(), self._svar(1), definition), *between]
        b0 = Block(0x1000, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(b0)
        defs = BlockDefs(b0.statements, all_defs=GraphVVarDefs(graph))
        return [opt.optimize(read, block_defs=defs, block=b0, stmt_idx=idx) for idx in (1, len(stmts))]

    def test_stack_variable_rewritten_by_a_store(self):
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        for name, (between, writes) in self._store_cases().items():
            with self.subTest(name):
                before, after = self._read_after(
                    opt, self._c(0x200), self._bin(BinaryOpKind.And, self._svar(1), self._c(0x200)), between
                )
                assert isinstance(before, Const) and before.value == 0x200
                assert (after is None) == writes

    def test_shifted_compare_of_a_rewritten_stack_variable(self):
        # s = x << 4; <store>; (s >> 4) == 0
        opt = ShiftedCmpZero(self.proj, self.proj.kb, self.m)
        for name, (between, writes) in self._store_cases().items():
            with self.subTest(name):
                read = BinaryOp(
                    self.m.next_atom(),
                    BinaryOpKind.CmpEQ,
                    [self._bin(BinaryOpKind.Shr, self._svar(1), self._c(4, 8)), self._c(0)],
                    False,
                    bits=1,
                )
                before, after = self._read_after(
                    opt, self._bin(BinaryOpKind.Shl, self._vvar(2), self._c(4, 8)), read, between
                )
                assert before is not None
                assert (after is None) == writes

    def test_scaled_compare_of_a_rewritten_stack_variable(self):
        # s = x & 1; <store>; (s << 4) == 0
        opt = ScaledCmpZero(self.proj, self.proj.kb, self.m)
        for name, (between, writes) in self._store_cases().items():
            with self.subTest(name):
                read = BinaryOp(
                    self.m.next_atom(),
                    BinaryOpKind.CmpEQ,
                    [self._bin(BinaryOpKind.Shl, self._svar(1), self._c(4, 8)), self._c(0)],
                    False,
                    bits=1,
                )
                before, after = self._read_after(
                    opt, self._bin(BinaryOpKind.And, self._vvar(2), self._c(1)), read, between
                )
                assert before is not None
                assert (after is None) == writes

    def test_store_around_a_loop(self):
        # the read comes first in the loop body, and the store comes after the read
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        b0 = Block(0x1000, 1, idx=0, statements=[Assignment(self.m.next_atom(), self._svar(1), self._c(0x200))])
        addr = self._bin(BinaryOpKind.Add, StackBaseOffset(self.m.next_atom(), 32, -0x10), self._vvar(6))
        b1 = Block(
            0x2000,
            1,
            idx=0,
            statements=[
                Assignment(self.m.next_atom(), self._vvar(3), self._r(16)),
                Store(self.m.next_atom(), addr, self._c(2), 4, "Iend_LE"),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_edges_from([(b0, b1), (b1, b1)])
        defs = BlockDefs(b1.statements, all_defs=GraphVVarDefs(graph))
        assert (
            opt.optimize(
                self._bin(BinaryOpKind.And, self._svar(1), self._c(0x200)), block_defs=defs, block=b1, stmt_idx=0
            )
            is None
        )

    def test_next_version_without_a_phi(self):
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        asg = lambda dst, src: Assignment(self.m.next_atom(), dst, src)
        s2 = lambda: VirtualVariable(self.m.next_atom(), 8, 32, VirtualVariableCategory.STACK, oident=-0x10)
        read = lambda: self._bin(BinaryOpKind.And, self._svar(1), self._c(0x200))
        nop = lambda: asg(self._vvar(3), self._r(16))

        def ask(blocks, edges, use):
            graph = networkx.DiGraph()
            graph.add_nodes_from(blocks)
            graph.add_edges_from((blocks[a], blocks[b]) for a, b in edges)
            blk = blocks[use]
            defs = BlockDefs(blk.statements, all_defs=GraphVVarDefs(graph))
            return opt.optimize(read(), block_defs=defs, block=blk, stmt_idx=0)

        # s1 = ..; loop: read s1; s2 = s1 + 2
        b0 = Block(0x1000, 1, idx=0, statements=[asg(self._svar(1), self._c(0x200))])
        b1 = Block(
            0x2000, 1, idx=0, statements=[nop(), asg(s2(), self._bin(BinaryOpKind.Add, self._svar(1), self._c(0x200)))]
        )
        assert ask([b0, b1], [(0, 1), (1, 1)], 1) is None
        assert ask([b0, b1], [(0, 1)], 1) is not None
        # One arm defines s1 and the other arm defines s2. s1 is read at the join.
        head = Block(0x1000, 1, idx=0, statements=[nop()])
        arm_a = Block(0x2000, 1, idx=0, statements=[asg(self._svar(1), self._c(0x200))])
        arm_b = Block(0x3000, 1, idx=0, statements=[asg(s2(), self._c(2))])
        join = Block(0x4000, 1, idx=0, statements=[nop()])
        assert ask([head, arm_a, arm_b, join], [(0, 1), (0, 2), (1, 3), (2, 3)], 3) is None
        assert ask([head, arm_a, arm_b, join], [(0, 1), (0, 2), (1, 3)], 3) is not None

    def test_index_chain_is_walked_once(self):
        # `t[v12] = 2` with `v1 = i & 3`, where each next index reads the previous index twice
        from angr.analyses.decompiler.peephole_optimizations import known_bits as module

        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        between = [
            Assignment(self.m.next_atom(), self._vvar(21), self._bin(BinaryOpKind.And, self._vvar(6), self._c(3)))
        ]
        for i in range(21, 32):
            between.append(
                Assignment(
                    self.m.next_atom(), self._vvar(i + 1), self._bin(BinaryOpKind.And, self._vvar(i), self._vvar(i))
                )
            )
        addr = self._bin(BinaryOpKind.Add, StackBaseOffset(self.m.next_atom(), 32, -0x20), self._vvar(32))
        between.append(Store(self.m.next_atom(), addr, self._c(2), 4, "Iend_LE"))
        with mock.patch.object(module, "known_bits", wraps=module.known_bits) as counted:
            _, after = self._read_after(
                opt, self._c(0x200), self._bin(BinaryOpKind.And, self._svar(1), self._c(0x200)), between
            )
        assert isinstance(after, Const) and after.value == 0x200
        assert counted.call_count < 200

    def test_long_chain_past_the_hop_limit(self):
        # each definition reads the previous definition twice
        opt = KnownBitsAndMask(self.proj, self.proj.kb, self.m)
        stmts = [Assignment(self.m.next_atom(), self._vvar(1), self._bin(BinaryOpKind.Or, self._r(16), self._c(0x200)))]
        for i in range(1, 120):
            stmts.append(
                Assignment(
                    self.m.next_atom(), self._vvar(i + 1), self._bin(BinaryOpKind.Or, self._vvar(i), self._vvar(i))
                )
            )
        b0 = Block(0x1000, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(b0)
        defs = BlockDefs(b0.statements, all_defs=GraphVVarDefs(graph))
        # this variable is within the hop limit
        out = opt.optimize(self._bin(BinaryOpKind.And, self._vvar(40), self._c(0x200)), block_defs=defs)
        assert isinstance(out, Const) and out.value == 0x200
        # this variable is past the hop limit, so we claim nothing
        assert opt.optimize(self._bin(BinaryOpKind.And, self._vvar(120), self._c(0x200)), block_defs=defs) is None


if __name__ == "__main__":
    unittest.main()
