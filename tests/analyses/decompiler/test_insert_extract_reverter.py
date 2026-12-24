#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from collections import defaultdict

import networkx

import angr
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Extract,
    Insert,
    Load,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, Return, Statement, Store
from angr.analyses.decompiler.optimization_passes.insert_extract_reverter import InsertExtractReverter

A = 0x1000


def _stack_vv(varid: int) -> VirtualVariable:
    return VirtualVariable(None, varid, 64, category=VirtualVariableCategory.STACK, oident=-20)


def _revert(stmts: list, **kwargs) -> InsertExtractReverter:
    project = angr.load_shellcode(b"\x90", arch="x86", load_address=A)
    function = project.kb.functions.function(addr=A, create=True)
    block = Block(A, 0x10, statements=stmts, idx=0)
    graph = networkx.DiGraph()
    graph.add_node(block)
    blocks_by_addr = defaultdict(set)
    blocks_by_addr[A].add(block)
    return InsertExtractReverter(
        function,
        Manager(),
        graph=graph,
        blocks_by_addr=blocks_by_addr,
        blocks_by_addr_and_idx={(A, 0): block},
        **kwargs,
    )


def _reg_vv(varid: int, bits: int = 32) -> VirtualVariable:
    return VirtualVariable(None, varid, bits, category=VirtualVariableCategory.REGISTER, oident=16)


def _const(value: int, bits: int = 64) -> Const:
    return Const(None, value, bits)


def _collapse(stmts: list[Statement], **kwargs) -> list[Statement] | None:
    reverter = _revert(stmts, **kwargs)
    return None if reverter.out_graph is None else next(iter(reverter.out_graph)).statements


class TestInsertExtractReverter(unittest.TestCase):
    def test_halves_separated_by_a_register_copy(self):
        # i386 O0 copy of a double argument: the high half also goes through edx before it is stored
        arg = VirtualVariable(
            None, 1, 64, category=VirtualVariableCategory.PARAMETER, oident=(VirtualVariableCategory.STACK, 8)
        )
        edx = VirtualVariable(None, 13, 32, category=VirtualVariableCategory.REGISTER, oident=16)
        lo = Extract(None, 32, arg, Const(None, 0, 64), "Iend_LE")
        hi = Extract(None, 32, arg, Const(None, 4, 64), "Iend_LE")
        stmts = [
            Assignment(None, _stack_vv(55), Insert(None, Const(None, 0, 64), Const(None, 0, 64), lo, "Iend_LE")),
            Assignment(None, edx, hi),
            Assignment(None, _stack_vv(56), Insert(None, _stack_vv(55), Const(None, 4, 64), edx, "Iend_LE")),
            Return(None, [BinaryOp(None, BinaryOpKind.CmpEQF, [_stack_vv(56), arg], False, bits=1)]),
        ]
        reverter = _revert(stmts)
        assert reverter.out_graph is not None
        new_stmts = next(iter(reverter.out_graph)).statements
        copies = [s for s in new_stmts if isinstance(s, Assignment) and s.dst.varid == 56]
        assert len(copies) == 1 and copies[0].src.likes(arg), new_stmts
        assert not any(isinstance(s, Assignment) and s.dst.varid in (13, 55) for s in new_stmts), new_stmts

    def test_a_load_does_not_move_past_a_write_to_a_stack_variable(self):
        # ecx may point to the stack variable that is assigned between the two Inserts
        ecx = VirtualVariable(None, 14, 32, category=VirtualVariableCategory.REGISTER, oident=12)
        edx = VirtualVariable(None, 13, 32, category=VirtualVariableCategory.REGISTER, oident=16)
        zero, four = Const(None, 0, 64), Const(None, 4, 64)
        for category, oident, merged in (
            (VirtualVariableCategory.STACK, -0x40, False),
            (VirtualVariableCategory.REGISTER, 20, True),
        ):
            between = VirtualVariable(None, 20, 32, category=category, oident=oident)
            stmts = [
                Assignment(None, _stack_vv(55), Insert(None, zero, zero, Load(None, ecx, 4, "Iend_LE"), "Iend_LE")),
                Assignment(None, between, Const(None, 5, 32)),
                Assignment(None, _stack_vv(56), Insert(None, _stack_vv(55), four, edx, "Iend_LE")),
                Return(None, [_stack_vv(56)]),
            ]
            assert (_revert(stmts).out_graph is not None) is merged

    def test_halves_separated_by_a_load(self):
        # v = v1; v.lo = r2; r3 = *r4; v.hi = r5
        def stmts():
            return [
                Assignment(None, _stack_vv(55), Insert(None, _stack_vv(54), _const(0), _reg_vv(2), "Iend_LE")),
                Assignment(None, _reg_vv(3), Load(None, _reg_vv(4), 4, "Iend_LE")),
                Assignment(None, _stack_vv(56), Insert(None, _stack_vv(55), _const(4), _reg_vv(5), "Iend_LE")),
                Return(None, [_stack_vv(56), _reg_vv(3)]),
            ]

        merged = _collapse(stmts())
        assert merged is not None and len(merged) == 3, merged
        # r4 may point to v, and then the load reads the low half
        escape = Store(
            None, _const(0x5000, 32), UnaryOp(None, UnaryOpKind.Reference, _stack_vv(54), bits=32), 4, "Iend_LE"
        )
        assert _collapse([escape, *stmts()]) is None

    def test_separated_halves_in_vm_bodies(self):
        # v.hi = 0; r3 = r4; v.lo = value
        def stmts(value):
            return [
                Assignment(None, _stack_vv(55), Insert(None, _stack_vv(54), _const(4), _const(0, 32), "Iend_LE")),
                Assignment(None, _reg_vv(3), _reg_vv(4)),
                Assignment(None, _stack_vv(56), Insert(None, _stack_vv(55), _const(0), value, "Iend_LE")),
                Return(None, [_stack_vv(56), _reg_vv(3)]),
            ]

        nor = UnaryOp(
            None,
            UnaryOpKind.BitwiseNeg,
            BinaryOp(None, BinaryOpKind.Or, [_reg_vv(2), _reg_vv(5)], False, bits=32),
            bits=32,
        )
        for value, vm_deobfuscation, merges in (
            (_reg_vv(2), True, True),
            (nor, True, False),
            (nor, False, True),
        ):
            with self.subTest(value=str(value), vm_deobfuscation=vm_deobfuscation):
                assert (_collapse(stmts(value), vm_deobfuscation=vm_deobfuscation) is not None) == merges

    def test_computed_halves_keep_other_halves_of_the_block_apart(self):
        # w.hi = ~r5; v.hi = 5; r3 = r4; v.lo = r2; w.lo = r8
        def stmts(w_hi):
            return [
                Assignment(None, _stack_vv(65), Insert(None, _stack_vv(64), _const(4), w_hi, "Iend_LE")),
                Assignment(None, _stack_vv(55), Insert(None, _stack_vv(54), _const(4), _const(5, 32), "Iend_LE")),
                Assignment(None, _reg_vv(3), _reg_vv(4)),
                Assignment(None, _stack_vv(56), Insert(None, _stack_vv(55), _const(0), _reg_vv(2), "Iend_LE")),
                Assignment(None, _stack_vv(66), Insert(None, _stack_vv(65), _const(0), _reg_vv(8), "Iend_LE")),
                Return(None, [_stack_vv(56), _stack_vv(66), _reg_vv(3)]),
            ]

        negated = UnaryOp(None, UnaryOpKind.BitwiseNeg, _reg_vv(5), bits=32)
        for w_hi, vm_deobfuscation, merges in ((_reg_vv(5), True, 2), (negated, True, 0), (negated, False, 2)):
            with self.subTest(w_hi=str(w_hi), vm_deobfuscation=vm_deobfuscation):
                merged = _collapse(stmts(w_hi), vm_deobfuscation=vm_deobfuscation)
                assert (0 if merged is None else len(stmts(w_hi)) - len(merged)) == merges


if __name__ == "__main__":
    unittest.main()
