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
    Phi,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return
from angr.analyses.decompiler.optimization_passes.nan_guard_remover import NaNGuardRemover

A, B, C, D, E = 0x1000, 0x1010, 0x1020, 0x1030, 0x1040


def _vv(varid: int, bits: int = 32) -> VirtualVariable:
    return VirtualVariable(None, varid, bits, category=VirtualVariableCategory.REGISTER, oident=16 + varid * 8)


def _cond_jump(cond, true_target: int, false_target: int) -> ConditionalJump:
    return ConditionalJump(None, cond, Const(None, true_target, 32), Const(None, false_target, 32))


class TestNaNGuardRemover(unittest.TestCase):
    def test_copy_reached_only_through_the_nan_test_is_removed(self):
        # if (a == b) { if (isnan(a)) goto D.1; C } else goto D.0: D was duplicated, and D.1 becomes unreachable
        project = angr.load_shellcode(b"\x90", arch="x86", load_address=A)
        function = project.kb.functions.function(addr=A, create=True)
        a, b = _vv(100, 64), _vv(101, 64)
        eq = BinaryOp(None, BinaryOpKind.CmpEQF, [a, b], False, bits=1)
        phi = Phi(None, 32, [((D, 0), _vv(1)), ((D, 1), _vv(2)), ((C, 0), _vv(3))])
        a_ = Block(A, 0x10, statements=[_cond_jump(eq, B, D)], idx=0)
        b_ = Block(B, 0x10, statements=[_cond_jump(UnaryOp(None, UnaryOpKind.IsNaN, a, bits=1), D, C)], idx=0)
        c_ = Block(
            C, 0x10, statements=[Assignment(None, _vv(3), Const(None, 3, 32)), Jump(None, Const(None, E, 32))], idx=0
        )
        d0 = Block(
            D, 0x10, statements=[Assignment(None, _vv(1), Const(None, 1, 32)), Jump(None, Const(None, E, 32))], idx=0
        )
        d1 = Block(
            D, 0x10, statements=[Assignment(None, _vv(2), Const(None, 2, 32)), Jump(None, Const(None, E, 32))], idx=1
        )
        e_ = Block(E, 0x10, statements=[Assignment(None, _vv(4), phi), Return(None, [_vv(4)])], idx=0)
        graph = networkx.DiGraph([(a_, b_), (a_, d0), (b_, c_), (b_, d1), (c_, e_), (d0, e_), (d1, e_)])
        blocks_by_addr = defaultdict(set)
        for node in graph:
            blocks_by_addr[node.addr].add(node)
        remover = NaNGuardRemover(
            function,
            Manager(),
            graph=graph,
            blocks_by_addr=blocks_by_addr,
            blocks_by_addr_and_idx={(node.addr, node.idx): node for node in graph},
        )
        out = remover.out_graph
        assert out is not None
        assert {(n.addr, n.idx) for n in out} == {(A, 0), (B, 0), (C, 0), (D, 0), (E, 0)}
        new_b = next(n for n in out if n.addr == B)
        assert isinstance(new_b.statements[-1], Jump)
        new_e = next(n for n in out if n.addr == E)
        sources = {src for src, _ in new_e.statements[0].src.src_and_vvars}
        assert sources == {(D, 0), (C, 0)}, new_e.statements[0]


if __name__ == "__main__":
    unittest.main()
