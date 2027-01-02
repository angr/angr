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
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Expression,
    Load,
    Phi,
    Symbol,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Statement, Store
from angr.analyses.decompiler.optimization_passes.x87_status_word_simplifier import X87StatusWordSimplifier
from angr.analyses.decompiler.peephole_optimizations import X87FpLogicFold

A, B, C, D = 0x1000, 0x1010, 0x1020, 0x1030


def _vv(varid: int, bits: int = 32) -> VirtualVariable:
    return VirtualVariable(None, varid, bits, category=VirtualVariableCategory.REGISTER, oident=16 + varid * 8)


def _binop(op: BinaryOpKind, lhs: Expression, rhs: Expression, bits: int | None = None) -> BinaryOp:
    return BinaryOp(None, op, [lhs, rhs], False, bits=bits if bits is not None else lhs.bits)


def _masked(expr: Expression, mask: int) -> BinaryOp:
    return _binop(BinaryOpKind.And, expr, Const(None, mask, expr.bits))


def _cmp_const(op: BinaryOpKind, expr: Expression, value: int) -> BinaryOp:
    return _binop(op, expr, Const(None, value, expr.bits), bits=1)


def _jump(target: int) -> Jump:
    return Jump(None, Const(None, target, 32))


def _store(addr: Expression) -> Store:
    return Store(None, addr, Const(None, 0, 64), 8, "Iend_LE")


def _cond_jump(cond: Expression) -> ConditionalJump:
    return ConditionalJump(None, cond, Const(None, C, 32), Const(None, D, 32))


class TestX87StatusWordSimplifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = angr.load_shellcode(b"\x90", arch="x86", load_address=A)
        cls.function = cls.project.kb.functions.function(addr=A, create=True)
        cls.a, cls.b = _vv(100, 64), _vv(101, 64)

    def _run(self, blocks: dict[int, list[Statement]], edges: list[tuple[int, int]]) -> dict[int, Block] | None:
        nodes = {addr: Block(addr, 0x10, statements=stmts) for addr, stmts in blocks.items()}
        graph = networkx.DiGraph()
        graph.add_nodes_from(nodes.values())
        graph.add_edges_from((nodes[src], nodes[dst]) for src, dst in edges)
        blocks_by_addr = defaultdict(set)
        for node in graph:
            blocks_by_addr[node.addr].add(node)
        simplifier = X87StatusWordSimplifier(
            self.function,
            Manager(),
            graph=graph,
            blocks_by_addr=blocks_by_addr,
            blocks_by_addr_and_idx={(node.addr, node.idx): node for node in graph},
        )
        if simplifier.out_graph is None:
            return None
        return {node.addr: node for node in simplifier.out_graph}

    def _assert_cmp(self, expr: Expression, op: BinaryOpKind):
        assert isinstance(expr, BinaryOp) and expr.op == op, expr
        assert expr.operands[0].likes(self.a) and expr.operands[1].likes(self.b), expr

    def test_status_word_test_in_another_block(self):
        cmpf = _binop(BinaryOpKind.CmpF, self.a, self.b, bits=32)
        blocks = {
            A: [Assignment(None, _vv(1), cmpf), Assignment(None, _vv(2), _masked(_vv(1), 0x45)), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpEQ, _vv(2), 0x40))],
        }
        out = self._run(blocks, [(A, B)])
        assert out is not None
        cond = out[B].statements[0]
        assert isinstance(cond, ConditionalJump)
        self._assert_cmp(cond.condition, BinaryOpKind.CmpEQF)
        # the masked status word is not a test and stays for dead code elimination
        assert out[A].statements[1].src.likes(_masked(_vv(1), 0x45))

    def test_combined_bit_tests_become_one_comparison(self):
        # sahf; jbe: (sw >> 8 | sw >> 14) & 1, with the status word in a copy
        sw = _binop(BinaryOpKind.Mul, _binop(BinaryOpKind.CmpF, self.a, self.b, bits=32), Const(None, 0x100, 32))
        cf_or_zf = _masked(
            _binop(
                BinaryOpKind.Or,
                _binop(BinaryOpKind.Shr, _vv(2), Const(None, 8, 8)),
                _binop(BinaryOpKind.Shr, _vv(2), Const(None, 14, 8)),
            ),
            1,
        )
        blocks = {
            A: [Assignment(None, _vv(1), sw), Assignment(None, _vv(2), _vv(1)), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpEQ, cf_or_zf, 1))],
        }
        out = self._run(blocks, [(A, B)])
        assert out is not None
        cond = out[B].statements[0].condition
        assert isinstance(cond, UnaryOp) and cond.op == UnaryOpKind.Not
        self._assert_cmp(cond.operand, BinaryOpKind.CmpGTF)

    def test_fxam_in_another_block(self):
        # and ah, 0x45; cmp ah, 1 on the status word of fxam: isnan(a)
        sw = _binop(BinaryOpKind.Shr, Call(None, Symbol(None, "__fxam"), args=[self.a], bits=32), Const(None, 8, 8))
        blocks = {
            A: [Assignment(None, _vv(1), sw), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), 0x01))],
        }
        out = self._run(blocks, [(A, B)])
        assert out is not None
        cond = out[B].statements[0].condition
        assert isinstance(cond, UnaryOp) and cond.op == UnaryOpKind.IsNaN and cond.operand.likes(self.a), cond

    def _load_cmpf(self) -> BinaryOp:
        return _binop(BinaryOpKind.CmpF, Load(None, _vv(102), 8, "Iend_LE", bits=64), self.b, bits=32)

    def test_load_operand_is_copied_to_another_block(self):
        blocks = {
            A: [Assignment(None, _vv(1), self._load_cmpf()), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), 0x40))],
        }
        out = self._run(blocks, [(A, B)])
        assert out is not None
        cond = out[B].statements[0].condition
        assert isinstance(cond, BinaryOp) and cond.op == BinaryOpKind.CmpEQF, cond
        assert isinstance(cond.operands[0], Load) and cond.operands[0].addr.likes(_vv(102)), cond

    def test_load_operand_is_not_copied_past_a_store(self):
        blocks = {
            A: [Assignment(None, _vv(1), self._load_cmpf()), _store(_vv(103)), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), 0x40))],
        }
        assert self._run(blocks, [(A, B)]) is None

    def test_load_operand_is_not_copied_past_a_store_of_a_loop(self):
        # the store after the test runs before the next test
        test = _binop(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), Const(None, 0x40, 32), bits=8)
        blocks = {
            A: [Assignment(None, _vv(1), self._load_cmpf()), _jump(B)],
            B: [Assignment(None, _vv(2, 8), test), _store(_vv(103)), _jump(B)],
        }
        assert self._run(blocks, [(A, B), (B, B)]) is None

    def test_load_operand_is_not_copied_from_a_later_source(self):
        # the second comparison reads the same address after the store
        blocks = {
            A: [Assignment(None, _vv(1), self._load_cmpf()), _store(_vv(102)), _jump(B)],
            B: [
                Assignment(None, _vv(2), self._load_cmpf()),
                Assignment(
                    None,
                    _vv(3, 8),
                    _binop(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), Const(None, 0x40, 32), bits=8),
                ),
                _jump(C),
            ],
        }
        assert self._run(blocks, [(A, B)]) is None

    def test_phi_stops_the_slice(self):
        cmpf = _binop(BinaryOpKind.CmpF, self.a, self.b, bits=32)
        phi = Phi(None, 32, [((A, 0), _vv(1)), ((B, 0), _vv(2))])
        blocks = {
            A: [Assignment(None, _vv(1), cmpf), _jump(C)],
            B: [Assignment(None, _vv(2), Const(None, 0, 32)), _jump(C)],
            C: [Assignment(None, _vv(3), phi), _cond_jump(_cmp_const(BinaryOpKind.CmpEQ, _masked(_vv(3), 0x45), 0x40))],
        }
        assert self._run(blocks, [(A, C), (B, C)]) is None

    def test_combination_of_predicates_through_definitions(self):
        # ucomisd; sete; setnp; and
        eq = Convert(None, 1, 8, False, _binop(BinaryOpKind.CmpEQF, self.a, self.b, bits=1))
        ordered = Convert(
            None, 1, 8, False, UnaryOp(None, UnaryOpKind.Not, _binop(BinaryOpKind.CmpUN, self.a, self.b, bits=1))
        )
        blocks = {
            A: [Assignment(None, _vv(1, 8), eq), Assignment(None, _vv(2, 8), ordered), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpNE, _binop(BinaryOpKind.And, _vv(1, 8), _vv(2, 8)), 0))],
        }
        out = self._run(blocks, [(A, B)])
        assert out is not None
        self._assert_cmp(out[B].statements[0].condition, BinaryOpKind.CmpEQF)

    def test_wide_test_becomes_a_widened_comparison(self):
        # an 8-bit test of the status word is a 1-bit comparison, zero-extended
        cmpf = _binop(BinaryOpKind.CmpF, self.a, self.b, bits=32)
        test = _binop(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), Const(None, 0x40, 32), bits=8)
        blocks = {
            A: [Assignment(None, _vv(1), cmpf), _jump(B)],
            B: [Assignment(None, _vv(2, 8), test), _jump(C)],
        }
        out = self._run(blocks, [(A, B)])
        assert out is not None
        src = out[B].statements[0].src
        assert isinstance(src, Convert) and src.from_bits == 1 and src.to_bits == 8, src
        self._assert_cmp(src.operand, BinaryOpKind.CmpEQF)
        assert src.operand.bits == 1, src

    def test_integer_function_is_left_alone(self):
        blocks = {
            A: [Assignment(None, _vv(1), _binop(BinaryOpKind.Add, _vv(5), Const(None, 1, 32))), _jump(B)],
            B: [_cond_jump(_cmp_const(BinaryOpKind.CmpEQ, _masked(_vv(1), 0x45), 0x40))],
        }
        assert self._run(blocks, [(A, B)]) is None


class TestX87FpLogicFold(unittest.TestCase):
    def setUp(self):
        self.opt = X87FpLogicFold(None, None, Manager())
        self.a, self.b = _vv(100, 64), _vv(101, 64)

    def test_folds_the_expression_only(self):
        lt = _binop(BinaryOpKind.CmpLTF, self.a, self.b, bits=1)
        assert self.opt.optimize(UnaryOp(None, UnaryOpKind.Not, lt)) is None
        # definitions are not followed, and status word tests are left to X87StatusWordSimplifier
        stmts = [Assignment(None, _vv(1, 1), lt)]
        block = Block(A, 4, statements=stmts)
        assert self.opt.optimize(UnaryOp(None, UnaryOpKind.Not, _vv(1, 1)), stmt_idx=1, block=block) is None
        cmpf = _binop(BinaryOpKind.CmpF, self.a, self.b, bits=32)
        assert self.opt.optimize(_cmp_const(BinaryOpKind.CmpEQ, _masked(cmpf, 0x45), 0x40)) is None

    def test_ieee_equality_keeps_the_width_of_the_ite(self):
        # sete; setnp; and folded into ITE(a != b, 0, !isunordered(a, b)) of the 8-bit register
        ordered = UnaryOp(None, UnaryOpKind.Not, _binop(BinaryOpKind.CmpUN, self.a, self.b, bits=1))
        ite = ITE(
            None,
            _binop(BinaryOpKind.CmpNEF, self.a, self.b, bits=1),
            Const(None, 0, 8),
            Convert(None, 1, 8, False, ordered),
        )
        result = self.opt.optimize(ite)
        assert isinstance(result, Convert) and result.from_bits == 1 and result.to_bits == 8, result
        cmp = result.operand
        assert isinstance(cmp, BinaryOp) and cmp.op == BinaryOpKind.CmpEQF and cmp.bits == 1, result


if __name__ == "__main__":
    unittest.main()
