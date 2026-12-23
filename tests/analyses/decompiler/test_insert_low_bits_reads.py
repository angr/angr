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
    Const,
    Convert,
    Extract,
    Insert,
    Load,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, Return, Store
from angr.knowledge_plugins.functions import Function


class TestInsertLowBitsReads(unittest.TestCase):
    """`_propagate_insert_low_bits_reads` copies an inserted value into truncating reads unless the value is large."""

    @staticmethod
    def _simplify(value_terms: int) -> list:
        proj = angr.load_shellcode(b"\xc3", "AMD64")
        regs = proj.arch.registers
        rdi = VirtualVariable(1, 1, 64, VirtualVariableCategory.REGISTER, oident=regs["rdi"][0])
        rsi = VirtualVariable(2, 2, 64, VirtualVariableCategory.REGISTER, oident=regs["rsi"][0])
        v = VirtualVariable(3, 3, 64, VirtualVariableCategory.REGISTER, oident=regs["rax"][0])
        idx = iter(range(100, 10000))

        # build an 8-bit value with `2 * value_terms + 1` nodes
        value = Convert(next(idx), 64, 8, False, rsi)
        for i in range(value_terms):
            value = BinaryOp(next(idx), BinaryOpKind.Xor, [value, Const(next(idx), i + 1, 8)], False, bits=8)

        def read():
            return Convert(next(idx), 64, 8, False, VirtualVariable(next(idx), 3, 64, v.category, oident=v.oident))

        block = Block(
            0x401000,
            0x10,
            statements=[
                Assignment(0, v, Insert(next(idx), rdi, Const(next(idx), 0, 64), value, "Iend_LE"), ins_addr=0x401000),
                Store(
                    1,
                    Const(next(idx), 0x500000, 64),
                    BinaryOp(next(idx), BinaryOpKind.Add, [read(), read()], False, bits=8),
                    1,
                    "Iend_LE",
                    ins_addr=0x401004,
                ),
                Return(2, [VirtualVariable(next(idx), 3, 64, v.category, oident=v.oident)], ins_addr=0x401008),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        graph.add_node(block)
        func = Function(proj.kb.functions, 0x401000)
        simp = proj.analyses.AILSimplifier(func, func_graph=graph, ail_manager=ailment.Manager())
        return next(iter(simp.func_graph)).statements

    @staticmethod
    def _store_reads_vvar(stmts) -> bool:
        store = next(s for s in stmts if isinstance(s, Store))
        return all(isinstance(op, Convert) and isinstance(op.operand, VirtualVariable) for op in store.data.operands)

    def test_small_value_is_copied(self):
        assert not self._store_reads_vvar(self._simplify(2))

    def test_large_value_is_not_duplicated(self):
        assert self._store_reads_vvar(self._simplify(20))

    @staticmethod
    def _store_of_loaded_value(reads: int, write_between: bool) -> tuple[list, Store]:
        # A store reads the low 32 bits of `v = Insert(rdi, 0, Conv(8->32, Load(rsi)))`.
        proj = angr.load_shellcode(b"\xc3", "AMD64")
        regs = proj.arch.registers
        rdi = VirtualVariable(1, 1, 64, VirtualVariableCategory.REGISTER, oident=regs["rdi"][0])
        rsi = VirtualVariable(2, 2, 64, VirtualVariableCategory.REGISTER, oident=regs["rsi"][0])
        v = VirtualVariable(3, 3, 64, VirtualVariableCategory.STACK, oident=-0x40)
        idx = iter(range(100, 10000))

        def const(value: int, bits: int = 64) -> Const:
            return Const(next(idx), value, bits)

        def read() -> Extract:
            return Extract(
                next(idx), 32, VirtualVariable(next(idx), 3, 64, v.category, oident=v.oident), const(0), "Iend_LE"
            )

        value = Convert(next(idx), 8, 32, False, Load(next(idx), rsi, 1, "Iend_LE"))
        data = read()
        for _ in range(reads - 1):
            data = BinaryOp(next(idx), BinaryOpKind.Xor, [data, read()], False, bits=32)
        statements = [Assignment(0, v, Insert(next(idx), rdi, const(0), value, "Iend_LE"), ins_addr=0x401000)]
        if write_between:
            statements.append(Store(1, rdi, const(0, 8), 1, "Iend_LE", ins_addr=0x401004))
        statements.append(Store(2, const(0x500000), data, 4, "Iend_LE", ins_addr=0x401008))
        statements.append(Return(3, [], ins_addr=0x40100C))
        graph = networkx.DiGraph()
        graph.add_node(Block(0x401000, 0x10, statements=statements, idx=0))
        func = Function(proj.kb.functions, 0x401000)
        simp = proj.analyses.AILSimplifier(func, func_graph=graph, ail_manager=ailment.Manager())
        stmts = next(iter(simp.func_graph)).statements
        return stmts, next(s for s in stmts if isinstance(s, Store) and s.size == 4)

    def test_loaded_value_moves_to_its_only_read(self):
        _, store = self._store_of_loaded_value(1, False)
        assert isinstance(store.data, Convert) and isinstance(store.data.operand, Load)

    def test_loaded_value_does_not_move_past_a_write(self):
        _, store = self._store_of_loaded_value(1, True)
        assert isinstance(store.data, Extract) and isinstance(store.data.base, VirtualVariable)

    def test_loaded_value_is_not_duplicated(self):
        stmts, _ = self._store_of_loaded_value(2, False)
        assert sum(str(stmt).count("Load(") for stmt in stmts) == 1


if __name__ == "__main__":
    unittest.main()
