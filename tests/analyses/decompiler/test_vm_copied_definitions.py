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
    ITE,
    BinaryOp,
    BinaryOpKind,
    Const,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, Return, Store
from angr.analyses.decompiler.presets.vm import vm_simplification_options
from angr.knowledge_plugins.functions import Function


class TestVMCopiedDefinitions(unittest.TestCase):
    """For VM bodies, a stack address or a branch select is copied into each use on its own."""

    def setUp(self):
        self.proj = angr.load_shellcode(b"\xc3", "AMD64")
        self.idx = iter(range(100, 1_000_000))

    def _reg(self, varid, name):
        return VirtualVariable(
            next(self.idx), varid, 64, VirtualVariableCategory.REGISTER, oident=self.proj.arch.registers[name][0]
        )

    def _const(self, v):
        return Const(next(self.idx), v, 64)

    def _add(self, a, b):
        return BinaryOp(next(self.idx), BinaryOpKind.Add, [a, b], False, bits=64)

    def _stores(self, value, options):
        # `v = value` is used by a shallow store and by a store that is already at the depth limit
        deep = self._add(self._reg(2, "rbx"), self._reg(4, "rcx"))
        for i in range(12):
            deep = self._add(deep, self._const(0x100 + i))
        stmts = [
            Assignment(0, self._reg(2, "rbx"), value, ins_addr=0x401000),
            Store(1, self._const(0x500000), self._reg(2, "rbx"), 8, "Iend_LE", ins_addr=0x401004),
            Store(2, self._const(0x500008), deep, 8, "Iend_LE", ins_addr=0x401008),
            Return(3, [], ins_addr=0x40100C),
        ]
        graph = networkx.DiGraph()
        graph.add_node(Block(0x401000, 0x10, statements=stmts, idx=0))
        simp = self.proj.analyses.AILSimplifier(
            Function(self.proj.kb.functions, 0x401000),
            func_graph=graph,
            ail_manager=ailment.Manager(),
            simplification_options=options,
        )
        (block,) = simp.func_graph
        shallow, deep = (str(stmt) for stmt in block.statements if isinstance(stmt, Store))
        return "vvar_2" not in shallow, "vvar_2" not in deep

    def _select(self):
        cond = BinaryOp(next(self.idx), BinaryOpKind.CmpEQ, [self._reg(1, "rdi"), self._const(0)], False, bits=1)
        return ITE(next(self.idx), cond, self._const(5), self._const(9))

    def _stack_address(self):
        slot = VirtualVariable(next(self.idx), 3, 64, VirtualVariableCategory.STACK, oident=-0x20)
        ref = UnaryOp(next(self.idx), UnaryOpKind.Reference, slot, bits=64)
        return self._add(ref, self._const(8))

    def test_copied_into_the_shallow_use(self):
        for value in (self._select(), self._stack_address()):
            with self.subTest(value=str(value)):
                assert self._stores(value, vm_simplification_options()) == (True, False)

    def test_other_values_are_not_copied(self):
        value = self._add(self._reg(1, "rdi"), self._const(8))
        assert self._stores(value, vm_simplification_options()) == (False, False)


if __name__ == "__main__":
    unittest.main()
