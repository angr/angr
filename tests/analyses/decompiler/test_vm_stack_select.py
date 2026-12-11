#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

from angr import claripy
from angr.ailment import Block
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Load,
    Phi,
    Register,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, Jump, SideEffectStatement, Store
from angr.analyses.decompiler.vm_stack_select import fold_stack_select_loads

from .ail_equivalence import to_claripy


class TestStackSelectFold(unittest.TestCase):
    def setUp(self):
        self.m = Manager()

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def _svar(self, varid, off, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.STACK, oident=off)

    def _rvar(self, varid):
        return VirtualVariable(self.m.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=16)

    def _assign(self, dst, src):
        return Assignment(self.m.next_atom(), dst, src)

    def _select(self, sel_mask=0xFFFFFFFFFFFFFFF7, between=(), sel_var=None, after=(), x=None):
        """slot -72 = B; slot -80 = A; p = &slot-80; s = ~(mask | x); a = s + p; r = *a"""
        sel_var = sel_var or (lambda: self._rvar(4))
        x = x or Register(self.m.next_atom(), 16, 64)
        sel = UnaryOp(
            self.m.next_atom(), UnaryOpKind.BitwiseNeg, self._bin(BinaryOpKind.Or, self._c(sel_mask), x), bits=64
        )
        stmts = [
            self._assign(self._svar(1, -72), self._c(0xB)),
            self._assign(self._svar(2, -80), self._c(0xA)),
            self._assign(
                self._svar(3, -88), UnaryOp(self.m.next_atom(), UnaryOpKind.Reference, self._svar(2, -80), bits=64)
            ),
            self._assign(sel_var(), sel),
            *between,
            self._assign(self._svar(5, -88), self._bin(BinaryOpKind.Add, sel_var(), self._svar(3, -88))),
            *after,
            self._assign(self._rvar(6), Load(self.m.next_atom(), self._svar(5, -88), 8, "Iend_LE")),
        ]
        block = Block(0x1000, 1, statements=stmts)
        graph = networkx.DiGraph()
        graph.add_node(block)
        return graph, block, sel

    def test_two_slot_selection_becomes_ite(self):
        graph, block, sel = self._select()
        # we check the precondition that the offset is 0 or 8 for any x
        s = to_claripy(sel)
        assert not claripy.Solver().satisfiable(extra_constraints=[s != 0, s != 8])
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        src = block.statements[-1].src
        assert isinstance(src, ITE)
        assert src.cond.op == BinaryOpKind.CmpEQ and src.cond.operands[0].likes(self._rvar(4))
        assert (src.iftrue.varid, src.iffalse.varid) == (2, 1)

    def _stack_sel(self):
        return self._svar(4, -96)

    def _check_stack_sel(self, block):
        # the condition is the definition of the selector and contains no stack variable
        src = block.statements[-1].src
        assert isinstance(src, ITE) and (src.iftrue.varid, src.iffalse.varid) == (2, 1)
        assert src.cond.op == BinaryOpKind.CmpEQ and src.cond.operands[0].op == UnaryOpKind.BitwiseNeg
        assert src.cond.operands[0].operand.operands[1].likes(self._rvar(7))

    def _check_held_sel(self, block):
        # the slot still holds the selector at the load, so the condition names the slot
        src = block.statements[-1].src
        assert isinstance(src, ITE) and (src.iftrue.varid, src.iffalse.varid) == (2, 1)
        assert src.cond.op == BinaryOpKind.CmpEQ and src.cond.operands[0].likes(self._stack_sel())

    def _rewrite_sel_slot(self):
        return (self._assign(self._svar(9, -96), self._c(1)),)

    def _byte_in_sel_slot(self):
        return (self._assign(self._svar(9, -92, 8), self._c(0, 8)),)

    def test_selector_kept_in_a_stack_slot(self):
        graph, block, _ = self._select(sel_var=self._stack_sel, x=self._rvar(7))
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        self._check_held_sel(block)

    def test_selector_slot_rewritten_after_the_address_is_computed(self):
        # the next version of the selector slot comes after the address was computed from the selector slot
        graph, block, _ = self._select(sel_var=self._stack_sel, x=self._rvar(7), after=self._rewrite_sel_slot())
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        self._check_stack_sel(block)

    def test_selector_slot_partly_rewritten_after_the_address_is_computed(self):
        graph, block, _ = self._select(sel_var=self._stack_sel, x=self._rvar(7), after=self._byte_in_sel_slot())
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        self._check_stack_sel(block)

    def test_selector_slot_rewritten_before_the_address_is_computed_stays(self):
        graph, _, _ = self._select(sel_var=self._stack_sel, x=self._rvar(7), between=self._rewrite_sel_slot())
        assert fold_stack_select_loads(graph, self.m, (48,)) == 0

    def test_stack_selector_with_a_definition_bound_to_its_place(self):
        # x is a raw register, so only the held selector can be named at the load
        graph, block, _ = self._select(sel_var=self._stack_sel)
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        self._check_held_sel(block)

    def test_stack_selector_defined_from_a_stack_variable(self):
        graph, block, _ = self._select(sel_var=self._stack_sel, x=self._svar(7, -104))
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        self._check_held_sel(block)

    def test_stack_selector_bound_to_its_place_rewritten_before_the_load_stays(self):
        for after in (self._rewrite_sel_slot(), self._byte_in_sel_slot()):
            graph, _, _ = self._select(sel_var=self._stack_sel, after=after)
            assert fold_stack_select_loads(graph, self.m, (48,)) == 0

    def test_stack_selector_from_a_stack_variable_rewritten_before_the_load_stays(self):
        graph, _, _ = self._select(sel_var=self._stack_sel, x=self._svar(7, -104), after=self._rewrite_sel_slot())
        assert fold_stack_select_loads(graph, self.m, (48,)) == 0

    def test_held_stack_selector_needs_the_frame_registers(self):
        graph, _, _ = self._select(sel_var=self._stack_sel)
        assert fold_stack_select_loads(graph, self.m) == 0

    def test_offset_with_more_than_two_values_stays(self):
        graph, block, _ = self._select(sel_mask=0xFFFFFFFFFFFFFFE7)
        assert fold_stack_select_loads(graph, self.m) == 0
        assert isinstance(block.statements[-1].src, Load)

    def test_store_in_between_stays(self):
        store = Store(self.m.next_atom(), Register(self.m.next_atom(), 24, 64), self._c(0), 8, "Iend_LE")
        graph, _block, _ = self._select(between=(store,))
        assert fold_stack_select_loads(graph, self.m) == 0

    def test_partial_redefinition_stays(self):
        partial = self._assign(self._svar(9, -76, 32), self._c(0, 32))
        graph, _block, _ = self._select(between=(partial,))
        assert fold_stack_select_loads(graph, self.m) == 0

    def test_later_full_redefinition_is_used(self):
        newer = self._assign(self._svar(9, -72), self._c(0xC))
        graph, block, _ = self._select(between=(newer,))
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        src = block.statements[-1].src
        assert (src.iftrue.varid, src.iffalse.varid) == (2, 9)

    def test_address_in_a_stack_slot_needs_the_frame_registers(self):
        graph, _, _ = self._select()
        assert fold_stack_select_loads(graph, self.m) == 0

    def test_address_slot_rewritten_before_the_load_stays(self):
        # the slot that keeps the address has a next version, and the load reads through the value the slot holds now
        graph, _, _ = self._select(after=(self._assign(self._svar(9, -88), self._c(0)),))
        assert fold_stack_select_loads(graph, self.m, (48,)) == 0

    def test_base_slot_rewritten_before_the_address_stays(self):
        graph, _, _ = self._select(between=(self._assign(self._svar(9, -88, 8), self._c(0, 8)),))
        assert fold_stack_select_loads(graph, self.m, (48,)) == 0


def _single(block):
    graph = networkx.DiGraph()
    graph.add_node(block)
    return graph


class TestStackSelectFoldAcrossBlocks(unittest.TestCase):
    """
    The slot definitions, the address and the load are in different blocks, as in a VM handler split at junk branches.
    """

    def setUp(self):
        self.m = Manager()

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def _svar(self, varid, off, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.STACK, oident=off)

    def _rvar(self, varid, off=16):
        return VirtualVariable(self.m.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=off)

    def _assign(self, dst, src):
        return Assignment(self.m.next_atom(), dst, src)

    def _jump(self, target):
        return Jump(self.m.next_atom(), self._c(target))

    def _sel(self):
        x = Register(self.m.next_atom(), 16, 64)
        return UnaryOp(
            self.m.next_atom(),
            UnaryOpKind.BitwiseNeg,
            self._bin(BinaryOpKind.Or, self._c(0xFFFFFFFFFFFFFFF7), x),
            bits=64,
        )

    def _slots(self):
        """slot -72 = B; slot -80 = A; s = sel (0 or 8)"""
        return [
            self._assign(self._svar(1, -72), self._c(0xB)),
            self._assign(self._svar(2, -80), self._c(0xA)),
            self._assign(self._rvar(4), self._sel()),
        ]

    def _load(self, addr):
        return self._assign(self._rvar(6, 24), Load(self.m.next_atom(), addr, 8, "Iend_LE"))

    def _addr(self):
        # in `&slot-88 + 8 + s`, the constant is part of the address
        ref = UnaryOp(self.m.next_atom(), UnaryOpKind.Reference, self._svar(7, -88), bits=64)
        return self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.Add, ref, self._c(8)), self._rvar(4))

    @staticmethod
    def _graph(*edges):
        graph = networkx.DiGraph()
        graph.add_edges_from(edges)
        return graph

    def _check_folded(self, block):
        src = block.statements[-1].src
        assert isinstance(src, ITE)
        assert src.cond.op == BinaryOpKind.CmpEQ and src.cond.operands[0].likes(self._rvar(4))
        assert (src.iftrue.varid, src.iffalse.varid) == (2, 1)

    def test_defs_address_and_load_in_three_blocks(self):
        a = Block(0x10, 1, statements=[*self._slots(), self._jump(0x20)])
        b = Block(0x20, 1, statements=[self._assign(self._rvar(5, 32), self._addr()), self._jump(0x30)])
        c = Block(0x30, 1, statements=[self._load(self._rvar(5, 32))])
        assert fold_stack_select_loads(self._graph((a, b), (b, c)), self.m) == 1
        self._check_folded(c)

    def test_address_through_phi_of_one_expression(self):
        # In a junk diamond, both arms carry the same address. The phi of the join is a copy of the address.
        a = Block(0x10, 1, statements=[*self._slots(), self._assign(self._rvar(5, 32), self._addr())])
        b1 = Block(0x20, 1, statements=[self._jump(0x40)])
        b2 = Block(0x30, 1, statements=[self._jump(0x40)])
        phi = Phi(self.m.next_atom(), 64, [((0x20, 1), self._rvar(5, 32)), ((0x30, 1), self._rvar(5, 32))])
        d = Block(0x40, 1, statements=[self._assign(self._rvar(8, 32), phi), self._load(self._rvar(8, 32))])
        assert fold_stack_select_loads(self._graph((a, b1), (a, b2), (b1, d), (b2, d)), self.m) == 1
        self._check_folded(d)

    def test_address_through_loop_phi_with_itself_on_the_back_edge(self):
        a = Block(0x10, 1, statements=[*self._slots(), self._assign(self._rvar(5, 32), self._addr())])
        phi = Phi(self.m.next_atom(), 64, [((0x10, 1), self._rvar(5, 32)), ((0x20, 1), self._rvar(8, 32))])
        h = Block(0x20, 1, statements=[self._assign(self._rvar(8, 32), phi), self._load(self._rvar(8, 32))])
        assert fold_stack_select_loads(self._graph((a, h), (h, h)), self.m) == 1
        self._check_folded(h)

    def test_pick_index_through_phi_uses_known_bits_of_every_source(self):
        # `s = phi(s1, s2)`, where each of s1 and s2 is 0 or 8
        sel2 = self._sel()
        a = Block(
            0x10,
            1,
            statements=[self._assign(self._svar(1, -72), self._c(0xB)), self._assign(self._svar(2, -80), self._c(0xA))],
        )
        b1 = Block(0x20, 1, statements=[self._assign(self._rvar(10), self._sel())])
        b2 = Block(0x30, 1, statements=[self._assign(self._rvar(11), sel2)])
        phi = Phi(self.m.next_atom(), 64, [((0x20, 1), self._rvar(10)), ((0x30, 1), self._rvar(11))])
        ref = UnaryOp(self.m.next_atom(), UnaryOpKind.Reference, self._svar(2, -80), bits=64)
        d = Block(
            0x40,
            1,
            statements=[self._assign(self._rvar(4), phi), self._load(self._bin(BinaryOpKind.Add, self._rvar(4), ref))],
        )
        assert fold_stack_select_loads(self._graph((a, b1), (a, b2), (b1, d), (b2, d)), self.m) == 1
        self._check_folded(d)

    def test_long_definition_chain(self):
        # a VM stack pointer with thousands of `p_i = p_(i-1) + c - c`, each of which is also read twice
        stmts = [*self._slots()]
        ref = UnaryOp(self.m.next_atom(), UnaryOpKind.Reference, self._svar(2, -80), bits=64)
        stmts.append(self._assign(self._rvar(100, 48), ref))
        for i in range(101, 3101):
            prev = self._rvar(i - 1, 48)
            stmts.append(
                self._assign(
                    self._rvar(i, 48),
                    self._bin(BinaryOpKind.Sub, self._bin(BinaryOpKind.Add, prev, self._c(8)), self._c(8)),
                )
            )
        stmts.append(self._load(self._bin(BinaryOpKind.Add, self._rvar(3100, 48), self._rvar(4))))
        block = Block(0x10, 1, statements=stmts)
        assert fold_stack_select_loads(_single(block), self.m) == 1
        self._check_folded(block)

    def test_known_constant_index_reads_the_one_slot(self):
        # the index `(x | 8) & 8` is 8 for any x, through a definition in another block
        x = Register(self.m.next_atom(), 16, 64)
        idx = self._bin(BinaryOpKind.And, self._bin(BinaryOpKind.Or, x, self._c(8)), self._c(8))
        a = Block(0x10, 1, statements=[*self._slots()[:2], self._assign(self._rvar(4), idx), self._jump(0x20)])
        ref = UnaryOp(self.m.next_atom(), UnaryOpKind.Reference, self._svar(2, -80), bits=64)
        b = Block(0x20, 1, statements=[self._load(self._bin(BinaryOpKind.Add, ref, self._rvar(4)))])
        assert fold_stack_select_loads(self._graph((a, b)), self.m) == 1
        src = b.statements[-1].src
        assert isinstance(src, VirtualVariable) and src.varid == 1

    def _stack_addr(self, arm=(), tail=()):
        """The address is in a stack variable and goes through a junk diamond and a stack phi."""
        a = Block(0x10, 1, statements=[*self._slots(), self._assign(self._svar(5, -96), self._addr())])
        b1 = Block(0x20, 1, statements=[*arm, self._jump(0x40)], idx=1)
        b2 = Block(0x30, 1, statements=[self._jump(0x40)], idx=1)
        phi = Phi(self.m.next_atom(), 64, [((0x20, 1), self._svar(5, -96)), ((0x30, 1), self._svar(5, -96))])
        d = Block(0x40, 1, statements=[self._assign(self._svar(8, -96), phi), *tail, self._load(self._svar(8, -96))])
        return self._graph((a, b1), (a, b2), (b1, d), (b2, d)), d

    def test_address_through_stack_phi(self):
        graph, d = self._stack_addr()
        assert fold_stack_select_loads(graph, self.m, (48,)) == 1
        self._check_folded(d)

    def test_address_slot_rewritten_on_one_arm_stays(self):
        graph, _ = self._stack_addr(arm=[self._assign(self._svar(9, -96, 32), self._c(0, 32))])
        assert fold_stack_select_loads(graph, self.m, (48,)) == 0

    def test_address_slot_rewritten_after_the_phi_stays(self):
        graph, _ = self._stack_addr(tail=[self._assign(self._svar(9, -96, 32), self._c(0, 32))])
        assert fold_stack_select_loads(graph, self.m, (48,)) == 0

    def test_address_defined_on_one_path_only_stays(self):
        # at a join without a stack phi, the load names the version of one arm
        a = Block(0x10, 1, statements=[*self._slots()])
        b1 = Block(0x20, 1, statements=[self._assign(self._svar(5, -96), self._addr()), self._jump(0x40)])
        b2 = Block(0x30, 1, statements=[self._jump(0x40)])
        d = Block(0x40, 1, statements=[self._load(self._svar(5, -96))])
        assert fold_stack_select_loads(self._graph((a, b1), (a, b2), (b1, d), (b2, d)), self.m, (48,)) == 0

    def _diamond(self, arm1, arm2):
        a = Block(0x10, 1, statements=[*self._slots()])
        b1 = Block(0x20, 1, statements=[*arm1, self._jump(0x40)])
        b2 = Block(0x30, 1, statements=[*arm2, self._jump(0x40)])
        d = Block(0x40, 1, statements=[self._load(self._addr())])
        return self._graph((a, b1), (a, b2), (b1, d), (b2, d)), d

    def test_pure_flag_helper_in_between_folds(self):
        cf = Call(self.m.next_atom(), "__CFADD__", args=[self._c(1), self._c(2)], bits=8)
        graph, d = self._diamond([self._assign(self._rvar(12, 40), cf)], [])
        assert fold_stack_select_loads(graph, self.m) == 1
        self._check_folded(d)

    def test_slot_redefined_on_one_path_stays(self):
        graph, d = self._diamond([self._assign(self._svar(9, -72), self._c(0xC))], [])
        assert fold_stack_select_loads(graph, self.m) == 0
        assert isinstance(d.statements[-1].src, Load)

    def test_store_on_one_path_stays(self):
        store = Store(self.m.next_atom(), Register(self.m.next_atom(), 24, 64), self._c(0), 8, "Iend_LE")
        graph, _ = self._diamond([store], [])
        assert fold_stack_select_loads(graph, self.m) == 0

    def test_call_on_one_path_stays(self):
        call = SideEffectStatement(self.m.next_atom(), Call(self.m.next_atom(), self._c(0x1000), args=[]))
        graph, _ = self._diamond([], [call])
        assert fold_stack_select_loads(graph, self.m) == 0

    def test_path_from_function_entry_without_the_slot_stays(self):
        # the load's block is also reached from an entry block that defines nothing
        a = Block(0x10, 1, statements=[*self._slots(), self._jump(0x40)])
        e = Block(0x08, 1, statements=[self._assign(self._rvar(4), self._sel()), self._jump(0x40)])
        d = Block(0x40, 1, statements=[self._load(self._addr())])
        assert fold_stack_select_loads(self._graph((e, a), (a, d), (e, d)), self.m) == 0

    def test_slot_redefined_after_the_load_around_a_loop_stays(self):
        a = Block(0x10, 1, statements=[*self._slots()])
        h = Block(
            0x20,
            1,
            statements=[self._load(self._addr()), self._assign(self._svar(9, -72), self._c(0xC))],
        )
        assert fold_stack_select_loads(self._graph((a, h), (h, h)), self.m) == 0


if __name__ == "__main__":
    unittest.main()
