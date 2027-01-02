#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import archinfo

from angr import ailment
from angr.ailment.expression import BinaryOpKind
from angr.analyses.decompiler.condition_processor import ConditionProcessor
from angr.analyses.decompiler.empty_node_remover import EmptyNodeRemover
from angr.analyses.decompiler.structurer_nodes import (
    BreakNode,
    CodeNode,
    ConditionNode,
    LoopNode,
    MultiNode,
    SequenceNode,
)
from angr.utils.hashing import stable_hash


class TestStructurerNodeAddresses(unittest.TestCase):
    def test_codenode_addr_is_fixed_at_construction(self):
        node = CodeNode(ailment.Block(0x400000, 0), None)
        assert node.addr == 0x400000

        # replacing the inner node must not move the CodeNode
        node.node = SequenceNode(0x400100, nodes=[])
        assert node.addr == 0x400000

    def test_codenode_copy_preserves_addr(self):
        node = CodeNode(ailment.Block(0x400000, 0, idx=3), None)
        assert (node.addr, node.idx) == (0x400000, 3)
        assert (node.copy().addr, node.copy().idx) == (0x400000, 3)

    def test_empty_node_remover_keeps_root_addr(self):
        # an all-empty region must not collapse to a sequence at a sentinel address
        root = SequenceNode(0x400000, nodes=[SequenceNode(0x400004, nodes=[])])
        result = EmptyNodeRemover(root, None).result
        assert isinstance(result, SequenceNode)
        assert result.nodes == []
        assert result.addr == 0x400000

    def test_loopnode_addr_is_fixed_at_construction(self):
        loop = LoopNode("while", None, SequenceNode(0x400000, nodes=[]))
        assert loop.addr == 0x400000
        assert loop.continue_addr == 0x400000

        loop.sequence_node = SequenceNode(0x400100, nodes=[])
        assert loop.addr == 0x400000

    def test_loopnode_explicit_addrs_win_and_survive_copy(self):
        loop = LoopNode("while", None, SequenceNode(0x400100, nodes=[]), addr=0x400000, continue_addr=0x400080)
        assert (loop.addr, loop.continue_addr) == (0x400000, 0x400080)
        copied = loop.copy()
        assert (copied.addr, copied.continue_addr) == (0x400000, 0x400080)


class TestEmptyNodeRemoverConditions(unittest.TestCase):
    """
    An if whose arms are both empty is removed, but evaluating its condition still makes the calls in it.
    """

    def setUp(self):
        self.manager = ailment.Manager()

    def _const(self, value):
        return ailment.Expr.Const(self.manager.next_atom(), value, 32)

    def _reg(self, offset):
        return ailment.Expr.Register(self.manager.next_atom(), offset, 32, ins_addr=0x1000)

    def _call(self):
        return ailment.Expr.Call(
            self.manager.next_atom(), self._const(0x2000), args=[self._reg(12)], bits=32, ins_addr=0x1004
        )

    def _cmp(self, op, lhs, rhs):
        return ailment.Expr.BinaryOp(self.manager.next_atom(), op, [lhs, rhs], False, bits=1, ins_addr=0x1008)

    def _remove(self, cond, **kwargs):
        ret = ailment.Block(0x1100, 1, statements=[ailment.Stmt.Return(self.manager.next_atom(), [], ins_addr=0x1100)])
        if_node = ConditionNode(
            0x1008, None, cond, ailment.Block(0x1010, 0, statements=[]), false_node=ailment.Block(0x1020, 0)
        )
        result = EmptyNodeRemover(SequenceNode(0x1000, nodes=[if_node, ret]), self.manager, **kwargs).result
        assert result.nodes[-1] is ret
        return result.nodes[:-1]

    def test_condition_without_a_call_is_removed(self):
        cond = self._cmp(BinaryOpKind.CmpLE, self._reg(8), self._const(0xFFFFF000))
        assert self._remove(cond, claripy_ast_conditions=False) == []

    def test_call_in_the_condition_is_kept_as_a_statement(self):
        call = self._call()
        nodes = self._remove(self._cmp(BinaryOpKind.CmpGT, call, self._const(0xFFFFF000)), claripy_ast_conditions=False)
        assert len(nodes) == 1 and isinstance(nodes[0], ailment.Block)
        (stmt,) = nodes[0].statements
        assert isinstance(stmt, ailment.Stmt.SideEffectStatement)
        assert stmt.expr == call
        assert stmt.tags["ins_addr"] == 0x1004

    def test_call_evaluated_on_some_paths_keeps_the_if(self):
        # in `a != 0 && f() != 0`, f is only called when a != 0, so it cannot become a statement of its own
        cond = ailment.Expr.BinaryOp(
            self.manager.next_atom(),
            BinaryOpKind.LogicalAnd,
            [
                self._cmp(BinaryOpKind.CmpNE, self._reg(16), self._const(0)),
                self._cmp(BinaryOpKind.CmpNE, self._call(), self._const(0)),
            ],
            False,
            bits=1,
        )
        nodes = self._remove(cond, claripy_ast_conditions=False)
        assert len(nodes) == 1 and isinstance(nodes[0], ConditionNode)
        assert nodes[0].condition is cond
        assert isinstance(nodes[0].true_node, ailment.Block) and not nodes[0].true_node.statements
        assert nodes[0].false_node is None

    def test_call_in_a_claripy_condition_is_kept_through_the_condition_processor(self):
        cond_proc = ConditionProcessor(archinfo.ArchX86(), self.manager)
        call = self._call()
        cond = cond_proc.claripy_ast_from_ail_condition(self._cmp(BinaryOpKind.CmpGT, call, self._const(0xFFFFF000)))
        assert cond_proc.claripy_ast_has_call(cond)
        nodes = self._remove(cond, cond_proc=cond_proc)
        assert len(nodes) == 1 and isinstance(nodes[0], ailment.Block)
        (stmt,) = nodes[0].statements
        assert isinstance(stmt, ailment.Stmt.SideEffectStatement)
        assert stmt.expr == call

        # without a call, and without a condition processor to look inside, the if goes as before
        no_call = cond_proc.claripy_ast_from_ail_condition(
            self._cmp(BinaryOpKind.CmpLE, self._reg(8), self._const(0xFFFFF000))
        )
        assert not cond_proc.claripy_ast_has_call(no_call)
        assert self._remove(no_call, cond_proc=cond_proc) == []
        assert self._remove(cond) == []


class TestStructurerNodeHashing(unittest.TestCase):
    """Structurer nodes must not fall back to object.__hash__: an id()-derived hash makes the iteration order of
    RegionOverlay._members (and every other set of structurer nodes) differ between runs, which in turn changes the
    decompiler output. See the region member ordering in RecursiveStructurer._structure_overlay_tree."""

    def test_hash_does_not_depend_on_object_identity(self):
        addrs = [0x400000 + i * 0x10 for i in range(64)]
        first = [n.addr for n in {SequenceNode(addr, nodes=[]) for addr in addrs}]
        second = [n.addr for n in {SequenceNode(addr, nodes=[]) for addr in addrs}]
        assert first == second

    def test_hash_is_stable_under_in_place_editing(self):
        seq = SequenceNode(0x400000, nodes=[])
        loop = LoopNode("while", None, seq)
        code = CodeNode(seq, None)
        members = {seq, loop, code}
        hashes = [hash(seq), hash(loop), hash(code)]

        seq.add_node(ailment.Block(0x400010, 0))
        seq.addr = 0x400010
        loop.sequence_node = SequenceNode(0x400020, nodes=[])
        code.node = SequenceNode(0x400020, nodes=[])

        assert [hash(seq), hash(loop), hash(code)] == hashes
        assert all(node in members for node in (seq, loop, code))

    def test_distinct_nodes_sharing_an_address_stay_distinct(self):
        a = SequenceNode(0x400000, nodes=[])
        b = SequenceNode(0x400000, nodes=[])
        assert a != b
        assert len({a, b}) == 2

        d = {a: "a", b: "b"}
        assert len(d) == 2
        assert d[a] == "a"
        assert d[b] == "b"

    def test_node_type_participates_in_the_hash(self):
        assert hash(SequenceNode(0x400000, nodes=[])) != hash(BreakNode(0x400000, None))


class TestMultiNodeHashing(unittest.TestCase):
    def test_hash_is_seed_and_identity_independent(self):
        # hash(str) and hash(class) are both process-specific; stable_hash() is neither
        node = MultiNode([ailment.Block(0x400000, 0, idx=2)])
        assert hash(node) == stable_hash((MultiNode, 0x400000, 2))

    def test_hash_is_stable_under_in_place_editing(self):
        node = MultiNode([ailment.Block(0x400000, 0)])
        members = {node}
        h = hash(node)

        node.nodes.append(ailment.Block(0x400010, 0))
        assert hash(node) == h
        assert node in members

    def test_distinct_nodes_sharing_an_address_hash_alike(self):
        assert hash(MultiNode([ailment.Block(0x400000, 0)])) == hash(MultiNode([ailment.Block(0x400000, 0)]))


if __name__ == "__main__":
    unittest.main()
