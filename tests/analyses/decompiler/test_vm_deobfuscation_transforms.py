#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import unittest
from types import SimpleNamespace

import networkx

import angr
from angr.ailment import Manager
from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Call, Const, Load, Register, VEXCCallExpression
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, Return, SideEffectStatement, Store
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.decompiler.peephole_optimizations import (
    ConstantDereferences,
    ReadOnlyConstantDereferences,
    vm_peephole_optimizations,
)
from angr.analyses.decompiler.vm_deobfuscation_simplifier import VMDeobfuscationSimplifierMixin

G, FLAGS = 0x601000, 0x601010
_ids = itertools.count(1)


def _c(value: int, bits: int = 64) -> Const:
    return Const(next(_ids), value, bits)


def _label(addr: int) -> Label:
    return Label(next(_ids), f"L{addr:x}", ins_addr=addr, block_idx=None)


def _themida_flag_graph(copy_check: bool = False) -> networkx.DiGraph:
    """
    g = 0; if (flags & 64) == 0 goto set else goto check
    set:   g = 1; goto check
    check: if g == 0 goto d else goto e
    """
    flags = BinaryOp(next(_ids), BinaryOpKind.And, [Load(next(_ids), _c(FLAGS), 4, "Iend_LE"), _c(64, 32)], False)
    cond = BinaryOp(next(_ids), BinaryOpKind.CmpEQ, [flags, _c(0, 32)], False)
    head = Block(
        0x400000,
        4,
        statements=[
            _label(0x400000),
            Store(next(_ids), _c(G), _c(0, 8), 1, "Iend_LE", ins_addr=0x400000),
            ConditionalJump(next(_ids), cond, _c(0x400010), _c(0x400020), ins_addr=0x400001),
        ],
    )
    set_g = Block(
        0x400010,
        4,
        statements=[
            _label(0x400010),
            Store(next(_ids), _c(G), _c(1, 8), 1, "Iend_LE", ins_addr=0x400010),
            Jump(next(_ids), _c(0x400020), ins_addr=0x400011),
        ],
    )
    g_is_zero = BinaryOp(next(_ids), BinaryOpKind.CmpEQ, [Load(next(_ids), _c(G), 1, "Iend_LE"), _c(0, 8)], False)
    check = Block(
        0x400020,
        4,
        statements=[
            _label(0x400020),
            ConditionalJump(next(_ids), g_is_zero, _c(0x400030), _c(0x400040), ins_addr=0x400020),
        ],
    )
    d = Block(0x400030, 1, statements=[Return(next(_ids), [], ins_addr=0x400030)])
    e = Block(0x400040, 1, statements=[Return(next(_ids), [], ins_addr=0x400040)])
    if copy_check:
        # set jumps to its own copy of check, as it does after block duplication
        check_copy = Block(0x400020, 4, statements=list(check.statements), idx=1)
        edges = [(head, set_g), (head, check), (set_g, check_copy), (check, d), (check, e), (check_copy, d)]
        return networkx.DiGraph([*edges, (check_copy, e)])
    return networkx.DiGraph([(head, set_g), (head, check), (set_g, check), (check, d), (check, e)])


def _eflags_check_graph(leaf) -> networkx.DiGraph:
    """
    if (((((leaf | 2) | a) | b) | c) & 64) == 0, as Themida checks ZF on x86
    """
    expr = leaf
    for value in (2, 0x10, 0x20, 0x40):
        expr = BinaryOp(next(_ids), BinaryOpKind.Or, [expr, _c(value, 32)], False)
    cond = BinaryOp(
        next(_ids),
        BinaryOpKind.CmpEQ,
        [BinaryOp(next(_ids), BinaryOpKind.And, [expr, _c(64, 32)], False), _c(0, 32)],
        False,
    )
    head = Block(0x400000, 4, statements=[ConditionalJump(next(_ids), cond, _c(0x400010), _c(0x400020), ins_addr=1)])
    d = Block(0x400010, 1, statements=[Return(next(_ids), [], ins_addr=0x400010)])
    e = Block(0x400020, 1, statements=[Return(next(_ids), [], ins_addr=0x400020)])
    return networkx.DiGraph([(head, d), (head, e)])


class _Host(VMDeobfuscationSimplifierMixin):
    def __init__(self):
        self.project = angr.load_shellcode(b"\xc3" * 0x100, arch="amd64", load_address=0x400000)
        self.kb = self.project.kb
        self.function = self.kb.functions.function(addr=0x400000, create=True)
        self._ail_manager = Manager()
        self.entry_node_addr = (0x400000, None)
        self.stack_items = {}
        self.arg_vvars = {}

    def _run_simplification_passes(self, ail_graph, **kwargs):
        # this method replaces the pass runner of Clinic
        return None, ail_graph


class TestFoldConstantBranches(unittest.TestCase):
    def _graph(self, cond, false_target=0x400020):
        head = Block(
            0x400000,
            4,
            statements=[
                _label(0x400000),
                ConditionalJump(next(_ids), cond, _c(0x400010), _c(false_target), ins_addr=0x400000),
            ],
        )
        a = Block(0x400010, 1, statements=[Return(next(_ids), [], ins_addr=0x400010)])
        b = Block(0x400020, 1, statements=[Return(next(_ids), [], ins_addr=0x400020)])
        graph = networkx.DiGraph([(head, a), (head, b)])
        return graph, head, a, b

    def test_constant_condition_takes_its_target(self):
        for value, taken in ((1, 0x400010), (0, 0x400020)):
            graph, head, _a, _b = self._graph(_c(value, 1))
            assert VMDeobfuscationSimplifierMixin._vm_fold_constant_branches(graph) == 1
            assert isinstance(head.statements[-1], Jump) and head.statements[-1].target.value == taken
            assert [succ.addr for succ in graph.successors(head)] == [taken]

    def test_unknown_condition_or_one_target_stays(self):
        flags = BinaryOp(next(_ids), BinaryOpKind.CmpEQ, [Load(next(_ids), _c(FLAGS), 4, "Iend_LE"), _c(0, 32)], False)
        graph, head, *_ = self._graph(flags)
        assert VMDeobfuscationSimplifierMixin._vm_fold_constant_branches(graph) == 0
        graph, head, *_ = self._graph(_c(1, 1), false_target=0x400010)
        assert VMDeobfuscationSimplifierMixin._vm_fold_constant_branches(graph) == 0
        assert isinstance(head.statements[-1], ConditionalJump)


class TestRemoveRedundantConditionalCheck(unittest.TestCase):
    def test_flag_copy_branch_is_folded(self):
        graph = _Host().remove_redundant_conditional_check(_themida_flag_graph())
        assert sorted(node.addr for node in graph) == [0x400000, 0x400030, 0x400040]
        head = next(node for node in graph if node.addr == 0x400000)
        jump = head.statements[-1]
        assert isinstance(jump, ConditionalJump)
        # `flags & 64 == 0` sets g, so the false target of the check is taken
        assert (jump.true_target.value, jump.false_target.value) == (0x400040, 0x400030)
        assert jump.tags["ins_addr"] == 0x400020

    def test_flag_copy_branch_with_copied_check_is_folded(self):
        graph = _Host().remove_redundant_conditional_check(_themida_flag_graph(copy_check=True))
        assert sorted(node.addr for node in graph) == [0x400000, 0x400030, 0x400040]
        head = next(node for node in graph if node.addr == 0x400000)
        assert (head.statements[-1].true_target.value, head.statements[-1].false_target.value) == (0x400040, 0x400030)

    def test_eflags_or_chain_is_dropped(self):
        ccall = VEXCCallExpression(next(_ids), "x86g_calculate_eflags_all", (_c(15, 32),), bits=32)
        graph = _Host().calculate_flags_simplifier(_eflags_check_graph(ccall))
        cond = next(node for node in graph if node.addr == 0x400000).statements[-1].condition
        assert cond.operands[0].operands[0] is ccall or cond.operands[0].operands[0].likes(ccall)
        # we leave any other leaf alone
        load = Load(next(_ids), _c(FLAGS, 64), 4, "Iend_LE")
        graph = _Host().calculate_flags_simplifier(_eflags_check_graph(load))
        cond = next(node for node in graph if node.addr == 0x400000).statements[-1].condition
        assert cond.operands[0].operands[0].op == BinaryOpKind.Or

    def test_transforms_raise_nothing(self):
        # the driver swallows exceptions, so we run every transform directly
        host = _Host()
        for name in dict.fromkeys(name for name, _ in _Host.VM_DEOBF_TRANSFORMS):
            getattr(host, name)(_themida_flag_graph())


def _store_then_load_graph(g1: int, g2: int, self_loop: bool = False) -> networkx.DiGraph:
    """
    node: *g1 = *g2 - 0x10; goto succ
    succ: rax = *g1 + 0x30; goto tail
    """
    head = Block(0x400000, 1, statements=[_label(0x400000), Jump(next(_ids), _c(0x400010), ins_addr=0x400000)])
    data = BinaryOp(next(_ids), BinaryOpKind.Sub, [Load(next(_ids), _c(g2), 8, "Iend_LE"), _c(0x10)], False)
    node = Block(
        0x400010,
        4,
        statements=[
            _label(0x400010),
            Store(next(_ids), _c(g1), data, 8, "Iend_LE", ins_addr=0x400010),
            Jump(next(_ids), _c(0x400020), ins_addr=0x400011),
        ],
    )
    src = BinaryOp(next(_ids), BinaryOpKind.Add, [Load(next(_ids), _c(g1), 8, "Iend_LE"), _c(0x30)], False)
    succ = Block(
        0x400020,
        4,
        statements=[
            _label(0x400020),
            Assignment(next(_ids), Register(next(_ids), 16, 64), src, ins_addr=0x400020),
            Jump(next(_ids), _c(0x400030), ins_addr=0x400021),
        ],
    )
    tail = Block(0x400030, 1, statements=[Return(next(_ids), [], ins_addr=0x400030)])
    graph = networkx.DiGraph([(head, node), (node, succ), (succ, tail)])
    if self_loop:
        graph.add_edge(succ, succ)
    return graph


class TestStaleAILUses(unittest.TestCase):
    def test_seeded_register_becomes_entry_assignment(self):
        host = _Host()
        host.entry_node_addr = (0x400000, 0)
        host.ail_propagator_init_values = {"reg": [(16, SimpleNamespace(one_expr=_c(0x1234)))]}
        entry = Block(0x400000, 1, statements=[_label(0x400000), Return(next(_ids), [], ins_addr=0x400000)])
        graph = networkx.DiGraph()
        graph.add_node(entry)
        Clinic._seed_entry_block_with_initial_values(host, graph)
        seeded = entry.statements[1]
        assert isinstance(seeded, Assignment) and isinstance(seeded.dst, Register)
        assert (seeded.dst.reg_offset, seeded.dst.bits, seeded.src.value) == (16, 64, 0x1234)

    def test_store_then_load_across_blocks_is_forwarded(self):
        graph = _Host().consecutive_store_load_across_blocks(_store_then_load_graph(G, FLAGS))
        src = next(node for node in graph if node.addr == 0x400020).statements[1].src
        assert (src.op, src.operands[0].addr.value, src.operands[1].value) == (BinaryOpKind.Add, FLAGS, 0x20)

    def test_store_then_load_is_kept_when_the_slots_may_differ(self):
        # The store overlaps the slot that it read, or the load runs again without the store.
        for graph in (_store_then_load_graph(G, G + 4), _store_then_load_graph(G, FLAGS, self_loop=True)):
            graph = _Host().consecutive_store_load_across_blocks(graph)
            src = next(node for node in graph if node.addr == 0x400020).statements[1].src
            assert (src.operands[0].addr.value, src.operands[1].value) == (G, 0x30)

    def test_cyclic_def_use_keeps_calls(self):
        # The loop runs rax = strlen(*g) and then *g = rax. Nothing else reads g, but we must keep the call.
        host = _Host()
        host.project.hook(0x400080, angr.SIM_PROCEDURES["libc"]["strlen"]())
        callee = host.kb.functions.function(addr=0x400080, create=True)
        callee.calling_convention = host.project.factory.cc()
        callee.prototype = angr.SIM_LIBRARIES["libc.so.6"][0].get_prototype("strlen").with_arch(host.project.arch)
        for as_assignment in (False, True):
            call = Call(next(_ids), _c(0x400080), args=[Load(next(_ids), _c(G), 8, "Iend_LE")], bits=64)
            rax = Register(next(_ids), 16, 64)
            if as_assignment:
                call_stmt = Assignment(next(_ids), rax, call, ins_addr=0x400010)
            else:
                call_stmt = SideEffectStatement(next(_ids), call, rax, ins_addr=0x400010)
            cond = BinaryOp(next(_ids), BinaryOpKind.CmpEQ, [Register(next(_ids), 72, 64), _c(0)], False)
            head = Block(0x400000, 1, statements=[Jump(next(_ids), _c(0x400010), ins_addr=0x400000)])
            loop = Block(
                0x400010,
                4,
                statements=[
                    call_stmt,
                    Store(next(_ids), _c(G), Register(next(_ids), 16, 64), 8, "Iend_LE", ins_addr=0x400011),
                    ConditionalJump(next(_ids), cond, _c(0x400010), _c(0x400020), ins_addr=0x400012),
                ],
            )
            tail = Block(0x400020, 1, statements=[Return(next(_ids), [], ins_addr=0x400020)])
            graph = host._remove_cyclic_def_use(networkx.DiGraph([(head, loop), (loop, loop), (loop, tail)]))
            kept = next(node for node in graph if node.addr == 0x400010).statements
            assert any(stmt.likes(call_stmt) for stmt in kept)


class TestVMDecompilerPasses(unittest.TestCase):
    # mov dword [rsp+0x10], "abcd"; mov byte [rsp+0x14], 0; lea rcx, [rsp+0x10]; call puts; ret
    CODE = bytes.fromhex("4883ec28c744241061626364c644241400488d4c2410e8e50000004883c428c3").ljust(0x100, b"\x90")

    def _decompile(self, vm: bool) -> str:
        proj = angr.load_shellcode(self.CODE + b"\xc3", arch="amd64", load_address=0x400000)
        proj.hook(0x400100, angr.SIM_PROCEDURES["libc"]["puts"]())
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000])
        dec = proj.analyses.Decompiler(proj.kb.functions[0x400000], cfg=cfg.model, vm_deobfuscation=vm, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text

    def test_blob_memory_is_not_constant(self):
        # a VM body is decompiled from a writable process dump loaded as a blob
        proj = angr.load_shellcode(b"\x01" * 0x100, arch="amd64", load_address=0x400000)
        load = Load(next(_ids), _c(0x400010), 1, "Iend_LE")
        assert ConstantDereferences(proj, proj.kb, Manager(), 0x400000).optimize(load) is not None
        assert ReadOnlyConstantDereferences(proj, proj.kb, Manager(), 0x400000).optimize(load) is None
        opts = vm_peephole_optimizations()
        assert ReadOnlyConstantDereferences in opts and ConstantDereferences not in opts

    def test_constant_frame_stores_stay_stores(self):
        assert "strcpy" in self._decompile(False)
        assert "strcpy" not in self._decompile(True)


if __name__ == "__main__":
    unittest.main()
