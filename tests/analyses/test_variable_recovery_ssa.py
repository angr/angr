#!/usr/bin/env python3
# pylint: disable=missing-class-docstring, no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import unittest
import warnings

import networkx

import angr
from angr.ailment import Block, Const
from angr.ailment.expression import (
    BinaryOp,
    Call,
    Convert,
    Load,
    Phi,
    Register,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return, SideEffectStatement, Store
from angr.analyses.variable_recovery.variable_recovery_ssa import VariableIntervals
from angr.errors import AngrVariableRecoveryError
from angr.knowledge_plugins.variables.variable_access import VariableAccessSort
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable

BASE = 0x400000


def reg_vvar(varid: int, reg_offset: int = 16, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.REGISTER, oident=reg_offset)


def stack_vvar(varid: int, stack_offset: int, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.STACK, oident=stack_offset)


def const(value: int, bits: int = 64) -> Const:
    return Const(None, value, bits)


def recover(blocks: list[Block], edges: list[tuple[int, int]], legacy: bool = False, native: bool = True):
    proj = angr.load_shellcode(b"\x90" * 0x100, arch="AMD64", load_address=BASE)
    graph = networkx.DiGraph()
    graph.add_nodes_from(blocks)
    graph.add_edges_from((blocks[src], blocks[dst]) for src, dst in edges)
    func = proj.kb.functions.function(addr=BASE, name="dummy", create=True)
    assert func is not None
    if legacy:
        vr = proj.analyses.VariableRecoveryFast(func, func_graph=graph, entry_node_addr=BASE)
    else:
        vr = proj.analyses.VariableRecoverySSA(func, func_graph=graph, entry_node_addr=BASE, native=native)
    return vr, vr.variable_manager[BASE]


def variable_of(manager, block: Block, stmt_idx: int, atom):
    found = manager.find_variables_by_atom(block.addr, stmt_idx, atom, block_idx=block.idx)
    assert len(found) == 1
    return next(iter(found))[0]


class TestVariableRecoverySSA(unittest.TestCase):
    def test_phi_at_a_merge_point_unifies_its_sources(self):
        v0, v1, v2, v3 = reg_vvar(0, 72), reg_vvar(1), reg_vvar(2), reg_vvar(3)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    ConditionalJump(
                        0, BinaryOp(None, "CmpEQ", [v0, const(0)], bits=1), const(BASE + 0x10), const(BASE + 0x20)
                    )
                ],
            ),
            Block(BASE + 0x10, 1, statements=[Assignment(0, v1, const(1)), Jump(1, const(BASE + 0x30))]),
            Block(BASE + 0x20, 1, statements=[Assignment(0, v2, const(2)), Jump(1, const(BASE + 0x30))]),
            Block(
                BASE + 0x30,
                1,
                statements=[
                    Assignment(0, v3, Phi(None, 64, [((BASE + 0x10, 0), v1), ((BASE + 0x20, 0), v2)])),
                    Return(1, [v3]),
                ],
            ),
        ]
        _, manager = recover(blocks, [(0, 1), (0, 2), (1, 3), (2, 3)])

        var1 = variable_of(manager, blocks[1], 0, v1)
        var2 = variable_of(manager, blocks[2], 0, v2)
        var3 = variable_of(manager, blocks[3], 0, v3)
        assert isinstance(var3, SimRegisterVariable)
        assert len({var1, var2, var3}) == 3
        assert manager.get_phi_subvariables(var3) == {var1, var2}

    def test_phi_source_from_a_back_edge_is_linked(self):
        # the loop head reads v2 before the loop body defines it
        v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2)
        blocks = [
            Block(BASE, 1, statements=[Assignment(0, v0, const(0)), Jump(1, const(BASE + 0x10))]),
            Block(
                BASE + 0x10,
                1,
                statements=[
                    Assignment(0, v1, Phi(None, 64, [((BASE, 0), v0), ((BASE + 0x20, 0), v2)])),
                    ConditionalJump(
                        1, BinaryOp(None, "CmpLT", [v1, const(10)], bits=1), const(BASE + 0x20), const(BASE + 0x30)
                    ),
                ],
            ),
            Block(
                BASE + 0x20,
                1,
                statements=[
                    Assignment(0, v2, BinaryOp(None, "Add", [v1, const(1)], bits=64)),
                    Jump(1, const(BASE + 0x10)),
                ],
            ),
            Block(BASE + 0x30, 1, statements=[Return(0, [v1])]),
        ]
        vr, manager = recover(blocks, [(0, 1), (1, 2), (2, 1), (1, 3)])

        var0 = variable_of(manager, blocks[0], 0, v0)
        var1 = variable_of(manager, blocks[1], 0, v1)
        var2 = variable_of(manager, blocks[2], 0, v2)
        assert manager.get_phi_subvariables(var1) == {var0, var2}
        # no variable is created for the register that v2 lives in when the loop head reads v2 early
        assert len(manager.get_variables(sort="reg")) == 3
        assert all(var in vr.var_to_typevars for var in (var0, var1, var2))

    def test_reference_to_a_stack_variable_as_a_call_argument(self):
        s0 = stack_vvar(0, -0x20)
        ref = UnaryOp(None, "Reference", s0, bits=64)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    Assignment(0, s0, const(0)),
                    SideEffectStatement(1, Call(None, const(BASE + 0x80), args=[ref], bits=64)),
                    Return(2, []),
                ],
            )
        ]
        _, manager = recover(blocks, [])

        var = variable_of(manager, blocks[0], 0, s0)
        assert isinstance(var, SimStackVariable)
        assert var.offset == -0x20
        assert var.size == 8
        accesses = manager.get_variable_accesses(var)
        assert {access.access_type for access in accesses} == {VariableAccessSort.WRITE, VariableAccessSort.REFERENCE}

    def test_global_store_and_load_share_a_variable(self):
        v0, v1 = reg_vvar(0), reg_vvar(1)
        store_addr = const(BASE + 0x80)
        load_addr = const(BASE + 0x80)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    Assignment(0, v0, const(5, 32)),
                    Store(1, store_addr, reg_vvar(0, bits=32), 4, "Iend_LE"),
                    Jump(2, const(BASE + 0x10)),
                ],
            ),
            Block(
                BASE + 0x10,
                1,
                statements=[
                    Assignment(0, v1, Load(None, load_addr, 4, "Iend_LE")),
                    Return(1, [v1]),
                ],
            ),
        ]
        vr, _ = recover(blocks, [(0, 1)])

        global_manager = vr.variable_manager.global_manager
        stored = variable_of(global_manager, blocks[0], 1, store_addr)
        loaded = variable_of(global_manager, blocks[1], 0, load_addr)
        assert isinstance(stored, SimMemoryVariable)
        assert stored.addr == BASE + 0x80
        assert stored is loaded

    def test_every_block_is_processed_once(self):
        v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2)
        blocks = [
            Block(BASE, 1, statements=[Assignment(0, v0, const(0)), Jump(1, const(BASE + 0x10))]),
            Block(
                BASE + 0x10,
                1,
                statements=[
                    Assignment(0, v1, Phi(None, 64, [((BASE, 0), v0), ((BASE + 0x10, 0), v2)])),
                    Assignment(1, v2, BinaryOp(None, "Add", [v1, const(1)], bits=64)),
                    ConditionalJump(
                        2, BinaryOp(None, "CmpLT", [v2, const(10)], bits=1), const(BASE + 0x10), const(BASE + 0x20)
                    ),
                ],
            ),
            Block(BASE + 0x20, 1, statements=[Return(0, [v2])]),
        ]
        _, manager = recover(blocks, [(0, 1), (1, 1), (1, 2)])

        var2 = variable_of(manager, blocks[1], 1, v2)
        writes = [
            access for access in manager.get_variable_accesses(var2) if access.access_type == VariableAccessSort.WRITE
        ]
        assert len(writes) == 1

    def test_register_assignment_is_rejected(self):
        blocks = [
            Block(
                BASE,
                1,
                statements=[Assignment(0, Register(None, 16, 64), const(0)), Return(1, [])],
            )
        ]
        with self.assertRaises(AngrVariableRecoveryError):
            recover(blocks, [])

    def test_register_expression_is_rejected(self):
        blocks = [
            Block(
                BASE,
                1,
                statements=[Assignment(0, reg_vvar(0), Register(None, 24, 64)), Return(1, [])],
            )
        ]
        with self.assertRaises(AngrVariableRecoveryError):
            recover(blocks, [])

    def test_unreachable_block_may_use_registers(self):
        # Clinic does not transform unreachable blocks into SSA form
        blocks = [
            Block(BASE, 1, statements=[Assignment(0, reg_vvar(0), const(0)), Return(1, [])]),
            Block(BASE + 0x10, 1, statements=[Assignment(0, Register(None, 16, 64), const(0)), Return(1, [])]),
        ]
        _, manager = recover(blocks, [])
        assert len(manager.get_variables(sort="reg")) == 2

    def test_variable_recovery_fast_warns_on_ail_graphs(self):
        blocks = [Block(BASE, 1, statements=[Assignment(0, reg_vvar(0), const(0)), Return(1, [])])]
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            recover(blocks, [], legacy=True)
        assert any(
            issubclass(w.category, DeprecationWarning) and "VariableRecoverySSA" in str(w.message) for w in caught
        )


def engine_outputs(blocks: list[Block], edges: list[tuple[int, int]], native: bool):
    vr, manager = recover(blocks, edges, native=native)
    assert vr.native is native
    constraints = sorted(repr(c) for c in vr.type_constraints[vr.func_typevar])
    typevars = sorted((repr(var), sorted(repr(tv) for tv in tvs)) for var, tvs in vr.var_to_typevars.items())
    accesses = sorted(
        repr((var, access.access_type, access.location, access.offset, access.atom_hash))
        for var in manager.get_variables()
        for access in manager.get_variable_accesses(var)
    )
    return constraints, typevars, accesses, vr.tv_manager._counter


class TestNativeEngine(unittest.TestCase):
    """
    The native engine and the Python engine of VariableRecoverySSA must produce the same type constraints and the same
    variable accesses.
    """

    def test_loop_with_phi(self):
        def build():
            v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2)
            return [
                Block(BASE, 1, statements=[Assignment(0, v0, const(0)), Jump(1, const(BASE + 0x10))]),
                Block(
                    BASE + 0x10,
                    1,
                    statements=[
                        Assignment(0, v1, Phi(None, 64, [((BASE, 0), v0), ((BASE + 0x10, 0), v2)])),
                        Assignment(1, v2, BinaryOp(None, "Add", [v1, const(1)], bits=64)),
                        ConditionalJump(
                            2, BinaryOp(None, "CmpLT", [v2, const(10)], bits=1), const(BASE + 0x10), const(BASE + 0x20)
                        ),
                    ],
                ),
                Block(BASE + 0x20, 1, statements=[Return(0, [v2])]),
            ]

        edges = [(0, 1), (1, 1), (1, 2)]
        assert engine_outputs(build(), edges, True) == engine_outputs(build(), edges, False)

    def test_memory_accesses(self):
        def build():
            v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2, bits=32)
            s0 = stack_vvar(3, -0x18)
            return [
                Block(
                    BASE,
                    1,
                    statements=[
                        Assignment(0, v0, Load(None, const(BASE + 0x80), 8, "Iend_LE")),
                        Assignment(1, s0, BinaryOp(None, "Add", [v0, const(0x10)], bits=64)),
                        Assignment(2, v1, Load(None, s0, 8, "Iend_LE")),
                        Assignment(3, v2, Convert(None, 64, 32, False, v1)),
                        Store(4, BinaryOp(None, "Add", [v0, const(8)], bits=64), v2, 4, "Iend_LE"),
                        Store(5, const(BASE + 0x90), v1, 8, "Iend_LE"),
                        Return(6, [v2]),
                    ],
                ),
            ]

        assert engine_outputs(build(), [], True) == engine_outputs(build(), [], False)

    def test_python_engine_is_used_for_a_manager_with_records(self):
        v0 = reg_vvar(0)
        blocks = [Block(BASE, 1, statements=[Assignment(0, v0, const(0)), Return(1, [v0])])]
        vr, _ = recover(blocks, [])
        assert vr.native
        again = vr.project.analyses.VariableRecoverySSA(vr.function, func_graph=vr.func_graph, entry_node_addr=BASE)
        assert not again.native


class TestVariableIntervals(unittest.TestCase):
    def test_load_requires_full_coverage(self):
        a = (0, SimStackVariable(0, 4, ident="a"))
        b = (0, SimStackVariable(4, 4, ident="b"))
        intervals = VariableIntervals()
        intervals.store(0, 4, (a,))
        assert intervals.load(0, 4) == [a]
        assert intervals.load(1, 2) == [a]
        assert intervals.load(0, 8) is None
        assert intervals.load(4, 4) is None

        intervals.store(4, 4, (b,))
        assert intervals.load(0, 8) == [a, b]
        intervals.store(12, 4, (b,))
        assert intervals.load(4, 12) is None

    def test_store_splits_overlapped_intervals(self):
        a = (0, SimStackVariable(0, 8, ident="a"))
        b = (0, SimStackVariable(2, 1, ident="b"))
        c = (0, SimStackVariable(-4, 16, ident="c"))
        intervals = VariableIntervals()
        intervals.store(0, 8, (a,))
        intervals.store(2, 1, (b,))
        assert intervals.load(0, 2) == [a]
        assert intervals.load(2, 1) == [b]
        assert intervals.load(3, 5) == [a]
        assert intervals.load(0, 8) == [a, b]

        intervals.store(-4, 16, (c,))
        assert intervals.load(0, 8) == [c]


if __name__ == "__main__":
    unittest.main()
