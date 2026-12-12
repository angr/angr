#!/usr/bin/env python3
# pylint: disable=missing-class-docstring, no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import unittest
import warnings

import networkx

import angr
from angr.ailment import Block, Const
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Convert,
    Load,
    Phi,
    Register,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return, SideEffectStatement, Store
from angr.errors import AngrVariableRecoveryError
from angr.knowledge_plugins.variables.variable_access import VariableAccessSort
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable
from tests.common import bin_location

BASE = 0x400000


def reg_vvar(varid: int, reg_offset: int = 16, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.REGISTER, oident=reg_offset)


def stack_vvar(varid: int, stack_offset: int, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.STACK, oident=stack_offset)


def const(value: int, bits: int = 64) -> Const:
    return Const(None, value, bits)


def recover(blocks: list[Block], edges: list[tuple[int, int]], legacy: bool = False):
    proj = angr.load_shellcode(b"\x90" * 0x100, arch="AMD64", load_address=BASE)
    graph = networkx.DiGraph()
    graph.add_nodes_from(blocks)
    graph.add_edges_from((blocks[src], blocks[dst]) for src, dst in edges)
    func = proj.kb.functions.function(addr=BASE, name="dummy", create=True)
    assert func is not None
    if legacy:
        vr = proj.analyses.VariableRecoveryFast(func, func_graph=graph, entry_node_addr=BASE)
    else:
        vr = proj.analyses.VariableRecoverySSA(func, func_graph=graph, entry_node_addr=BASE)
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
                        0,
                        BinaryOp(None, BinaryOpKind.CmpEQ, [v0, const(0)], bits=1),
                        const(BASE + 0x10),
                        const(BASE + 0x20),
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
                        1,
                        BinaryOp(None, BinaryOpKind.CmpLT, [v1, const(10)], bits=1),
                        const(BASE + 0x20),
                        const(BASE + 0x30),
                    ),
                ],
            ),
            Block(
                BASE + 0x20,
                1,
                statements=[
                    Assignment(0, v2, BinaryOp(None, BinaryOpKind.Add, [v1, const(1)], bits=64)),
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
        ref = UnaryOp(None, UnaryOpKind.Reference, s0, bits=64)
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

    @staticmethod
    def _diamond(left: list, right: list, tail: list) -> tuple[list[Block], list[tuple[int, int]]]:
        v0 = reg_vvar(0, 72)
        cond = BinaryOp(None, BinaryOpKind.CmpEQ, [v0, const(0)], bits=1)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    Assignment(0, v0, const(5)),
                    ConditionalJump(1, cond, const(BASE + 0x10), const(BASE + 0x20)),
                ],
            ),
            Block(BASE + 0x10, 1, statements=[*left, Jump(len(left), const(BASE + 0x30))]),
            Block(BASE + 0x20, 1, statements=[*right, Jump(len(right), const(BASE + 0x30))]),
            Block(BASE + 0x30, 1, statements=[*tail, Return(len(tail), [])]),
        ]
        return blocks, [(0, 1), (0, 2), (1, 3), (2, 3)]

    def test_undefined_register_read_in_sibling_branches_has_one_variable(self):
        # no statement defines live_in, and neither branch reaches the other
        live_in = reg_vvar(9, 24)
        blocks, edges = self._diamond(
            [Store(0, live_in, const(0), 8, "Iend_LE")],
            [Store(0, live_in, const(1), 8, "Iend_LE")],
            [Store(0, live_in, const(2), 8, "Iend_LE")],
        )
        _, manager = recover(blocks, edges)

        variables = {variable_of(manager, block, 0, live_in) for block in blocks[1:]}
        assert len(variables) == 1
        assert len([var for var in manager.get_variables(sort="reg") if var.reg == 24]) == 1

    def test_undefined_register_read_by_a_phi_in_a_sibling_branch_has_one_variable(self):
        live_in, v1, v2 = reg_vvar(9, 24), reg_vvar(1, 32), reg_vvar(2, 32)
        phi = Phi(None, 64, [((BASE + 0x10, 0), live_in), ((BASE + 0x20, 0), v1)])
        blocks, edges = self._diamond(
            [Store(0, live_in, const(0), 8, "Iend_LE")],
            [Assignment(0, v1, live_in)],
            [Assignment(0, v2, phi)],
        )
        _, manager = recover(blocks, edges)

        var = variable_of(manager, blocks[1], 0, live_in)
        assert variable_of(manager, blocks[2], 0, live_in) is var
        assert var in manager.get_phi_subvariables(variable_of(manager, blocks[3], 0, v2))
        assert len([v for v in manager.get_variables(sort="reg") if v.reg == 24]) == 1

    def test_second_reader_of_an_undefined_register_passes_the_variable_on(self):
        # other and live_in are two undefined values of one register, like the values of a register after two calls
        live_in, other = reg_vvar(9, 24), reg_vvar(10, 24)
        blocks, edges = self._diamond(
            [Store(0, live_in, const(0), 8, "Iend_LE")],
            [Store(0, live_in, const(1), 8, "Iend_LE"), Store(1, other, const(2), 8, "Iend_LE")],
            [],
        )
        _, manager = recover(blocks, edges)

        var = variable_of(manager, blocks[1], 0, live_in)
        assert variable_of(manager, blocks[2], 0, live_in) is var
        assert variable_of(manager, blocks[2], 1, other) is var

    def test_every_block_is_processed_once(self):
        v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2)
        blocks = [
            Block(BASE, 1, statements=[Assignment(0, v0, const(0)), Jump(1, const(BASE + 0x10))]),
            Block(
                BASE + 0x10,
                1,
                statements=[
                    Assignment(0, v1, Phi(None, 64, [((BASE, 0), v0), ((BASE + 0x10, 0), v2)])),
                    Assignment(1, v2, BinaryOp(None, BinaryOpKind.Add, [v1, const(1)], bits=64)),
                    ConditionalJump(
                        2,
                        BinaryOp(None, BinaryOpKind.CmpLT, [v2, const(10)], bits=1),
                        const(BASE + 0x10),
                        const(BASE + 0x20),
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


def type_constraints_of(vr) -> list[str]:
    return sorted(repr(c) for c in vr.type_constraints[vr.func_typevar])


class TestTypeConstraints(unittest.TestCase):
    def test_loop_with_phi(self):
        v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2)
        blocks = [
            Block(BASE, 1, statements=[Assignment(0, v0, const(0)), Jump(1, const(BASE + 0x10))]),
            Block(
                BASE + 0x10,
                1,
                statements=[
                    Assignment(0, v1, Phi(None, 64, [((BASE, 0), v0), ((BASE + 0x10, 0), v2)])),
                    Assignment(1, v2, BinaryOp(None, BinaryOpKind.Add, [v1, const(1)], bits=64)),
                    ConditionalJump(
                        2,
                        BinaryOp(None, BinaryOpKind.CmpLT, [v2, const(10)], bits=1),
                        const(BASE + 0x10),
                        const(BASE + 0x20),
                    ),
                ],
            ),
            Block(BASE + 0x20, 1, statements=[Return(0, [v2])]),
        ]

        vr, _ = recover(blocks, [(0, 1), (1, 1), (1, 2)])
        assert type_constraints_of(vr) == [
            "tv_400000_01 <: int64",
            "tv_400000_01 == tv_400000_02",
            "tv_400000_02 <: int64",
            "tv_400000_03 <: tv_400000_02",
            "tv_400000_03 <: tv_400000_04",
            "tv_400000_03 <: tv_400000_04.+1",
            "tv_400000_04 <: int64",
            "tv_400000_04.+1 <: tv_400000_04.+1",
            "tv_400000_04.+1 == tv_400000_06",
            "tv_400000_05 <: int64",
            "tv_400000_06 <: int64",
        ]

    def test_memory_accesses(self):
        v0, v1, v2 = reg_vvar(0), reg_vvar(1), reg_vvar(2, bits=32)
        s0 = stack_vvar(3, -0x18)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    Assignment(0, v0, Load(None, const(BASE + 0x80), 8, "Iend_LE")),
                    Assignment(1, s0, BinaryOp(None, BinaryOpKind.Add, [v0, const(0x10)], bits=64)),
                    Assignment(2, v1, Load(None, s0, 8, "Iend_LE")),
                    Assignment(3, v2, Convert(None, 64, 32, False, v1)),
                    Store(4, BinaryOp(None, BinaryOpKind.Add, [v0, const(8)], bits=64), v2, 4, "Iend_LE"),
                    Store(5, const(BASE + 0x90), v1, 8, "Iend_LE"),
                    Return(6, [v2]),
                ],
            ),
        ]

        vr, _ = recover(blocks, [])
        assert type_constraints_of(vr) == [
            "tv_400000_01.load.<64 bits>@0 <: TOP",
            "tv_400000_01.load.<64 bits>@0 <: int64",
            "tv_400000_01.load.<64 bits>@0.+16 <: tv_400000_01.load.<64 bits>@0.+16",
            "tv_400000_01.load.<64 bits>@0.load.<64 bits>@16 <: TOP",
            "tv_400000_01.load.<64 bits>@0.load.<64 bits>@16 <: tv_400000_09.store.<64 bits>@0",
            "tv_400000_01.load.<64 bits>@0.load.<64 bits>@16.conv(32) <: int32",
            "tv_400000_01.load.<64 bits>@0.store.<32 bits>@8 <: tv_400000_01.load.<64 bits>@0.load.<64 bits>@16.conv(32)",
            "tv_400000_03 <: int64",
            "tv_400000_06 <: int64",
            "tv_400000_09.store.<64 bits>@0 <: TOP",
        ]

    def test_constant_too_far_for_a_member_is_not_a_member_offset(self):
        # the constants beyond 4 MB and the mapped addresses are not offsets of members of the object at v0
        far = 0x7FF5D0549553
        for op, offset, derived in (
            (BinaryOpKind.Add, 0x10, True),
            (BinaryOpKind.Sub, 0x10, True),
            (BinaryOpKind.Add, far, False),
            (BinaryOpKind.Sub, far, False),
            (BinaryOpKind.Add, BASE + 0x80, False),
        ):
            v0, v1 = reg_vvar(0), reg_vvar(1)
            blocks = [
                Block(
                    BASE,
                    1,
                    statements=[
                        Assignment(0, v0, Load(None, const(BASE + 0x80), 8, "Iend_LE")),
                        Assignment(1, v1, BinaryOp(None, op, [v0, const(offset)], bits=64)),
                        Return(2, [v1]),
                    ],
                )
            ]
            vr, _ = recover(blocks, [])
            sign = "+" if op == BinaryOpKind.Add else "-"
            assert any(f".{sign}{offset}" in c for c in type_constraints_of(vr)) is derived, type_constraints_of(vr)

    def test_float_constant_in_a_comparison_types_a_load_through_a_type_variable(self):
        # *p < 0.5: Typehoon does not carry an equivalence with a bare type constant to a derived type variable
        v0 = reg_vvar(0)
        cond = BinaryOp(None, BinaryOpKind.CmpLTF, [Load(None, v0, 8, "Iend_LE"), Const(None, 0.5, 64)], False, bits=1)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    Assignment(0, v0, Load(None, const(BASE + 0x80), 8, "Iend_LE")),
                    ConditionalJump(1, cond, const(BASE + 0x10), const(BASE + 0x20)),
                ],
            ),
            Block(BASE + 0x10, 1, statements=[Return(0, [])]),
            Block(BASE + 0x20, 1, statements=[Return(0, [])]),
        ]

        vr, _ = recover(blocks, [(0, 1), (0, 2)])
        constraints = type_constraints_of(vr)
        assert not any(c.endswith("== float64") or c.startswith("float64 ==") for c in constraints), constraints
        equiv = [c for c in constraints if "@0.load.<64 bits>@0 ==" in c]
        assert len(equiv) == 1, constraints
        assert f"float64 <: {equiv[0].split(' == ')[1]}" in constraints, constraints

    def test_second_run_reuses_the_variables_of_the_manager(self):
        v0, v1 = reg_vvar(0), reg_vvar(1)
        blocks = [
            Block(
                BASE,
                1,
                statements=[
                    Assignment(0, v0, const(0)),
                    Assignment(1, v1, BinaryOp(None, BinaryOpKind.Add, [v0, const(1)], bits=64)),
                    Return(2, [v1]),
                ],
            )
        ]
        vr, manager = recover(blocks, [])
        variables = set(manager.get_variables())
        first = variable_of(manager, blocks[0], 0, v0)

        vr.project.analyses.VariableRecoverySSA(vr.function, func_graph=vr.func_graph, entry_node_addr=BASE)
        assert set(manager.get_variables()) == variables
        assert variable_of(manager, blocks[0], 0, v0) is first


class TestBinaries(unittest.TestCase):
    def test_df_readable_reads_one_r9b_variable(self):
        # both branches of df_readable test the same undefined r9b after the call to known_value
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "decompiler", "df.o"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(proj.kb.functions["df_readable"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        r9b = [line for line in dec.codegen.text.splitlines() if line.endswith("// r9b")]
        assert len(r9b) == 1, dec.codegen.text


if __name__ == "__main__":
    unittest.main()
