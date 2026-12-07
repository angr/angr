#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import time
import unittest
from unittest import mock

import archinfo
import networkx

import angr
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Phi,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, Return
from angr.analyses.decompiler.ail_simplifier import AILSimplifier
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel, populate_model
from angr.code_location import AILCodeLocation
from tests.common import bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

BLOCK_ADDR = 0x400000
BLOCK_KEY = (BLOCK_ADDR, 0)


def _vvar(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=16)


def _find_dead_vvars(statements):
    """
    Run AILSimplifier._find_dead_vvars over a single block made of ``statements``.
    """
    blocks = {BLOCK_KEY: Block(BLOCK_ADDR, 1, statements=statements, idx=0)}
    model = SRDAModel(None, None, archinfo.ArchAMD64())
    populate_model(model, blocks, None)

    simplifier = AILSimplifier.__new__(AILSimplifier)
    simplifier._removed_vvar_ids = set()
    simplifier._propagator_dead_vvar_ids = set()
    simplifier._remove_dead_memdefs = False
    simplifier._stackarg_offset_manager = None

    to_remove, to_keep, dead_vvar_ids = simplifier._find_dead_vvars(model, blocks, set())
    return to_remove[BLOCK_KEY], to_keep[BLOCK_KEY], dead_vvar_ids


def _stack_vvar(varid: int, offset: int = -8) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.STACK, oident=offset)


def _find_dead_statements(
    statements,
    *,
    removed: set[int] | None = None,
    implicit_uses: list[tuple[int, int]] | None = None,
    retpoints: set[tuple[int, int]] | None = None,
    remove_dead_memdefs: bool = False,
):
    """
    Run AILSimplifier._find_dead_statements over a single block made of ``statements`` and check it against the
    Python implementation. ``implicit_uses`` holds (vvar ID, statement index).
    """
    block = Block(BLOCK_ADDR, 1, statements=statements, idx=0)
    blocks: dict[tuple[int, int], Block] = {BLOCK_KEY: block}
    model = SRDAModel(None, None, archinfo.ArchAMD64())
    populate_model(model, blocks, None)
    for vvar_id, stmt_idx in implicit_uses or []:
        model.add_vvar_use(vvar_id, None, AILCodeLocation(BLOCK_ADDR, 0, stmt_idx))

    simplifier = AILSimplifier.__new__(AILSimplifier)
    simplifier.func_graph = networkx.DiGraph()
    simplifier.func_graph.add_node(block)
    simplifier.blocks = {}
    simplifier._dirty_vvar_scan_cache = {}
    simplifier._removed_vvar_ids = removed or set()
    simplifier._propagator_dead_vvar_ids = set()
    simplifier._remove_dead_memdefs = remove_dead_memdefs
    simplifier._stackarg_offset_manager = None

    assert model.current_sites is not None
    to_remove, to_keep, dead_vvar_ids = simplifier._find_dead_statements(model, blocks, retpoints or set())
    expected = simplifier._find_dead_statements_py(model, blocks, retpoints or set())
    assert (to_remove[BLOCK_KEY], to_keep[BLOCK_KEY], dead_vvar_ids) == (
        expected[0][BLOCK_KEY],
        expected[1][BLOCK_KEY],
        expected[2],
    )
    return to_remove[BLOCK_KEY], to_keep[BLOCK_KEY], dead_vvar_ids


class TestFindDeadStatements(unittest.TestCase):
    def test_dead_copy_chain(self):
        statements = [
            Assignment(0, _vvar(1), _vvar(0), ins_addr=BLOCK_ADDR),
            Assignment(1, _vvar(2), _vvar(1), ins_addr=BLOCK_ADDR + 1),
            Assignment(2, _vvar(3), _vvar(0), ins_addr=BLOCK_ADDR + 2),
            Return(3, [_vvar(3)], ins_addr=BLOCK_ADDR + 3),
        ]
        to_remove, to_keep, dead_vvar_ids = _find_dead_statements(statements)
        assert to_remove == {0, 1}
        assert to_keep == {2}
        assert dead_vvar_ids == {1, 2}

    def test_call_with_a_dead_return_value_keeps_its_arguments(self):
        statements = [
            Assignment(0, _vvar(1), _vvar(0), ins_addr=BLOCK_ADDR),
            Assignment(
                1,
                _vvar(2),
                Call(100, Const(101, 0x400500, 64), args=[_vvar(1)], bits=32, ins_addr=BLOCK_ADDR + 1),
                ins_addr=BLOCK_ADDR + 1,
            ),
            Return(2, [], ins_addr=BLOCK_ADDR + 2),
        ]
        to_remove, to_keep, dead_vvar_ids = _find_dead_statements(statements)
        assert to_remove == {1}
        assert to_keep == {0}
        assert dead_vvar_ids == {2}

    def test_implicit_use_keeps_a_definition(self):
        statements = [
            Assignment(0, _vvar(1), Const(10, 1, 32), ins_addr=BLOCK_ADDR),
            Assignment(1, _vvar(2), Const(11, 2, 32), ins_addr=BLOCK_ADDR + 1),
            Return(2, [], ins_addr=BLOCK_ADDR + 2),
        ]
        to_remove, to_keep, dead_vvar_ids = _find_dead_statements(statements, implicit_uses=[(1, 2)])
        assert to_remove == {1}
        assert to_keep == {0}
        assert dead_vvar_ids == {2}

    def test_phi_with_a_removed_source(self):
        phi = Phi(20, 32, [((BLOCK_ADDR - 8, 0), _vvar(7)), ((BLOCK_ADDR - 4, 0), _vvar(8))])
        statements = [
            Assignment(0, _vvar(1), phi, ins_addr=BLOCK_ADDR),
            Return(1, [_vvar(1)], ins_addr=BLOCK_ADDR + 1),
        ]
        to_remove, to_keep, dead_vvar_ids = _find_dead_statements(statements)
        assert not to_remove
        assert to_keep == {0}
        assert not dead_vvar_ids

        to_remove, to_keep, dead_vvar_ids = _find_dead_statements(statements, removed={7})
        assert to_remove == {0}
        assert to_keep == {0}
        assert dead_vvar_ids == {1, 7}

    def test_unused_stack_vvars(self):
        statements = [
            Assignment(0, _stack_vvar(1), Const(10, 1, 32), ins_addr=BLOCK_ADDR),
            Assignment(1, _stack_vvar(2), _stack_vvar(1), ins_addr=BLOCK_ADDR + 1),
            Return(2, [], ins_addr=BLOCK_ADDR + 2),
        ]
        # only the copy of a stack vvar at the same offset can be removed
        to_remove, to_keep, dead_vvar_ids = _find_dead_statements(statements)
        assert to_remove == {1}
        assert not to_keep
        assert dead_vvar_ids == {2}

        for result in (
            _find_dead_statements(statements, retpoints={BLOCK_KEY}),
            _find_dead_statements(statements, remove_dead_memdefs=True),
        ):
            assert result == ({0, 1}, set(), {1, 2})


class TestDeadAssignmentRemoval(unittest.TestCase):
    def test_dead_copy_chain_is_removed_in_linear_time(self):
        # issue #6968: deadness propagates backwards along use-def edges, so the old re-scan fixed point retired only
        # one link of a copy chain per scan. 20,000 links took minutes; the worklist takes a fraction of a second.
        chain_length = 20000
        statements = [Assignment(i, _vvar(i + 1), _vvar(i), ins_addr=BLOCK_ADDR + i) for i in range(chain_length)]
        statements.append(Return(chain_length, [], ins_addr=BLOCK_ADDR + chain_length))

        start = time.time()
        to_remove, to_keep, _ = _find_dead_vvars(statements)
        elapsed = time.time() - start

        assert to_remove == set(range(chain_length))
        assert not to_keep
        assert elapsed < 5.0, f"the dead copy chain took {elapsed:.1f}s to retire"

    def test_copy_chain_with_a_live_tail_is_kept(self):
        statements = [
            Assignment(0, _vvar(1), _vvar(0), ins_addr=BLOCK_ADDR),
            Assignment(1, _vvar(2), _vvar(1), ins_addr=BLOCK_ADDR + 1),
            Return(2, [_vvar(2)], ins_addr=BLOCK_ADDR + 2),
        ]
        to_remove, to_keep, dead_vvar_ids = _find_dead_vvars(statements)
        assert not to_remove
        assert to_keep == {0, 1}
        assert not dead_vvar_ids

    def test_uses_inside_a_call_statement_still_count(self):
        # the return value of the call is unused, so the call statement is retired, but the call itself survives, which
        # means its arguments keep the definitions they read alive
        statements = [
            Assignment(0, _vvar(1), _vvar(0), ins_addr=BLOCK_ADDR),
            Assignment(
                1,
                _vvar(2),
                Call(100, Const(101, 0x400500, 64), args=[_vvar(1)], bits=32, ins_addr=BLOCK_ADDR + 1),
                ins_addr=BLOCK_ADDR + 1,
            ),
            Return(2, [], ins_addr=BLOCK_ADDR + 2),
        ]
        to_remove, to_keep, dead_vvar_ids = _find_dead_vvars(statements)
        assert to_remove == {1}
        assert to_keep == {0}
        assert dead_vvar_ids == {2}


class TestPackerFillerDecompilation(unittest.TestCase):
    def test_xchg_filler_decompiles_quickly(self):
        # issue #6968: 0x91 (xchg ecx, eax) filler decodes cleanly, so CFGFast happily builds one long chain of
        # 99-instruction blocks out of it. Every instruction turns into a pair of dead virtual variables, and retiring
        # that chain used to be quadratic.
        block_count = 39
        code = b"\x91" * (99 * block_count) + b"\xc3"

        start = time.time()
        proj = angr.load_shellcode(code, arch="x86", load_address=0x400000)
        # repeating_byte_run_threshold=0: CFGFast refuses to decode this filler by default (the CFG-side fix for the
        # same issue). This test targets the decompiler, so the chain has to be built anyway.
        cfg = proj.analyses.CFGFast(
            normalize=True, cross_references=False, function_starts=[0x400000], repeating_byte_run_threshold=0
        )
        dec = proj.analyses.Decompiler(proj.kb.functions[0x400000], cfg=cfg.model, preset="malware")
        print_decompilation_result(dec)
        elapsed = time.time() - start

        assert dec.clinic is not None
        assert dec.clinic._cross_insn_opt_for_large_blocks is False
        assert dec.codegen is not None and dec.codegen.text is not None
        assert elapsed < 20.0, f"decompiling {block_count} blocks of filler took {elapsed:.1f}s"

    def test_xchg_filler_decompiles_quickly_cross_insn_opt(self):
        # we should hit cross-insn-opt = True
        block_count = 5000
        code = b"\x91" * (99 * block_count) + b"\xc3"

        start = time.time()
        proj = angr.load_shellcode(code, arch="x86", load_address=0x400000)
        cfg = proj.analyses.CFGFast(
            normalize=True, cross_references=False, function_starts=[0x400000], repeating_byte_run_threshold=0
        )
        dec = proj.analyses.Decompiler(proj.kb.functions[0x400000], cfg=cfg.model, preset="malware")
        print_decompilation_result(dec)
        elapsed = time.time() - start

        assert dec.clinic is not None
        assert dec.clinic._cross_insn_opt_for_large_blocks is True
        assert dec.codegen is not None and dec.codegen.text is not None
        assert elapsed < 90.0, f"decompiling {block_count} blocks of filler took {elapsed:.1f}s"


def _nested(manager, depth):
    x = VirtualVariable(manager.next_atom(), 1, 64, VirtualVariableCategory.REGISTER, oident=16)
    expr = x
    for i in range(depth):
        expr = BinaryOp(manager.next_atom(), BinaryOpKind.Add, [expr, Const(manager.next_atom(), i, 64)], False)
    return expr


class TestBinOpCap(unittest.TestCase):
    def test_counts_the_whole_block(self):
        manager = Manager()
        y = VirtualVariable(manager.next_atom(), 2, 64, VirtualVariableCategory.REGISTER, oident=24)
        block = Block(
            0x1000,
            1,
            statements=[
                Assignment(manager.next_atom(), y, _nested(manager, 2)),
                Assignment(manager.next_atom(), y, _nested(manager, 5)),
                Assignment(manager.next_atom(), y, _nested(manager, 1)),
            ],
        )
        assert Clinic.binop_count(block) == 8

    def test_defaults(self):
        assert Clinic.CROSS_INSN_OPT_MIN_LARGE_BLOCK_COUNT == 400
        assert Clinic.CROSS_INSN_OPT_MAX_BINOP_COUNT == 3
        assert Clinic.CROSS_INSN_OPT_MIN_BLOCK_SIZE == 99
        assert Clinic.CROSS_INSN_OPT_MIN_STRIDE_REPEATS == 30


class TestRepeatingStrides(unittest.TestCase):
    def test_a_one_byte_filler(self):
        assert Clinic.repeating_stride_run(b"\x91" * 40, 16) == 40

    def test_a_three_byte_stride(self):
        data = b"\x48\x87\xc0" * 35 + b"\xc3"
        assert Clinic.repeating_stride_run(data, 16) == 35

    def test_real_code_repeats_little(self):
        data = bytes(range(7, 200)) + bytes(range(3, 90))
        assert Clinic.repeating_stride_run(data, 16) <= 2

    def test_empty_and_short(self):
        assert Clinic.repeating_stride_run(b"", 16) == 0
        assert Clinic.repeating_stride_run(b"\x90", 16) == 1


class TestLiftingBookkeeping(unittest.TestCase):
    def setUp(self):
        self._saved = (
            Clinic.CROSS_INSN_OPT_MIN_LARGE_BLOCK_COUNT,
            Clinic.CROSS_INSN_OPT_MIN_BLOCK_SIZE,
            Clinic.CROSS_INSN_OPT_MAX_BINOP_COUNT,
            Clinic.CROSS_INSN_OPT_MIN_STRIDE_REPEATS,
        )
        Clinic.CROSS_INSN_OPT_MIN_LARGE_BLOCK_COUNT = 1
        Clinic.CROSS_INSN_OPT_MIN_BLOCK_SIZE = 1
        Clinic.CROSS_INSN_OPT_MAX_BINOP_COUNT = 1000
        Clinic.CROSS_INSN_OPT_MIN_STRIDE_REPEATS = 1

    def tearDown(self):
        (
            Clinic.CROSS_INSN_OPT_MIN_LARGE_BLOCK_COUNT,
            Clinic.CROSS_INSN_OPT_MIN_BLOCK_SIZE,
            Clinic.CROSS_INSN_OPT_MAX_BINOP_COUNT,
            Clinic.CROSS_INSN_OPT_MIN_STRIDE_REPEATS,
        ) = self._saved

    def test_every_block_is_recorded_and_the_cap_is_honoured(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "cat_gcc17.0.0_O2"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions[0x4023C0]  # main
        victim = max((n for n in func.graph.nodes() if n.size > 0), key=lambda n: n.size)
        real_count = Clinic.binop_count

        def count(block):
            return 10_000 if block.addr == victim.addr else real_count(block)

        with mock.patch.object(Clinic, "binop_count", staticmethod(count)):
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.clinic is not None
        clinic = dec.clinic
        assert clinic._cross_insn_opt_for_large_blocks is True

        folded = clinic._block_cross_insn_opt
        sizes = {(n.addr, n.size) for n in func.graph.nodes() if n.size > 0}
        assert (victim.addr, victim.size) not in folded, "the block over the cap was lifted plain"
        assert folded == sizes - {(victim.addr, victim.size)}, "every other block stayed folded"
        for addr, size in sizes:
            assert clinic.block_lifted_with_cross_insn_opt(addr, size) == ((addr, size) in folded)
        assert clinic.block_lifted_with_cross_insn_opt(0xDEAD, 16) is False, "an unknown block is lifted plain"

    def test_real_code_is_never_folded_under_the_stride_gate(self):
        Clinic.CROSS_INSN_OPT_MIN_STRIDE_REPEATS = 30
        proj = angr.Project(os.path.join(test_location, "x86_64", "cat_gcc17.0.0_O2"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions[0x4023C0]  # main
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.clinic is not None
        assert dec.clinic._cross_insn_opt_for_large_blocks is True, "the function-level heuristic did engage"
        assert not dec.clinic._block_cross_insn_opt, "but no block of real code repeats a stride"


if __name__ == "__main__":
    unittest.main()
