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
from angr.ailment.expression import BinaryOp, Call, Const, Phi, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Return, Store
from angr.analyses.decompiler.ail_simplifier import AILSimplifier
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel, populate_model
from tests.common import bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

BLOCK_ADDR = 0x400000
BLOCK_KEY = (BLOCK_ADDR, 0)


def _vvar(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=16)


def _find_dead_vvars(statements, retpoints=()):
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
    simplifier._avoid_vvar_ids = set()

    to_remove, to_keep, dead_vvar_ids = simplifier._find_dead_vvars(model, blocks, set(retpoints))
    return to_remove[BLOCK_KEY], to_keep[BLOCK_KEY], dead_vvar_ids


def _extra_def_block(src_of):
    """
    v1 = v0; v2 = src_of(v1, &stack_v3), which also defines stack_v3; return stack_v3. v2 is never read.
    """
    stack_v3 = VirtualVariable(30, 3, 32, VirtualVariableCategory.STACK, oident=-16)
    ref = UnaryOp(31, "Reference", stack_v3, bits=32, extra_def=True)
    return [
        Assignment(0, _vvar(1), _vvar(0), ins_addr=BLOCK_ADDR),
        Assignment(1, _vvar(2), src_of(_vvar(1), ref), ins_addr=BLOCK_ADDR + 1, extra_defs=[3]),
        Return(2, [stack_v3], ins_addr=BLOCK_ADDR + 2),
    ]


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

    def test_dead_destination_with_a_live_extra_def(self):
        # We keep the statement because the statement also defines a stack variable. The statement used to keep its
        # whole source while we removed the definition of v1, which left a read of an undefined variable.
        statements = _extra_def_block(lambda v1, ref: BinaryOp(10, "Xor", [v1, ref], False, bits=32))
        blocks = {BLOCK_KEY: Block(BLOCK_ADDR, 1, statements=statements, idx=0)}
        model = SRDAModel(None, None, archinfo.ArchAMD64())
        populate_model(model, blocks, None)

        simplifier = AILSimplifier.__new__(AILSimplifier)
        simplifier._removed_vvar_ids = set()
        simplifier._propagator_dead_vvar_ids = set()
        simplifier._remove_dead_memdefs = False
        simplifier._stackarg_offset_manager = None
        simplifier._avoid_vvar_ids = set()
        to_remove, to_keep, dead_vvar_ids = simplifier._find_dead_vvars(model, blocks, {BLOCK_KEY})

        assert to_keep[BLOCK_KEY] == {1}
        assert dead_vvar_ids == {0, 1, 2}
        assert to_remove[BLOCK_KEY] == {0, 1}
        # the surviving statement no longer reads v1
        carrier = simplifier._dead_dst_carriers[(*BLOCK_KEY, 1)]
        assert carrier.op == "Reference" and carrier.operand.varid == 3 and carrier.tags["extra_def"]

    def test_dead_destination_with_a_live_extra_def_and_a_call(self):
        # we cannot reduce a call source, so every variable that the source reads stays defined
        statements = _extra_def_block(
            lambda v1, ref: Call(100, Const(101, 0x400500, 64), args=[v1, ref], bits=32, ins_addr=BLOCK_ADDR + 1)
        )
        to_remove, to_keep, dead_vvar_ids = _find_dead_vvars(statements, {BLOCK_KEY})
        assert to_remove == {1}
        assert to_keep == {0, 1}
        assert dead_vvar_ids == {2}

    def test_dead_destination_with_an_extra_def_that_is_not_a_candidate(self):
        # the stack variable is not a removal candidate, so nothing keeps the statement
        statements = _extra_def_block(lambda v1, ref: ref)
        to_remove, to_keep, dead_vvar_ids = _find_dead_vvars(statements)
        assert to_remove == {0, 1}
        assert to_keep == set()
        assert dead_vvar_ids == {0, 1, 2}


def _loop_carried_cycle(middle_src):
    """
    entry: rax0 = 0; rbx0 = 0
    loop:  rax1 = phi(rax0, rax3); rbx1 = phi(rbx0, rbx2); rdi = (rax1 & 0xff) | 1; rax3 = middle_src(rdi);
           rbx2 = rbx1 + 1; if (rbx1 != 5) goto loop
    exit:  return
    rax3 is never read outside the cycle.
    """
    entry, loop, exit_ = 0x400000, 0x400010, 0x400020
    proj = angr.load_shellcode(b"\x90" * 0x30 + b"\xc3", arch="amd64", load_address=entry)
    proj.analyses.CFGFast(normalize=True, cross_references=False, function_starts=[entry])
    func = proj.kb.functions[entry]

    def reg(varid, offset):
        return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=offset)

    def c(v):
        return Const(None, v, 32)

    rax, rbx, rdi = 16, 40, 72
    t = reg(2, rdi)
    mask = BinaryOp(None, "Or", [BinaryOp(None, "And", [reg(1, rax), c(0xFF)], False, bits=32), c(1)], False, bits=32)
    blocks = [
        Block(
            entry,
            0x10,
            idx=0,
            statements=[
                Assignment(0, reg(0, rax), c(0), ins_addr=entry),
                Assignment(1, reg(13, rbx), c(0), ins_addr=entry + 1),
            ],
        ),
        Block(
            loop,
            0x10,
            idx=0,
            statements=[
                Assignment(
                    2, reg(1, rax), Phi(None, 32, [((entry, 0), reg(0, rax)), ((loop, 0), reg(3, rax))]), ins_addr=loop
                ),
                Assignment(
                    3,
                    reg(11, rbx),
                    Phi(None, 32, [((entry, 0), reg(13, rbx)), ((loop, 0), reg(12, rbx))]),
                    ins_addr=loop,
                ),
                Assignment(4, t, mask, ins_addr=loop + 3),
                Assignment(5, reg(3, rax), middle_src(t), ins_addr=loop + 6),
                Assignment(
                    6, reg(12, rbx), BinaryOp(None, "Add", [reg(11, rbx), c(1)], False, bits=32), ins_addr=loop + 8
                ),
                ConditionalJump(
                    7,
                    BinaryOp(None, "CmpNE", [reg(11, rbx), c(5)], False, bits=1),
                    Const(None, loop, 64),
                    Const(None, exit_, 64),
                    ins_addr=loop + 0xC,
                ),
            ],
        ),
        Block(exit_, 4, idx=0, statements=[Return(8, [], ins_addr=exit_)]),
    ]
    graph = networkx.DiGraph()
    graph.add_edge(blocks[0], blocks[1])
    graph.add_edge(blocks[1], blocks[1])
    graph.add_edge(blocks[1], blocks[2])
    simp = proj.analyses.AILSimplifier(func, func_graph=graph, ail_manager=Manager(), fold_expressions=False)
    loop_block = next(b for b in simp.func_graph if b.addr == loop)
    return loop_block.statements


class TestDeadCycleRemoval(unittest.TestCase):
    def test_a_cycle_through_a_call_is_kept(self):
        # The call survives removal, so we must keep the cycle that feeds the argument of the call. Removing the cycle
        # used to leave the call reading an undefined variable.
        stmts = _loop_carried_cycle(lambda t: Call(None, Const(None, 0x400028, 64), args=[t], bits=32))
        calls = [s for s in stmts if isinstance(s, Assignment) and isinstance(s.src, Call)]
        assert len(calls) == 1
        defined = {s.dst.varid for s in stmts if isinstance(s, Assignment) and isinstance(s.dst, VirtualVariable)}
        assert calls[0].src.args[0].varid in defined
        assert any(isinstance(s, Assignment) and isinstance(s.src, Phi) and s.dst.varid == 1 for s in stmts)

    def test_a_cycle_without_a_call_is_removed(self):
        stmts = _loop_carried_cycle(lambda t: BinaryOp(None, "Add", [t, Const(None, 3, 32)], False, bits=32))
        rax_defs = {1, 2, 3}
        assert not any(
            isinstance(s, Assignment) and isinstance(s.dst, VirtualVariable) and s.dst.varid in rax_defs for s in stmts
        )


class TestStoreClobberKept(unittest.TestCase):
    def test_a_store_whose_frame_versions_are_dead_stays(self):
        # s16 = 1; *(&s48 + idx) = 7, which may write s16 (a version nothing reads); return
        entry = 0x400000
        proj = angr.load_shellcode(b"\x90" * 0x10 + b"\xc3", arch="amd64", load_address=entry)
        proj.analyses.CFGFast(normalize=True, cross_references=False, function_starts=[entry])
        func = proj.kb.functions[entry]
        s16 = VirtualVariable(1, 1, 64, VirtualVariableCategory.STACK, oident=-16)
        s48 = VirtualVariable(2, 2, 64, VirtualVariableCategory.STACK, oident=-48)
        idx = VirtualVariable(3, 3, 64, VirtualVariableCategory.REGISTER, oident=72)
        addr = BinaryOp(4, "Add", [UnaryOp(5, "Reference", s48, bits=64), idx], False, bits=64)
        store = Store(6, addr, Const(7, 7, 64), 8, "Iend_LE", ins_addr=entry + 4, clobber_stack_defs=[9, -16, 64])
        block = Block(
            entry,
            0x11,
            idx=0,
            statements=[
                Assignment(8, s16, Const(None, 1, 64), ins_addr=entry),
                store,
                Return(10, [], ins_addr=entry + 0x10),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_node(block)
        simp = proj.analyses.AILSimplifier(func, func_graph=graph, ail_manager=Manager(), fold_expressions=False)
        stmts = next(iter(simp.func_graph)).statements
        assert any(isinstance(s, Store) for s in stmts), stmts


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
        expr = BinaryOp(manager.next_atom(), "Add", [expr, Const(manager.next_atom(), i, 64)], False)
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
