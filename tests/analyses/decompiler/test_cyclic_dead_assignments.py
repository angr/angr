#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import archinfo
import networkx

from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    DirtyExpression,
    Phi,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, ConditionalJump, Return
from angr.analyses.decompiler.ail_simplifier import AILSimplifier
from angr.analyses.decompiler.simplification_options import SimplificationOptions
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel, populate_model
from angr.code_location import AILCodeLocation

ENTRY, LOOP, EXIT = 0x400000, 0x400010, 0x400020


def _reg(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=16)


def _tmp(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.TMP, oident=varid)


def _tmp_loop_blocks(middle_src=None, exit_stmts: list | None = None) -> dict[tuple[int, int], Block]:
    # v1 = phi(v0, v3); t2 = v1 & 0x0fffffff | 1; v3 = t2 & 0x0fffffff | 2, where t2 is a temporary
    blocks = _loop_blocks(exit_stmts if exit_stmts is not None else [Return(None, [], ins_addr=EXIT)])
    stmts = blocks[(LOOP, 0)].statements
    stmts[1] = Assignment(None, _tmp(2), middle_src if middle_src is not None else stmts[1].src, ins_addr=LOOP + 4)
    masked = BinaryOp(None, BinaryOpKind.And, [_tmp(2), Const(None, 0x0FFFFFFF, 32)], False, bits=32)
    stmts[2] = Assignment(
        None, _reg(3), BinaryOp(None, BinaryOpKind.Or, [masked, Const(None, 2, 32)], False, bits=32), ins_addr=LOOP + 8
    )
    return blocks


def _update(dst: int, src: int, flag: int, addr: int) -> Assignment:
    # dst = src & 0x0fffffff | flag, the shape of a FPSCR update that only feeds the next one
    masked = BinaryOp(None, BinaryOpKind.And, [_reg(src), Const(None, 0x0FFFFFFF, 32)], False, bits=32)
    return Assignment(
        None, _reg(dst), BinaryOp(None, BinaryOpKind.Or, [masked, Const(None, flag, 32)], False, bits=32), ins_addr=addr
    )


def _model(blocks: dict[tuple[int, int], Block]) -> SRDAModel:
    model = SRDAModel(None, None, archinfo.ArchARMCortexM())
    populate_model(model, blocks, None)
    return model


def _cyclic_dead_vvars(
    blocks: dict[tuple[int, int], Block],
    edges: list[tuple[int, int]],
    model: SRDAModel | None = None,
    dead: set[int] | None = None,
    refine: bool = False,
    frame_reads: frozenset[int] = frozenset(),
) -> set[int]:
    graph = networkx.DiGraph()
    for src, dst in edges:
        graph.add_edge(blocks[(src, 0)], blocks[(dst, 0)])
    if model is None:
        model = _model(blocks)
    dead = dead or set()

    simplifier = AILSimplifier.__new__(AILSimplifier)
    simplifier.func_graph = graph
    simplifier._dirty_vvar_scan_cache = {}
    simplifier._options = SimplificationOptions(refine_dead_cycles=refine)
    simplifier._frame_read_vvar_ids = frozenset(frame_reads)
    result = simplifier._find_cyclic_dependent_phis_and_dirty_vvars(model, dead)
    # the Python implementation is the reference
    assert result == simplifier._find_cyclic_dependent_phis_and_dirty_vvars_py(model, dead)
    return result


def _loop_blocks(exit_stmts: list) -> dict[tuple[int, int], Block]:
    # v1 = phi(v0, v3); v2 = v1 & 0x0fffffff | 1; v3 = v2 & 0x0fffffff | 2
    counter = BinaryOp(None, BinaryOpKind.CmpLT, [_reg(10), Const(None, 3, 32)], False, bits=1)
    return {
        (ENTRY, 0): Block(ENTRY, 4, statements=[Assignment(None, _reg(0), Const(None, 0, 32), ins_addr=ENTRY)]),
        (LOOP, 0): Block(
            LOOP,
            12,
            statements=[
                Assignment(None, _reg(1), Phi(None, 32, [((ENTRY, 0), _reg(0)), ((LOOP, 0), _reg(3))]), ins_addr=LOOP),
                _update(2, 1, 1, LOOP + 4),
                _update(3, 2, 2, LOOP + 8),
                ConditionalJump(None, counter, Const(None, LOOP, 32), Const(None, EXIT, 32), ins_addr=LOOP + 8),
            ],
        ),
        (EXIT, 0): Block(EXIT, 4, statements=exit_stmts),
    }


EDGES = [(ENTRY, LOOP), (LOOP, LOOP), (LOOP, EXIT)]


def _last_blocks(last_src) -> dict[tuple[int, int], Block]:
    # v1 = phi(v0, v3); v2 = v1 & 0x0fffffff | 1; v3 = last_src(v2)
    blocks = _loop_blocks([Return(None, [], ins_addr=EXIT)])
    blocks[(LOOP, 0)].statements[2] = Assignment(None, _reg(3), last_src(_reg(2)), ins_addr=LOOP + 8)
    return blocks


class TestCyclicDeadAssignments(unittest.TestCase):
    def test_loop_carried_chain_through_a_non_phi_assignment_is_dead(self):
        # v1 = phi(v0, v3); v2 = v1 & 0x0fffffff | 1; v3 = v2 & 0x0fffffff | 2 -- v2 is neither a phi nor a phi
        # operand, and nothing outside the cycle reads v1, v2 or v3
        counter = BinaryOp(None, BinaryOpKind.CmpLT, [_reg(10), Const(None, 3, 32)], False, bits=1)
        blocks = {
            (ENTRY, 0): Block(
                ENTRY,
                4,
                statements=[
                    Assignment(None, _reg(0), Const(None, 0, 32), ins_addr=ENTRY),
                ],
            ),
            (LOOP, 0): Block(
                LOOP,
                12,
                statements=[
                    Assignment(
                        None, _reg(1), Phi(None, 32, [((ENTRY, 0), _reg(0)), ((LOOP, 0), _reg(3))]), ins_addr=LOOP
                    ),
                    _update(2, 1, 1, LOOP + 4),
                    _update(3, 2, 2, LOOP + 8),
                    ConditionalJump(None, counter, Const(None, LOOP, 32), Const(None, EXIT, 32), ins_addr=LOOP + 8),
                ],
            ),
            (EXIT, 0): Block(EXIT, 4, statements=[Return(None, [], ins_addr=EXIT)]),
        }
        dead = _cyclic_dead_vvars(blocks, [(ENTRY, LOOP), (LOOP, LOOP), (LOOP, EXIT)])
        assert {1, 2, 3} <= dead, dead

    def test_chain_read_outside_the_cycle_is_kept(self):
        counter = BinaryOp(None, BinaryOpKind.CmpLT, [_reg(10), Const(None, 3, 32)], False, bits=1)
        blocks = {
            (ENTRY, 0): Block(
                ENTRY,
                4,
                statements=[
                    Assignment(None, _reg(0), Const(None, 0, 32), ins_addr=ENTRY),
                ],
            ),
            (LOOP, 0): Block(
                LOOP,
                12,
                statements=[
                    Assignment(
                        None, _reg(1), Phi(None, 32, [((ENTRY, 0), _reg(0)), ((LOOP, 0), _reg(3))]), ins_addr=LOOP
                    ),
                    _update(2, 1, 1, LOOP + 4),
                    _update(3, 2, 2, LOOP + 8),
                    ConditionalJump(None, counter, Const(None, LOOP, 32), Const(None, EXIT, 32), ins_addr=LOOP + 8),
                ],
            ),
            # the value of the chain is returned
            (EXIT, 0): Block(EXIT, 4, statements=[Return(None, [_reg(2)], ins_addr=EXIT)]),
        }
        dead = _cyclic_dead_vvars(blocks, [(ENTRY, LOOP), (LOOP, LOOP), (LOOP, EXIT)])
        assert not ({1, 2, 3} & dead), dead

    def test_chain_with_an_implicit_use_is_kept(self):
        blocks = _loop_blocks([Return(None, [], ins_addr=EXIT)])
        model = _model(blocks)
        model.add_implicit_use(2, AILCodeLocation(EXIT, 0, 0, EXIT))
        assert model.implicit_use_ids == {2}
        assert not _cyclic_dead_vvars(blocks, EDGES, model=model)

    def test_chain_read_by_a_dead_vvar_is_dead(self):
        blocks = _loop_blocks([Assignment(None, _reg(4), _reg(2), ins_addr=EXIT), Return(None, [], ins_addr=EXIT)])
        assert not _cyclic_dead_vvars(blocks, EDGES)
        assert _cyclic_dead_vvars(blocks, EDGES, dead={4}) == {1, 2, 3}

    def test_loop_carried_chain_through_a_temporary_is_dead(self):
        assert _cyclic_dead_vvars(_tmp_loop_blocks(), EDGES) == {1, 2, 3}

    def test_chain_through_a_temporary_read_outside_the_cycle_is_kept(self):
        blocks = _tmp_loop_blocks(exit_stmts=[Return(None, [_tmp(2)], ins_addr=EXIT)])
        assert not _cyclic_dead_vvars(blocks, EDGES)

    def test_chain_through_a_temporary_with_an_implicit_use_is_kept(self):
        blocks = _tmp_loop_blocks()
        model = _model(blocks)
        model.add_implicit_use(2, AILCodeLocation(EXIT, 0, 0, EXIT))
        assert not _cyclic_dead_vvars(blocks, EDGES, model=model)

    def test_chain_through_a_temporary_that_holds_a_call_result_is_kept(self):
        # the call statement stays for its side effects
        call = Call(None, Const(None, 0x400100, 32), args=[_reg(1)], bits=32)
        assert not _cyclic_dead_vvars(_tmp_loop_blocks(middle_src=call), EDGES)

    def test_sites_follow_block_edits(self):
        blocks = _loop_blocks([Return(None, [_reg(2)], ins_addr=EXIT)])
        model = _model(blocks)
        assert not _cyclic_dead_vvars(blocks, EDGES, model=model)

        exit_block = blocks[(EXIT, 0)]
        exit_block.statements[0] = Return(None, [], ins_addr=EXIT)
        model.update_after_block_edits([exit_block])
        assert _cyclic_dead_vvars(blocks, EDGES, model=model) == {1, 2, 3}

    def test_an_unknown_block_is_added(self):
        blocks = _loop_blocks([Return(None, [], ins_addr=EXIT)])
        model = _model(blocks)
        unknown = Block(0x400030, 4, statements=[Return(None, [_reg(99)], ins_addr=0x400030)])
        sites = model.current_sites.with_edited_blocks([unknown])
        assert not model.current_sites.has_vvar_uses(99)
        assert sites.vvar_use_locs(99) == [AILCodeLocation(0x400030, 0, 0)]

    def test_cycle_through_a_call_is_kept(self):
        # the call stays as a statement that reads v2
        blocks = _last_blocks(lambda v2: Call(None, Const(None, 0x400500, 32), args=[v2], bits=32))
        assert not _cyclic_dead_vvars(blocks, EDGES)

    def test_cycle_through_a_dirty_helper_with_side_effects_is_kept(self):
        blocks = _last_blocks(lambda v2: DirtyExpression(None, "amd64g_dirtyhelper_IN", [v2], mfx="Ifx_Write", bits=32))
        assert not _cyclic_dead_vvars(blocks, EDGES)

    def test_cycle_of_a_phi_and_a_call_is_kept(self):
        # v1 = phi(v0, v3); v3 = call(v1), the shape of `p = next(p)` in a loop
        blocks = _loop_blocks([Return(None, [], ins_addr=EXIT)])
        call = Call(None, Const(None, 0x400500, 32), args=[_reg(1)], bits=32)
        blocks[(LOOP, 0)].statements[1:3] = [Assignment(None, _reg(3), call, ins_addr=LOOP + 4)]
        assert not _cyclic_dead_vvars(blocks, EDGES)

    def test_cycle_through_a_call_inside_an_expression_is_kept(self):
        def masked_call(v2):
            call = Call(None, Const(None, 0x400500, 32), args=[v2], bits=32)
            return BinaryOp(None, BinaryOpKind.And, [call, Const(None, 0xFFFF, 32)], False, bits=32)

        assert not _cyclic_dead_vvars(_last_blocks(masked_call), EDGES)

    def test_cycle_beside_a_cycle_through_a_call_is_dead(self):
        # v11 = phi(v0, v13); v12 = v11 & 0x0fffffff | 1; v13 = v12 & 0x0fffffff | 2 has no call
        blocks = _last_blocks(lambda v2: Call(None, Const(None, 0x400500, 32), args=[v2], bits=32))
        blocks[(LOOP, 0)].statements[3:3] = [
            Assignment(None, _reg(11), Phi(None, 32, [((ENTRY, 0), _reg(0)), ((LOOP, 0), _reg(13))]), ins_addr=LOOP),
            _update(12, 11, 1, LOOP + 4),
            _update(13, 12, 2, LOOP + 8),
        ]
        assert _cyclic_dead_vvars(blocks, EDGES) == {11, 12, 13}

    def test_cycle_through_a_pure_dirty_helper_is_dead(self):
        for kwargs in ({}, {"mfx": "Ifx_Read", "callee": "amd64g_dirtyhelper_loadF80le"}):
            callee = kwargs.pop("callee", "amd64g_dirtyhelper_CPUID")
            blocks = _last_blocks(lambda v2, c=callee, kw=kwargs: DirtyExpression(None, c, [v2], bits=32, **kw))
            assert _cyclic_dead_vvars(blocks, EDGES) == {1, 2, 3}

    def test_cycle_with_a_frame_read_is_kept(self):
        blocks = _loop_blocks([Return(None, [], ins_addr=EXIT)])
        assert not _cyclic_dead_vvars(blocks, EDGES, refine=True, frame_reads=frozenset({3}))
        assert _cyclic_dead_vvars(blocks, EDGES, refine=True) == {1, 2, 3}
        assert _cyclic_dead_vvars(blocks, EDGES, refine=False, frame_reads=frozenset({3})) == {1, 2, 3}


if __name__ == "__main__":
    unittest.main()
