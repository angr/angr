#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import archinfo
import networkx

from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Phi, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, ConditionalJump, Return
from angr.analyses.decompiler.ail_simplifier import AILSimplifier
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel, populate_model
from angr.code_location import AILCodeLocation

ENTRY, LOOP, EXIT = 0x400000, 0x400010, 0x400020


def _reg(varid: int) -> VirtualVariable:
    return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=16)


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
    assert model.current_sites is not None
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
        model.add_vvar_use(2, None, AILCodeLocation(EXIT, 0, 0, EXIT))
        assert model.implicit_use_ids == {2}
        assert not _cyclic_dead_vvars(blocks, EDGES, model=model)

    def test_chain_read_by_a_dead_vvar_is_dead(self):
        blocks = _loop_blocks([Assignment(None, _reg(4), _reg(2), ins_addr=EXIT), Return(None, [], ins_addr=EXIT)])
        assert not _cyclic_dead_vvars(blocks, EDGES)
        assert _cyclic_dead_vvars(blocks, EDGES, dead={4}) == {1, 2, 3}

    def test_sites_follow_block_edits(self):
        blocks = _loop_blocks([Return(None, [_reg(2)], ins_addr=EXIT)])
        model = _model(blocks)
        assert not _cyclic_dead_vvars(blocks, EDGES, model=model)

        exit_block = blocks[(EXIT, 0)]
        exit_block.statements[0] = Return(None, [], ins_addr=EXIT)
        model.update_after_block_edits([exit_block])
        assert _cyclic_dead_vvars(blocks, EDGES, model=model) == {1, 2, 3}

    def test_an_unknown_block_is_rejected(self):
        blocks = _loop_blocks([Return(None, [], ins_addr=EXIT)])
        model = _model(blocks)
        assert model.current_sites is not None
        unknown = Block(0x400030, 4, statements=[Return(None, [], ins_addr=0x400030)])
        with self.assertRaises(KeyError):
            model.current_sites.with_edited_blocks([unknown])


if __name__ == "__main__":
    unittest.main()
