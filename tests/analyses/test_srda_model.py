#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import copy
import pickle
import unittest

from angr.ailment import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Phi, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, NoOp, Return
from angr.analyses.s_reaching_definitions.s_rda_model import SRDAModel, populate_model
from angr.code_location import AILCodeLocation, ExternalCodeLocation
from angr.rustylib.ailment import UsesDefs


def _vv(idx: int, varid: int) -> VirtualVariable:
    return VirtualVariable(idx, varid, 64, VirtualVariableCategory.REGISTER, oident=8 * varid)


class TestAILCodeLocation(unittest.TestCase):
    def test_compares_and_hashes_without_the_instruction_address(self):
        a, b = AILCodeLocation(0x1000, 0, 2, 0x1004), AILCodeLocation(0x1000, 0, 2)
        assert a == b
        assert hash(a) == hash(b)
        assert a != AILCodeLocation(0x1000, 0, 3)
        assert a != (0x1000, 0, 2)
        assert {a: 1}[b] == 1
        assert a < AILCodeLocation(0x1000, 0, 3)

    def test_copies_and_pickles(self):
        a = AILCodeLocation(0x1000, 1, 2, 0x1004)
        for other in (copy.copy(a), pickle.loads(pickle.dumps(a))):
            assert other == a
            assert other.insn_addr == 0x1004
        assert AILCodeLocation.make_extern(5).is_extern is True


def _reference_dicts(model: SRDAModel) -> tuple[dict, dict, dict, dict, dict]:
    """
    Build the dicts that the views of an SRDAModel stand for from the def/use sites of the model.

    :return: Dicts of vvar IDs -> vvars, definition locations, and uses, and dicts of phi vvar IDs -> source vvar IDs
             with and without unknown sources.
    """
    sites = model.current_sites
    vvars: dict = {}
    definitions: dict = {}
    for varid, (vvar, loc) in sites.vvar_defs().items():
        vvars[varid] = vvar
        definitions[varid] = loc
    for arg in model.func_args or ():
        if arg.varid not in vvars:
            vvars[arg.varid] = arg
            definitions[arg.varid] = AILCodeLocation.make_extern(arg.varid)
    explicit_uses = sites.all_vvar_uses()
    if model._fix_undefined_vvars:
        for varid, lst in explicit_uses.items():
            if varid not in vvars:
                vvars[varid] = lst[0][0]
                definitions[varid] = AILCodeLocation.make_extern(varid)
    uses: dict = {varid: list(lst) for varid, lst in explicit_uses.items() if varid in vvars}
    for varid, locs in model._implicit_use_locs.items():
        uses.setdefault(varid, []).extend((None, loc) for loc in locs)
    phis_with_unknown = sites.phi_vvars()
    phis = {varid: {src for src in srcs if src is not None} for varid, srcs in phis_with_unknown.items()}
    return vvars, definitions, uses, phis_with_unknown, phis


class TestSRDAModelViews(unittest.TestCase):
    """
    The dict attributes of an SRDAModel are views that forward each request to the model. Each answer must match
    the dicts built from all the def/use sites of the model.
    """

    VARIDS = range(11)

    @staticmethod
    def _blocks() -> dict:
        b0 = Block(
            0x1000,
            8,
            statements=[
                Assignment(1, _vv(10, 1), Const(11, 5, 64), ins_addr=0x1000),
                Assignment(
                    2, _vv(12, 2), BinaryOp(13, BinaryOpKind.Add, [_vv(14, 1), _vv(15, 7)], False), ins_addr=0x1004
                ),
                Assignment(
                    3, _vv(16, 4), BinaryOp(17, BinaryOpKind.Add, [_vv(18, 1), _vv(19, 1)], False), ins_addr=0x1008
                ),
            ],
        )
        b1 = Block(
            0x1010,
            8,
            statements=[
                Assignment(4, _vv(20, 5), Phi(21, 64, [((0x1000, 0), _vv(22, 2)), ((0x1010, 0), _vv(23, 3))])),
                Assignment(
                    5, _vv(24, 3), BinaryOp(25, BinaryOpKind.Add, [_vv(26, 5), _vv(27, 1)], False), ins_addr=0x1010
                ),
                Assignment(6, _vv(32, 6), Phi(33, 64, [((0x1000, 0), None), ((0x1010, 0), _vv(34, 3))])),
                Return(7, [_vv(28, 3), _vv(29, 8)], ins_addr=0x1014),
            ],
        )
        return {(b.addr, b.idx): b for b in (b0, b1)}

    @staticmethod
    def _args() -> set[VirtualVariable]:
        arg = VirtualVariable(
            30, 7, 64, VirtualVariableCategory.PARAMETER, oident=(VirtualVariableCategory.REGISTER, 56)
        )
        unused_arg = VirtualVariable(
            31, 9, 64, VirtualVariableCategory.PARAMETER, oident=(VirtualVariableCategory.REGISTER, 72)
        )
        return {arg, unused_arg}

    def _model(self, blocks: dict, fix_undefined_vvars: bool = True) -> SRDAModel:
        model = SRDAModel(None, None, None)
        populate_model(model, blocks, self._args(), fix_undefined_vvars=fix_undefined_vvars)
        model.add_implicit_use(2, AILCodeLocation(0x1010, 0, 3, 0x1014))
        model.add_implicit_use(1, AILCodeLocation(0x1010, 0, 3, 0x1014))
        return model

    def _check_mapping(self, view, expected: dict, missing_is_empty: bool = False) -> None:
        assert len(view) == len(expected)
        assert set(view) == set(expected)
        assert set(view.keys()) == set(expected)
        assert dict(view.items()) == expected
        assert sorted(map(repr, view.values())) == sorted(map(repr, expected.values()))
        assert view == expected
        for varid in self.VARIDS:
            assert (varid in view) == (varid in expected)
            assert view.get(varid) == expected.get(varid)
            assert view.get(varid, "default") == expected.get(varid, "default")
            if varid in expected:
                assert view[varid] == expected[varid]
            elif missing_is_empty:
                assert view[varid] == []
            else:
                with self.assertRaises(KeyError):
                    view[varid]  # pylint:disable=pointless-statement
        assert "1" not in view

    def _check(self, model: SRDAModel, blocks: dict) -> None:
        vvars, definitions, uses, phis_with_unknown, phis = _reference_dicts(model)
        self._check_mapping(model.varid_to_vvar, vvars)
        self._check_mapping(model.all_vvar_definitions, definitions)
        self._check_mapping(model.all_vvar_uses, uses, missing_is_empty=True)
        self._check_mapping(model.phivarid_to_varids_with_unknown, phis_with_unknown)
        self._check_mapping(model.phivarid_to_varids, phis)
        assert model.phi_vvar_ids == set(phis)
        assert len(model.phi_vvar_ids) == len(phis)
        assert model.phi_vvar_ids | {100} == set(phis) | {100}
        assert {5, 100} - model.phi_vvar_ids == {5, 100} - set(phis)

        assert set(model.extern_vvar_ids()) == {varid for varid, loc in definitions.items() if loc.is_extern}
        for varid in self.VARIDS:
            assert model.is_phi_vvar_id(varid) == (varid in phis)
            assert model.get_vvar_use_locs(varid) == [loc for _, loc in uses.get(varid, [])]
            assert model.get_vvar_uses(_vv(0, varid)) == {loc for _, loc in uses.get(varid, [])}
            def_ = model.get_definition_by_varid(varid)
            if varid in definitions:
                assert def_ is not None
                assert def_.atom.varid == varid
                assert def_.codeloc == definitions[varid]
            else:
                assert def_ is None
        assert {(d.atom.varid, d.codeloc) for d in model.all_definitions} == set(definitions.items())

        locs = [AILCodeLocation(b.addr, b.idx, i) for b in blocks.values() for i in range(len(b.statements))]
        locs += [AILCodeLocation.make_extern(varid) for varid in self.VARIDS]
        locs.append(AILCodeLocation(0x2000, 0, 0))
        for loc in locs:
            used = sorted(varid for varid, lst in uses.items() for _, use_loc in lst if use_loc == loc)
            assert sorted(model.get_vvar_ids_used_at(loc)) == used
            assert {d.atom.varid for d in model.get_uses_by_location(loc)} == set(used).intersection(definitions)
            defined = {varid for varid, def_loc in definitions.items() if def_loc == loc}
            assert set(model.get_vvar_ids_defined_at(loc)) == defined
            assert {d.atom.varid for d in model.get_defs_by_location(loc)} == defined
        for block in blocks.values():
            block_loc = AILCodeLocation(block.addr, block.idx, 0)
            assert {d.atom.varid for d in model.get_all_definitions(block_loc)} == {
                varid for varid, loc in definitions.items() if loc.addr == block.addr and loc.block_idx == block.idx
            }

    def test_views_match_the_reference_dicts(self):
        blocks = self._blocks()
        model = self._model(blocks)
        self._check(model, blocks)
        assert model.varid_to_vvar[7] in self._args()
        assert model.all_vvar_definitions[8] == AILCodeLocation.make_extern(8)
        assert model.phivarid_to_varids_with_unknown[6] == {None, 3}
        assert model.phivarid_to_varids[6] == {3}
        assert model.all_vvar_uses[2][-1] == (None, AILCodeLocation(0x1010, 0, 3))

    def test_external_block_definitions(self):
        model = self._model(self._blocks())
        extern = AILCodeLocation.make_extern(7)
        assert {d.codeloc for d in model.get_all_definitions(extern)} == {
            AILCodeLocation.make_extern(varid) for varid in (7, 8, 9)
        }
        converted = AILCodeLocation.from_codeloc(ExternalCodeLocation())
        assert model.get_all_definitions(converted) == set()

    def test_a_block_model_does_not_define_the_undefined_vvars(self):
        blocks = self._blocks()
        model = self._model(blocks, fix_undefined_vvars=False)
        self._check(model, blocks)
        assert 8 not in model.varid_to_vvar
        assert 8 not in model.all_vvar_uses
        assert model.all_vvar_uses[8] == []

    def test_views_match_the_reference_dicts_after_block_edits(self):
        blocks = self._blocks()
        model = self._model(blocks)
        definitions = model.all_vvar_definitions
        phi_sources = model.phivarid_to_varids
        b0, b1 = blocks[(0x1000, 0)], blocks[(0x1010, 0)]
        b0.statements[2] = NoOp(3, ins_addr=0x1008)
        model.update_after_block_edits([b0])
        self._check(model, blocks)
        assert 4 not in definitions
        # the definition of vvar 3 goes away while the phis still use it
        b1.statements[1] = NoOp(5, ins_addr=0x1010)
        model.update_after_block_edits([b1])
        self._check(model, blocks)
        assert definitions[3] == AILCodeLocation.make_extern(3)
        assert phi_sources[5] == {2, 3}
        b1.statements[0] = NoOp(4)
        model.update_after_block_edits([b1])
        self._check(model, blocks)
        assert 5 not in phi_sources
        assert 5 not in model.phi_vvar_ids
        assert model.canonical_form() == self._model(blocks).canonical_form()

    def test_views_match_the_reference_dicts_after_a_block_is_added(self):
        blocks = self._blocks()
        model = self._model(blocks)
        new_block = Block(0x1020, 4, statements=[Assignment(8, _vv(35, 10), _vv(36, 6), ins_addr=0x1020)])
        blocks[(new_block.addr, new_block.idx)] = new_block
        model.update_after_block_edits([new_block])
        self._check(model, blocks)
        assert model.all_vvar_definitions[10] == AILCodeLocation(0x1020, 0, 0)
        assert model.get_vvar_use_locs(6) == [AILCodeLocation(0x1020, 0, 0)]
        assert model.canonical_form() == self._model(blocks).canonical_form()

    def test_an_extern_vvar_without_explicit_uses_loses_its_implicit_uses(self):
        blocks = self._blocks()
        model = self._model(blocks)
        loc = AILCodeLocation(0x1010, 0, 3, 0x1014)
        model.add_implicit_use(8, loc)
        assert model.all_vvar_uses[8] == [(_vv(29, 8), loc), (None, loc)]
        b1 = blocks[(0x1010, 0)]
        b1.statements[3] = Return(7, [_vv(28, 3)], ins_addr=0x1014)
        model.update_after_block_edits([b1])
        self._check(model, blocks)
        assert 8 not in model.all_vvar_uses
        assert 8 not in model.varid_to_vvar
        assert 8 not in model.implicit_use_ids

    def test_implicit_uses_at_a_location_follow_additions_and_removals(self):
        blocks = self._blocks()
        model = self._model(blocks)
        loc = AILCodeLocation(0x1010, 0, 3, 0x1014)
        assert model.get_vvar_ids_used_at(loc) == [3, 8, 2, 1]
        model.add_call_implicit_use(4, loc)
        model.add_call_implicit_use(2, loc)
        assert model.get_vvar_ids_used_at(loc) == [3, 8, 2, 1, 4, 2]
        self._check(model, blocks)
        model.remove_call_implicit_uses()
        assert model.get_vvar_ids_used_at(loc) == [3, 8, 1, 2]
        self._check(model, blocks)

    def test_uses_defs_queries(self):
        blocks = self._blocks()
        sites = UsesDefs(blocks.values())
        assert sites.has_vvar_def(1) and not sites.has_vvar_def(7)
        assert sites.vvar_def_loc(2) == AILCodeLocation(0x1000, 0, 1)
        assert sites.vvar_def_loc(7) is None
        def_ = sites.vvar_def(5)
        assert def_ is not None
        assert def_[0].varid == 5 and def_[1] == AILCodeLocation(0x1010, 0, 0)
        assert sites.vvar_def(8) is None
        assert sites.vvar_use_locs(1) == [
            AILCodeLocation(0x1000, 0, 1),
            AILCodeLocation(0x1000, 0, 2),
            AILCodeLocation(0x1000, 0, 2),
            AILCodeLocation(0x1010, 0, 1),
        ]
        assert sites.vvar_use_locs(6) == []
        assert sites.uses_at(0x1000, 0, 2) == [1, 1]
        assert sorted(sites.uses_at(0x1010, 0, 0)) == [2, 3]
        assert sites.uses_at(0x2000, 0, 0) == []
        assert sites.defs_at(0x1010, 0, 1) == [3]
        assert sites.defs_at(0x1010, 0, 3) == []
        assert sites.phi_vvars() == {5: {2, 3}, 6: {None, 3}}
        assert sites.phi_vvars(False) == {5: {2, 3}, 6: {3}}
        assert sites.phi_ids() == [5, 6]
        assert sites.phi_count() == 2
        assert sites.is_phi(5) and not sites.is_phi(3)
        assert sites.phi_sources(6) == {None, 3}
        assert sites.phi_sources(6, False) == {3}
        assert sites.phi_sources(3) is None
        assert sites.vvar_def_ids() == [1, 2, 4, 5, 3, 6]
        assert sites.vvar_def_count() == 6
        assert sites.undefined_vvar_use_ids() == [7, 8]
        assert sites.vvar_def_ids_in_block(0x1010, 0) == [5, 3, 6]
        assert sites.vvar_def_ids_in_block(0x2000, 0) == []
        vvar = sites.vvar(2)
        assert vvar is not None and (vvar.varid, vvar.idx) == (2, 12)
        assert sites.vvar(7) is None
        first_use = sites.first_vvar_use(8)
        assert first_use is not None and (first_use.varid, first_use.idx) == (8, 29)
        assert sites.first_vvar_use(6) is None


if __name__ == "__main__":
    unittest.main()
