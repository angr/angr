from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING, Any, Literal, overload

from angr.ailment import Address
from angr.ailment.block import Block
from angr.ailment.expression import Tmp, VirtualVariable
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.key_definitions import Definition, atoms
from angr.rustylib.ailment import UsesDefs  # pylint:disable=import-error
from angr.utils.ssa import get_tmp_deflocs, get_tmp_uselocs

from .s_rda_model_views import (
    KnownPhiSourceView,
    PhiSourceView,
    PhiVVarIdView,
    VVarDefinitionView,
    VVarUseView,
    VVarView,
)

if TYPE_CHECKING:
    from angr.calling_conventions import SimCC
    from angr.knowledge_plugins.functions.function_manager import FunctionManager


class SRDAModel:
    """
    The model for SRDA.

    The vvar definitions, the explicit vvar uses, and the phi vvars are in the def/use sites of the model. The model
    answers each query from the def/use sites and the implicit uses. `varid_to_vvar`, `all_vvar_definitions`,
    `all_vvar_uses`, `phi_vvar_ids`, `phivarid_to_varids`, and `phivarid_to_varids_with_unknown` are read-only views
    that forward each request to the model.
    """

    def __init__(
        self,
        func_graph,
        func_args,
        arch,
        platform: str | None = None,
        language: str | None = None,
        variable_map=None,
        functions: FunctionManager | None = None,
        default_cc: type[SimCC] | None = None,
    ):
        self.func_graph = func_graph
        self._func_args: set[VirtualVariable] | None = func_args
        self._func_arg_by_id: dict[int, VirtualVariable] | None = None
        self.arch = arch
        self.platform = platform
        self.language = language
        # the project's default convention (e.g. the Go convention of the binary's release); overrides the lookup by
        # arch/platform/language
        self.default_cc = default_cc
        self.variable_map = variable_map
        self.functions = functions
        self.all_tmp_definitions: dict[Address, dict[atoms.Tmp, int]] = defaultdict(dict)
        self.all_tmp_uses: dict[Address, dict[atoms.Tmp, set[tuple[Tmp, int]]]] = defaultdict(dict)
        # The def/use sites of the blocks with every block edit applied
        self.current_sites: UsesDefs = UsesDefs(())
        # The implicit uses at calls without argument lists
        self.call_implicit_uses: list[tuple[int, AILCodeLocation]] = []
        # Whether a vvar that is used and not defined in the blocks has an extern definition
        self._fix_undefined_vvars = False
        # The locations of the implicit uses of each vvar
        self._implicit_use_locs: dict[int, list[AILCodeLocation]] = {}
        # IDs of the vvars that have implicit uses
        self.implicit_use_ids: set[int] = set()
        # The implicit uses, each as (vvar ID, block addr, block idx, statement idx)
        self.implicit_uses: list[tuple[int, int, int, int]] = []
        # (block addr, block idx, statement idx) -> the IDs of the vvars with implicit uses at the statement.
        # Update it together with `implicit_uses`.
        self._implicit_use_ids_by_loc: dict[tuple[int, int, int], list[int]] = {}

    @property
    def varid_to_vvar(self) -> Mapping[int, VirtualVariable]:
        return VVarView(self)

    @property
    def all_vvar_definitions(self) -> Mapping[int, AILCodeLocation]:
        return VVarDefinitionView(self)

    @property
    def all_vvar_uses(self) -> Mapping[int, Sequence[tuple[VirtualVariable | None, AILCodeLocation]]]:
        return VVarUseView(self)

    @property
    def phi_vvar_ids(self) -> AbstractSet[int]:
        return PhiVVarIdView(self)

    @property
    def phivarid_to_varids_with_unknown(self) -> Mapping[int, set[int | None]]:
        return PhiSourceView(self)

    @property
    def phivarid_to_varids(self) -> Mapping[int, set[int]]:
        return KnownPhiSourceView(self)

    @property
    def func_args(self) -> set[VirtualVariable] | None:
        return self._func_args

    @func_args.setter
    def func_args(self, func_args: set[VirtualVariable] | None) -> None:
        self._func_args = func_args
        self._func_arg_by_id = None

    def _func_args_by_id(self) -> dict[int, VirtualVariable]:
        by_id = self._func_arg_by_id
        if by_id is None:
            by_id = self._func_arg_by_id = {}
            for arg in self._func_args or ():
                by_id.setdefault(arg.varid, arg)
        return by_id

    def _has_extern_def(self, sites: UsesDefs, varid: int) -> bool:
        """
        Whether a varid that is not defined in the blocks has an extern definition.
        """
        return varid in self._func_args_by_id() or (self._fix_undefined_vvars and sites.has_vvar_uses(varid))

    def _extern_vvar(self, sites: UsesDefs, varid: int) -> VirtualVariable | None:
        """
        The vvar of a varid that is not defined in the blocks. None if the varid does not have an extern definition.
        """
        arg = self._func_args_by_id().get(varid)
        if arg is not None:
            return arg
        if self._fix_undefined_vvars:
            return sites.first_vvar_use(varid)
        return None

    def has_vvar(self, varid: int) -> bool:
        """
        Whether a varid has a definition.
        """
        sites = self.current_sites
        return sites.has_vvar_def(varid) or self._has_extern_def(sites, varid)

    def extern_vvar_ids(self) -> list[int]:
        """
        The IDs of the vvars with extern definitions.
        """
        sites = self.current_sites
        func_args = self._func_args_by_id()
        vvar_ids = [vvar_id for vvar_id in func_args if not sites.has_vvar_def(vvar_id)]
        if self._fix_undefined_vvars:
            undefined = sites.undefined_vvar_use_ids()
            if func_args:
                undefined = [vvar_id for vvar_id in undefined if vvar_id not in func_args]
            vvar_ids += undefined
        return vvar_ids

    def vvar_ids(self) -> list[int]:
        """
        The IDs of the vvars with definitions. The vvars with extern definitions are at the end.
        """
        return self.current_sites.vvar_def_ids() + self.extern_vvar_ids()

    def vvar_count(self) -> int:
        """
        The number of vvars with definitions.
        """
        return self.current_sites.vvar_def_count() + len(self.extern_vvar_ids())

    def get_vvar(self, varid: int) -> VirtualVariable | None:
        """
        The vvar of a varid. None if the varid does not have a definition.
        """
        sites = self.current_sites
        vvar = sites.vvar(varid)
        if vvar is not None:
            return vvar
        return self._extern_vvar(sites, varid)

    def get_vvar_def_loc(self, varid: int) -> AILCodeLocation | None:
        """
        The location of the definition of a vvar. None if the vvar does not have a definition.
        """
        sites = self.current_sites
        loc = sites.vvar_def_loc(varid)
        if loc is None and self._has_extern_def(sites, varid):
            return AILCodeLocation.make_extern(varid)
        return loc

    def _shows_explicit_uses(self, sites: UsesDefs, varid: int) -> bool:
        """
        Whether the model reports the explicit uses of a varid. The model only reports the uses of the vvars with
        definitions.
        """
        return self._fix_undefined_vvars or sites.has_vvar_def(varid) or varid in self._func_args_by_id()

    def has_vvar_uses(self, varid: int) -> bool:
        """
        Whether a vvar has at least one use.
        """
        if varid in self._implicit_use_locs:
            return True
        sites = self.current_sites
        return sites.has_vvar_uses(varid) and self._shows_explicit_uses(sites, varid)

    def used_vvar_ids(self) -> list[int]:
        """
        The IDs of the vvars with at least one use.
        """
        sites = self.current_sites
        vvar_ids = sites.vvar_use_ids()
        if not self._fix_undefined_vvars:
            vvar_ids = [vvar_id for vvar_id in vvar_ids if self._shows_explicit_uses(sites, vvar_id)]
        if self._implicit_use_locs:
            explicit = set(vvar_ids)
            vvar_ids += [vvar_id for vvar_id in self._implicit_use_locs if vvar_id not in explicit]
        return vvar_ids

    def get_vvar_uses_and_exprs(self, varid: int) -> Sequence[tuple[VirtualVariable | None, AILCodeLocation]]:
        """
        The uses of a vvar, each with the vvar expression at the use. An implicit use does not have an expression.
        The explicit uses are in block order, and the implicit uses are at the end. The returned sequence must not be
        modified.
        """
        sites = self.current_sites
        uses = sites.vvar_uses(varid) if self._shows_explicit_uses(sites, varid) else []
        implicit = self._implicit_use_locs.get(varid)
        if implicit:
            return [*uses, *((None, loc) for loc in implicit)]
        return uses

    def get_vvar_use_locs(self, varid: int) -> list[AILCodeLocation]:
        """
        The locations of the uses of a vvar, in the order of `get_vvar_uses_and_exprs`.
        """
        sites = self.current_sites
        locs = sites.vvar_use_locs(varid) if self._shows_explicit_uses(sites, varid) else []
        implicit = self._implicit_use_locs.get(varid)
        if implicit:
            locs += implicit
        return locs

    def get_vvar_ids_used_at(self, loc: AILCodeLocation) -> list[int]:
        """
        The IDs of the vvars used at a location, once per use.
        """
        if loc.is_extern:
            return []
        sites = self.current_sites
        vvar_ids = sites.uses_at(loc.addr, loc.block_idx, loc.stmt_idx)
        if not self._fix_undefined_vvars:
            vvar_ids = [vvar_id for vvar_id in vvar_ids if self._shows_explicit_uses(sites, vvar_id)]
        implicit = self._implicit_use_ids_by_loc.get((loc.addr, loc.block_idx, loc.stmt_idx))
        if implicit:
            vvar_ids += implicit
        return vvar_ids

    def get_vvar_ids_defined_at(self, loc: AILCodeLocation) -> list[int]:
        """
        The IDs of the vvars defined at a location. An extern location defines the vvar with the extern definition.
        """
        sites = self.current_sites
        if loc.is_extern:
            varid = loc.stmt_idx
            return [varid] if not sites.has_vvar_def(varid) and self._has_extern_def(sites, varid) else []
        return sites.defs_at(loc.addr, loc.block_idx, loc.stmt_idx)

    def _atom_and_def_loc(self, sites: UsesDefs, varid: int) -> tuple[atoms.VirtualVariable, AILCodeLocation] | None:
        def_ = sites.vvar_def(varid)
        if def_ is not None:
            vvar, loc = def_
        else:
            vvar = self._extern_vvar(sites, varid)
            if vvar is None:
                return None
            loc = AILCodeLocation.make_extern(varid)
        return atoms.VirtualVariable(varid, vvar.size, vvar.category, vvar.oident), loc

    def _definition(self, sites: UsesDefs, varid: int) -> Definition[atoms.VirtualVariable, AILCodeLocation] | None:
        atom_and_loc = self._atom_and_def_loc(sites, varid)
        if atom_and_loc is None:
            return None
        return Definition(atom_and_loc[0], atom_and_loc[1])

    def add_implicit_use(self, vvar_id: int, loc: AILCodeLocation) -> None:
        """
        Add a use of a vvar that does not have a vvar expression in the blocks.
        """
        self.implicit_use_ids.add(vvar_id)
        if vvar_id not in self._implicit_use_locs:
            self._implicit_use_locs[vvar_id] = []
        self._implicit_use_locs[vvar_id].append(loc)
        if not loc.is_extern:
            self.implicit_uses.append((vvar_id, loc.addr, loc.block_idx, loc.stmt_idx))
            key = loc.addr, loc.block_idx, loc.stmt_idx
            if key not in self._implicit_use_ids_by_loc:
                self._implicit_use_ids_by_loc[key] = []
            self._implicit_use_ids_by_loc[key].append(vvar_id)

    def add_call_implicit_use(self, vvar_id: int, loc: AILCodeLocation) -> None:
        """
        Add an implicit use of a vvar at a call without an argument list.
        """
        self.add_implicit_use(vvar_id, loc)
        self.call_implicit_uses.append((vvar_id, loc))

    def remove_call_implicit_uses(self) -> None:
        """
        Remove every implicit use that `add_call_implicit_use` added.
        """
        for vvar_id, loc in self.call_implicit_uses:
            implicit_locs = self._implicit_use_locs.get(vvar_id)
            if implicit_locs is None or loc not in implicit_locs:
                continue
            implicit_locs.remove(loc)
            if not implicit_locs:
                del self._implicit_use_locs[vvar_id]
            if not loc.is_extern:
                self.implicit_uses.remove((vvar_id, loc.addr, loc.block_idx, loc.stmt_idx))
                key = loc.addr, loc.block_idx, loc.stmt_idx
                vvar_ids = self._implicit_use_ids_by_loc[key]
                vvar_ids.remove(vvar_id)
                if not vvar_ids:
                    del self._implicit_use_ids_by_loc[key]
        self.call_implicit_uses = []
        self.implicit_use_ids = {use[0] for use in self.implicit_uses}

    def update_after_block_edits(self, edited_blocks) -> None:
        """
        Update the model after the statements of ``edited_blocks`` were edited *in place* (statement indices
        preserved, e.g. by replacing removed statements with ``NoOp`` placeholders). The def/use sites of the edited
        blocks are taken from the edited blocks. Implicit uses and all unedited blocks are left untouched.

        This is designed to be equivalent to a full SRDA rebuild on the edited graph for the kind of edits performed
        by dead-assignment removal: statements are only removed (turned into NoOp) or rewritten in place, never
        inserted or reordered, and removed vvars are dead (so they are never used elsewhere, including by phi nodes or
        implicit call-site uses). Tmp tracking is not updated (AILSimplifier does not track tmps).
        """
        old_sites = self.current_sites
        new_sites = old_sites.with_edited_blocks(edited_blocks)
        self.current_sites = new_sites
        self._drop_implicit_uses_of_unused_extern_vvars(old_sites, new_sites)

    def _drop_implicit_uses_of_unused_extern_vvars(self, old_sites: UsesDefs, new_sites: UsesDefs) -> None:
        """
        Drop the implicit uses of the vvars with extern definitions that lost their last explicit use.
        """
        if not self._fix_undefined_vvars:
            return
        func_args = self._func_args_by_id()
        dropped = {
            vvar_id
            for vvar_id in self.implicit_use_ids
            if not old_sites.has_vvar_def(vvar_id)
            and vvar_id not in func_args
            and old_sites.has_vvar_uses(vvar_id)
            and not new_sites.has_vvar_uses(vvar_id)
        }
        if not dropped:
            return
        self.implicit_uses = [use for use in self.implicit_uses if use[0] not in dropped]
        self._implicit_use_ids_by_loc = {}
        for vvar_id, addr, idx, stmt_idx in self.implicit_uses:
            key = addr, idx, stmt_idx
            if key not in self._implicit_use_ids_by_loc:
                self._implicit_use_ids_by_loc[key] = []
            self._implicit_use_ids_by_loc[key].append(vvar_id)
        for vvar_id in dropped:
            self._implicit_use_locs.pop(vvar_id, None)
            self.implicit_use_ids.discard(vvar_id)

    def canonical_form(self):
        """
        An order-insensitive snapshot of the model's vvar-keyed data, for asserting equivalence between an
        incrementally-updated model and a freshly-rebuilt one (used by the incremental-update verification harness).
        """
        definitions = dict(self.all_vvar_definitions)
        uses_by_loc: dict[AILCodeLocation, Counter[int]] = defaultdict(Counter)
        uses: dict[int, Counter[tuple[int | None, AILCodeLocation]]] = {}
        for vid, lst in self.all_vvar_uses.items():
            uses[vid] = Counter((e.varid if e is not None else None, loc) for e, loc in lst)
            for _, loc in lst:
                uses_by_loc[loc][vid] += 1
        defs_by_loc: dict[AILCodeLocation, set[int]] = defaultdict(set)
        for vid, loc in definitions.items():
            defs_by_loc[loc].add(vid)
        return (
            set(self.varid_to_vvar),
            definitions,
            uses,
            set(self.phi_vvar_ids),
            dict(self.phivarid_to_varids.items()),
            dict(self.phivarid_to_varids_with_unknown.items()),
            dict(uses_by_loc),
            dict(defs_by_loc),
        )

    @property
    def all_definitions(self) -> Iterator[Definition[atoms.VirtualVariable, AILCodeLocation]]:
        sites = self.current_sites
        for vvar_id, (vvar, defloc) in sites.vvar_defs().items():
            yield Definition(atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident), defloc)
        for vvar_id in self.extern_vvar_ids():
            def_ = self._definition(sites, vvar_id)
            assert def_ is not None
            yield def_

    def get_definition_by_varid(self, varid: int) -> Definition[atoms.VirtualVariable, AILCodeLocation] | None:
        """
        The definition of a vvar id, or None if it has none.
        """
        return self._definition(self.current_sites, varid)

    def is_phi_vvar_id(self, idx: int) -> bool:
        return self.current_sites.is_phi(idx)

    def phi_vvar_id_list(self) -> list[int]:
        """
        The IDs of the phi vvars.
        """
        return self.current_sites.phi_ids()

    def phi_vvar_count(self) -> int:
        return self.current_sites.phi_count()

    @overload
    def get_phi_sources(self, varid: int, with_unknown: Literal[False] = ...) -> set[int] | None: ...

    @overload
    def get_phi_sources(self, varid: int, with_unknown: Literal[True]) -> set[int | None] | None: ...

    def get_phi_sources(self, varid: int, with_unknown: bool = False) -> set[int] | set[int | None] | None:
        """
        The IDs of the source vvars of a phi vvar. None if the vvar is not a phi vvar.

        :param with_unknown: Whether the returned set has None for an unknown source.
        """
        return self.current_sites.phi_sources(varid, with_unknown)

    @overload
    def get_all_phi_sources(self, with_unknown: Literal[False] = ...) -> dict[int, set[int]]: ...

    @overload
    def get_all_phi_sources(self, with_unknown: Literal[True]) -> dict[int, set[int | None]]: ...

    def get_all_phi_sources(self, with_unknown: bool = False) -> dict[int, set[int]] | dict[int, set[int | None]]:
        """
        Returns a new dict of phi vvar IDs -> the IDs of the source vvars.

        :param with_unknown: Whether the sets have None for an unknown source.
        """
        return self.current_sites.phi_vvars(with_unknown)

    def get_all_definitions(
        self, block_loc: AILCodeLocation
    ) -> set[Definition[atoms.VirtualVariable | atoms.Tmp, AILCodeLocation]]:
        sites = self.current_sites
        if block_loc.is_extern:
            # Only make_extern's block owns definitions. A converted ExternalCodeLocation has no block.
            extern = AILCodeLocation.make_extern(0)
            vvar_ids = self.extern_vvar_ids() if block_loc.block_idx == extern.block_idx else []
        else:
            vvar_ids = sites.vvar_def_ids_in_block(block_loc.addr, block_loc.block_idx)
        s: set[Definition[atoms.VirtualVariable | atoms.Tmp, AILCodeLocation]] = set()
        for vvar_id in vvar_ids:
            atom_and_loc = self._atom_and_def_loc(sites, vvar_id)
            assert atom_and_loc is not None
            s.add(Definition(atom_and_loc[0], atom_and_loc[1]))
        s.update(self.get_all_tmp_definitions((block_loc.addr, block_loc.block_idx)))  # type: ignore
        return s

    def get_all_tmp_definitions(self, block_loc: Address) -> set[Definition[atoms.Tmp, AILCodeLocation]]:
        s = set()
        for tmp_atom, stmt_idx in self.all_tmp_definitions[block_loc].items():
            s.add(Definition(tmp_atom, AILCodeLocation(block_loc[0], block_loc[1], stmt_idx)))
        return s

    @overload
    def get_uses_by_location(
        self, loc: AILCodeLocation, exprs: Literal[True]
    ) -> set[tuple[Definition[atoms.VirtualVariable, AILCodeLocation], Any | None]]: ...

    @overload
    def get_uses_by_location(
        self, loc: AILCodeLocation, exprs: Literal[False] = ...
    ) -> set[Definition[atoms.VirtualVariable, AILCodeLocation]]: ...

    def get_uses_by_location(
        self, loc: AILCodeLocation, exprs: bool = False
    ) -> (
        set[Definition[atoms.VirtualVariable, AILCodeLocation]]
        | set[tuple[Definition[atoms.VirtualVariable, AILCodeLocation], Any | None]]
    ):
        """
        Retrieve all definitions that are used at a given location.

        :param loc:     The code location.
        :return:        A set of definitions that are used at the given location.
        """
        sites = self.current_sites
        used: set = set()
        for vvar_id in self.get_vvar_ids_used_at(loc):
            def_ = self._definition(sites, vvar_id)
            if def_ is None:
                continue
            if exprs:
                used.add((def_, self.get_vvar(vvar_id)))
            else:
                used.add(def_)
        return used

    def get_defs_by_location(self, loc: AILCodeLocation) -> set[Definition[atoms.VirtualVariable, AILCodeLocation]]:
        """
        Retrieve all vvar definitions at a given location.

        :param loc:     The code location.
        :return:        A set of definitions that are defined at the given location.
        """
        sites = self.current_sites
        defined: set[Definition[atoms.VirtualVariable, AILCodeLocation]] = set()
        for vvar_id in self.get_vvar_ids_defined_at(loc):
            def_ = self._definition(sites, vvar_id)
            assert def_ is not None
            defined.add(def_)
        return defined

    def get_vvar_uses(self, obj: VirtualVariable | atoms.VirtualVariable) -> set[AILCodeLocation]:
        return set(self.get_vvar_use_locs(obj.varid))

    def get_vvar_uses_with_expr(
        self, obj: VirtualVariable | atoms.VirtualVariable
    ) -> set[tuple[VirtualVariable | None, AILCodeLocation]]:
        return set(self.get_vvar_uses_and_exprs(obj.varid))

    def get_tmp_uses(self, obj: atoms.Tmp, block_loc: Address) -> set[AILCodeLocation]:
        if block_loc not in self.all_tmp_uses:
            return set()
        if obj not in self.all_tmp_uses[block_loc]:
            return set()
        s = set()
        for _, stmt_idx in self.all_tmp_uses[block_loc][obj]:
            s.add(AILCodeLocation(block_loc[0], block_loc[1], stmt_idx))
        return s

    def get_uses_by_def(
        self, def_: Definition[atoms.Tmp | atoms.VirtualVariable, AILCodeLocation]
    ) -> set[AILCodeLocation]:
        if isinstance(def_.atom, atoms.Tmp):
            return self.get_tmp_uses(def_.atom, (def_.codeloc.addr, def_.codeloc.block_idx))
        if isinstance(def_.atom, atoms.VirtualVariable):
            return self.get_vvar_uses(def_.atom)
        return set()


def populate_model(
    model: SRDAModel,
    blocks: dict[tuple[int, int], Block],
    func_args: set[VirtualVariable] | None,
    *,
    fix_undefined_vvars: bool = True,
    track_tmps: bool = False,
) -> None:
    """Populate the scan-derived part of an SRDAModel (vvar/tmp definitions and uses, phi bookkeeping) with a linear
    scan over ``blocks``. An SRDAModel is never serialized; it is always rebuilt from an AIL graph through this
    function (via :class:`SReachingDefinitions` or directly)."""

    if func_args:
        model.func_args = func_args
    model._fix_undefined_vvars = fix_undefined_vvars  # pylint:disable=protected-access
    model.current_sites = UsesDefs(blocks.values())

    if track_tmps:
        # track tmps
        tmp_deflocs = get_tmp_deflocs(blocks.values())
        # find all vvar uses
        tmp_uselocs = get_tmp_uselocs(blocks.values())

        # update model
        for block_loc, d in tmp_deflocs.items():
            for tmp_atom, stmt_idx in d.items():
                model.all_tmp_definitions[block_loc][tmp_atom] = stmt_idx

                if tmp_atom in tmp_uselocs[block_loc]:
                    for tmp_at_use, use_stmt_idx in tmp_uselocs[block_loc][tmp_atom]:
                        if tmp_atom not in model.all_tmp_uses[block_loc]:
                            model.all_tmp_uses[block_loc][tmp_atom] = set()
                        model.all_tmp_uses[block_loc][tmp_atom].add((tmp_at_use, use_stmt_idx))
