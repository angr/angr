from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, Literal, overload

from angr.ailment import Address
from angr.ailment.block import Block
from angr.ailment.expression import Tmp, VirtualVariable
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.key_definitions import Definition, atoms
from angr.rustylib.ailment import UsesDefs  # pylint:disable=import-error
from angr.utils.ssa import get_tmp_deflocs, get_tmp_uselocs

if TYPE_CHECKING:
    from angr.calling_conventions import SimCC
    from angr.knowledge_plugins.functions.function_manager import FunctionManager


class SRDAModel:
    """
    The model for SRDA.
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
        # False for a populated model whose vvar dicts are not filled from the sites yet
        self._vvar_dicts_filled = True
        self._varid_to_vvar: dict[int, VirtualVariable] = {}
        self._all_vvar_definitions: dict[int, AILCodeLocation] = {}
        self._all_vvar_uses: dict[int, list[tuple[VirtualVariable | None, AILCodeLocation]]] = defaultdict(list)
        self.all_tmp_definitions: dict[Address, dict[atoms.Tmp, int]] = defaultdict(dict)
        self.all_tmp_uses: dict[Address, dict[atoms.Tmp, set[tuple[Tmp, int]]]] = defaultdict(dict)
        # False for a populated model whose phi dicts are not filled from the sites yet
        self._phi_dicts_filled = True
        self._phi_vvar_ids: set[int] = set()
        self._phivarid_to_varids_with_unknown: dict[int, set[int | None]] = {}
        self._phivarid_to_varids: dict[int, set[int]] = {}
        # the def/use sites populate_model took the vvar definitions from; None once the definitions were edited
        self.uses_defs: UsesDefs | None = None
        # The implicit uses at calls without argument lists
        self.call_implicit_uses: list[tuple[int, AILCodeLocation]] = []
        # The def/use sites of the blocks with every block edit applied. None for a model that was not populated from
        # blocks, or whose definitions or explicit uses were edited directly.
        self.current_sites: UsesDefs | None = None
        # Whether a vvar that is used and not defined in the blocks has an extern definition
        self._fix_undefined_vvars = False
        # The locations of the implicit uses of each vvar
        self._implicit_use_locs: dict[int, list[AILCodeLocation]] = {}
        # IDs of the vvars that have implicit uses
        self.implicit_use_ids: set[int] = set()
        # The implicit uses, each as (vvar ID, block addr, block idx, statement idx)
        self.implicit_uses: list[tuple[int, int, int, int]] = []
        # the by-location indexes. None after populate_model: they are then built from all_vvar_uses and
        # all_vvar_definitions when first asked for
        self._vvar_uses_by_loc: dict[AILCodeLocation, list[int]] | None = {}
        self._vvar_defs_by_loc: dict[AILCodeLocation, int | set[int]] | None = {}
        # uses added while _vvar_uses_by_loc was None, in order
        self._late_vvar_uses: list[tuple[int, AILCodeLocation]] = []

    @property
    def varid_to_vvar(self) -> dict[int, VirtualVariable]:
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        return self._varid_to_vvar

    @varid_to_vvar.setter
    def varid_to_vvar(self, value: dict[int, VirtualVariable]) -> None:
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        self._varid_to_vvar = value

    @property
    def all_vvar_definitions(self) -> dict[int, AILCodeLocation]:
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        return self._all_vvar_definitions

    @all_vvar_definitions.setter
    def all_vvar_definitions(self, value: dict[int, AILCodeLocation]) -> None:
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        self._all_vvar_definitions = value

    @property
    def all_vvar_uses(self) -> dict[int, list[tuple[VirtualVariable | None, AILCodeLocation]]]:
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        return self._all_vvar_uses

    @all_vvar_uses.setter
    def all_vvar_uses(self, value: dict[int, list[tuple[VirtualVariable | None, AILCodeLocation]]]) -> None:
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        self._all_vvar_uses = value

    @property
    def phi_vvar_ids(self) -> set[int]:
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        return self._phi_vvar_ids

    @phi_vvar_ids.setter
    def phi_vvar_ids(self, value: set[int]) -> None:
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        self._phi_vvar_ids = value

    @property
    def phivarid_to_varids_with_unknown(self) -> dict[int, set[int | None]]:
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        return self._phivarid_to_varids_with_unknown

    @phivarid_to_varids_with_unknown.setter
    def phivarid_to_varids_with_unknown(self, value: dict[int, set[int | None]]) -> None:
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        self._phivarid_to_varids_with_unknown = value

    @property
    def phivarid_to_varids(self) -> dict[int, set[int]]:
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        return self._phivarid_to_varids

    @phivarid_to_varids.setter
    def phivarid_to_varids(self, value: dict[int, set[int]]) -> None:
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        self._phivarid_to_varids = value

    def _fill_phi_dicts(self, phi_vvars: dict[int, set[int | None]] | None = None) -> None:
        """
        Fill the phi dicts from the sites.
        """
        sites = self.current_sites
        assert sites is not None
        if phi_vvars is None:
            phi_vvars = sites.phi_vvars()
        self._phi_dicts_filled = True
        self._phi_vvar_ids = set(phi_vvars)
        self._phivarid_to_varids_with_unknown = phi_vvars
        self._phivarid_to_varids = {}
        for vvar_id, src_vvars in phi_vvars.items():
            self._phivarid_to_varids[vvar_id] = (  # type: ignore
                {vvar_id for vvar_id in src_vvars if vvar_id is not None} if None in src_vvars else src_vvars
            )

    def _fill_vvar_dicts(self) -> None:
        """
        Fill `varid_to_vvar`, `all_vvar_definitions`, and `all_vvar_uses` from the sites and the implicit uses.
        """
        sites = self.current_sites
        assert sites is not None
        self._vvar_dicts_filled = True
        varid_to_vvar = self._varid_to_vvar = {}
        definitions = self._all_vvar_definitions = {}
        uses = self._all_vvar_uses = defaultdict(list)
        # vvar definitions (function arguments included) and their explicit uses
        phi_vvars = sites.fill_model(varid_to_vvar, definitions, uses, self._func_args)
        if not self._phi_dicts_filled:
            self._fill_phi_dicts(phi_vvars)

        if self._fix_undefined_vvars:
            # fix register definitions for arguments
            undefined_vvarids = set(sites.vvar_use_ids()).difference(definitions)
            for vvar_id in undefined_vvarids:
                vvar_uses = sites.vvar_uses(vvar_id)
                varid_to_vvar[vvar_id] = vvar_uses[0][0]
                definitions[vvar_id] = AILCodeLocation.make_extern(vvar_id)
                uses[vvar_id] = list(vvar_uses)

        self.defer_loc_indexes()
        for vvar_id, locs in self._implicit_use_locs.items():
            for loc in locs:
                uses[vvar_id].append((None, loc))
                self._late_vvar_uses.append((vvar_id, loc))

    def _drop_sites(self) -> None:
        """
        Fill the dicts and drop the sites. The dicts answer every query afterwards.
        """
        if not self._vvar_dicts_filled:
            self._fill_vvar_dicts()
        if not self._phi_dicts_filled:
            self._fill_phi_dicts()
        self.current_sites = None

    @property
    def func_args(self) -> set[VirtualVariable] | None:
        return self._func_args

    @func_args.setter
    def func_args(self, func_args: set[VirtualVariable] | None) -> None:
        self._func_args = func_args
        self._func_arg_by_id = None

    def _func_arg(self, varid: int) -> VirtualVariable | None:
        by_id = self._func_arg_by_id
        if by_id is None:
            by_id = self._func_arg_by_id = {arg.varid: arg for arg in self._func_args or ()}
        return by_id.get(varid)

    def _extern_vvar(self, sites: UsesDefs, varid: int) -> VirtualVariable | None:
        """
        The vvar of a varid that has an extern definition. None if the varid does not have an extern definition.
        """
        if sites.has_vvar_def(varid):
            return None
        arg = self._func_arg(varid)
        if arg is not None:
            return arg
        if self._fix_undefined_vvars and sites.has_vvar_uses(varid):
            return sites.vvar_uses(varid)[0][0]
        return None

    def _is_defined(self, sites: UsesDefs, varid: int) -> bool:
        return (
            sites.has_vvar_def(varid)
            or self._func_arg(varid) is not None
            or (self._fix_undefined_vvars and sites.has_vvar_uses(varid))
        )

    def extern_vvar_ids(self) -> list[int]:
        """
        The IDs of the vvars with extern definitions.
        """
        sites = self.current_sites
        if sites is None:
            return [vvar_id for vvar_id, loc in self.all_vvar_definitions.items() if loc.is_extern]
        vvar_ids = [arg.varid for arg in self._func_args or () if not sites.has_vvar_def(arg.varid)]
        if self._fix_undefined_vvars:
            vvar_ids += [
                vvar_id
                for vvar_id in set(sites.vvar_use_ids())
                if not sites.has_vvar_def(vvar_id) and self._func_arg(vvar_id) is None
            ]
        return vvar_ids

    def get_vvar(self, varid: int) -> VirtualVariable | None:
        """
        The vvar of a varid. None if the varid does not have a definition.
        """
        sites = self.current_sites
        if sites is None:
            return self.varid_to_vvar.get(varid)
        def_ = sites.vvar_def(varid)
        if def_ is not None:
            return def_[0]
        return self._extern_vvar(sites, varid)

    def get_vvar_def_loc(self, varid: int) -> AILCodeLocation | None:
        """
        The location of the definition of a vvar. None if the vvar does not have a definition.
        """
        sites = self.current_sites
        if sites is None:
            return self.all_vvar_definitions.get(varid)
        loc = sites.vvar_def_loc(varid)
        if loc is None and self._extern_vvar(sites, varid) is not None:
            return AILCodeLocation.make_extern(varid)
        return loc

    def get_vvar_uses_and_exprs(self, varid: int) -> list[tuple[VirtualVariable | None, AILCodeLocation]]:
        """
        The uses of a vvar, each with the vvar expression at the use. An implicit use does not have an expression.
        The returned list must not be modified.
        """
        sites = self.current_sites
        if sites is None:
            return self.all_vvar_uses.get(varid, [])
        uses = sites.vvar_uses(varid) if self._is_defined(sites, varid) else []
        implicit = self._implicit_use_locs.get(varid)
        if implicit:
            return [*uses, *((None, loc) for loc in implicit)]
        return uses  # type: ignore[return-value]

    def get_vvar_use_locs(self, varid: int) -> list[AILCodeLocation]:
        """
        The locations of the uses of a vvar.
        """
        sites = self.current_sites
        if sites is None:
            return [loc for _, loc in self.all_vvar_uses.get(varid, ())]
        locs = sites.vvar_use_locs(varid) if self._is_defined(sites, varid) else []
        implicit = self._implicit_use_locs.get(varid)
        if implicit:
            locs += implicit
        return locs

    def _vvar_ids_used_at(self, sites: UsesDefs, loc: AILCodeLocation) -> list[int]:
        if loc.is_extern or loc.block_addr is None or loc.block_idx is None or loc.stmt_idx is None:
            return []
        vvar_ids = sites.uses_at(loc.block_addr, loc.block_idx, loc.stmt_idx)
        for vvar_id, addr, idx, stmt_idx in self.implicit_uses:
            if addr == loc.block_addr and idx == loc.block_idx and stmt_idx == loc.stmt_idx:
                vvar_ids.append(vvar_id)
        return [vvar_id for vvar_id in vvar_ids if self._is_defined(sites, vvar_id)]

    def _vvar_ids_defined_at(self, sites: UsesDefs, loc: AILCodeLocation) -> list[int]:
        if loc.stmt_idx is None:
            return []
        if loc.is_extern:
            return [loc.stmt_idx] if self._extern_vvar(sites, loc.stmt_idx) is not None else []
        if loc.block_addr is None or loc.block_idx is None:
            return []
        return sites.defs_at(loc.block_addr, loc.block_idx, loc.stmt_idx)

    def _definition(self, sites: UsesDefs, varid: int) -> Definition[atoms.VirtualVariable, AILCodeLocation] | None:
        def_ = sites.vvar_def(varid)
        if def_ is not None:
            vvar, loc = def_
        else:
            vvar = self._extern_vvar(sites, varid)
            if vvar is None:
                return None
            loc = AILCodeLocation.make_extern(varid)
        return Definition(atoms.VirtualVariable(varid, vvar.size, vvar.category, vvar.oident), loc)

    @property
    def vvar_uses_by_loc(self) -> dict[AILCodeLocation, list[int]]:
        by_loc = self._vvar_uses_by_loc
        if by_loc is None:
            # the uses of each vvar in the order of all_vvar_uses, then the late ones (the last of their lists)
            by_loc = {}
            late_counts = Counter(vvar_id for vvar_id, _ in self._late_vvar_uses)
            for vvar_id, uses in self.all_vvar_uses.items():
                for idx in range(len(uses) - late_counts[vvar_id]):
                    loc = uses[idx][1]
                    if loc not in by_loc:
                        by_loc[loc] = []
                    by_loc[loc].append(vvar_id)
            for vvar_id, loc in self._late_vvar_uses:
                if loc not in by_loc:
                    by_loc[loc] = []
                by_loc[loc].append(vvar_id)
            self._late_vvar_uses = []
            self._vvar_uses_by_loc = by_loc
        return by_loc

    @property
    def vvar_defs_by_loc(self) -> dict[AILCodeLocation, int | set[int]]:
        """
        The inverse index of all_vvar_definitions; a bare int for the common case of a location defining a single
        vvar, a set when a statement defines more than one (e.g., a call defining both ret_expr and fp_ret_expr).
        """
        by_loc = self._vvar_defs_by_loc
        if by_loc is None:
            by_loc = self._vvar_defs_by_loc = {}
            for vvar_id, loc in self.all_vvar_definitions.items():
                self._link_vvar_def(vvar_id, loc)
        return by_loc

    def defer_loc_indexes(self) -> None:
        """
        Drop the by-location indexes; they are rebuilt from all_vvar_uses and all_vvar_definitions when needed.
        """
        self._vvar_uses_by_loc = None
        self._vvar_defs_by_loc = None
        self._late_vvar_uses = []

    def add_vvar_use(self, vvar_id: int, expr: VirtualVariable | None, loc: AILCodeLocation) -> None:
        if expr is not None:
            # the sites do not have this use
            self._drop_sites()
        else:
            self.implicit_use_ids.add(vvar_id)
            if vvar_id not in self._implicit_use_locs:
                self._implicit_use_locs[vvar_id] = []
            self._implicit_use_locs[vvar_id].append(loc)
            if loc.block_addr is not None and loc.block_idx is not None and loc.stmt_idx is not None:
                self.implicit_uses.append((vvar_id, loc.block_addr, loc.block_idx, loc.stmt_idx))
            if not self._vvar_dicts_filled:
                return
        self._all_vvar_uses[vvar_id].append((expr, loc))
        by_loc = self._vvar_uses_by_loc
        if by_loc is None:
            self._late_vvar_uses.append((vvar_id, loc))
            return
        if loc not in by_loc:
            by_loc[loc] = []
        by_loc[loc].append(vvar_id)

    def add_call_implicit_use(self, vvar_id: int, loc: AILCodeLocation) -> None:
        """
        Add an implicit use of a vvar at a call without an argument list.
        """
        self.add_vvar_use(vvar_id, None, loc)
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
            if loc.block_addr is not None and loc.block_idx is not None and loc.stmt_idx is not None:
                self.implicit_uses.remove((vvar_id, loc.block_addr, loc.block_idx, loc.stmt_idx))
            if not self._vvar_dicts_filled:
                continue
            by_loc = self.vvar_uses_by_loc
            uses = self._all_vvar_uses[vvar_id]
            uses.remove((None, loc))
            if not uses:
                del self._all_vvar_uses[vvar_id]
            vvar_ids = by_loc[loc]
            vvar_ids.remove(vvar_id)
            if not vvar_ids:
                del by_loc[loc]
        self.call_implicit_uses = []
        self.implicit_use_ids = {use[0] for use in self.implicit_uses}

    def add_vvar_def(self, vvar_id: int, loc: AILCodeLocation) -> None:
        """
        Record the definition of a vvar id, keeping all_vvar_definitions and vvar_defs_by_loc in sync.
        """
        # the sites do not have this definition
        self._drop_sites()
        self._set_vvar_def(vvar_id, loc)

    def _set_vvar_def(self, vvar_id: int, loc: AILCodeLocation) -> None:
        self.uses_defs = None
        if self._vvar_defs_by_loc is None:
            # build the index before the definitions change
            _ = self.vvar_defs_by_loc
        old_loc = self.all_vvar_definitions.get(vvar_id)
        self.all_vvar_definitions[vvar_id] = loc
        if old_loc is not None:
            if old_loc == loc:
                return
            self._unlink_vvar_def(self.vvar_defs_by_loc, vvar_id, old_loc)
        self._link_vvar_def(vvar_id, loc)

    def _link_vvar_def(self, vvar_id: int, loc: AILCodeLocation) -> None:
        by_loc = self._vvar_defs_by_loc
        assert by_loc is not None
        existing = by_loc.get(loc)
        if existing is None:
            by_loc[loc] = vvar_id
        elif isinstance(existing, int):
            if existing != vvar_id:
                by_loc[loc] = {existing, vvar_id}
        else:
            existing.add(vvar_id)

    def remove_vvar_def(self, vvar_id: int) -> None:
        """
        Drop the definition of a vvar id from both all_vvar_definitions and vvar_defs_by_loc.
        """
        # the sites still have this definition
        self._drop_sites()
        self._drop_vvar_def(vvar_id)

    def _drop_vvar_def(self, vvar_id: int) -> None:
        self.uses_defs = None
        by_loc = self.vvar_defs_by_loc
        loc = self.all_vvar_definitions.pop(vvar_id, None)
        if loc is not None:
            self._unlink_vvar_def(by_loc, vvar_id, loc)

    @staticmethod
    def _unlink_vvar_def(by_loc: dict[AILCodeLocation, int | set[int]], vvar_id: int, loc: AILCodeLocation) -> None:
        existing = by_loc.get(loc)
        if existing is None:
            return
        if isinstance(existing, int):
            if existing == vvar_id:
                del by_loc[loc]
        else:
            existing.discard(vvar_id)
            if len(existing) == 1:
                by_loc[loc] = next(iter(existing))
            elif not existing:
                del by_loc[loc]

    def update_after_block_edits(self, edited_blocks) -> None:
        """
        Incrementally update the model after the statements of ``edited_blocks`` were edited *in place* (statement
        indices preserved, e.g. by replacing removed statements with ``NoOp`` placeholders). vvar definitions and
        explicit vvar uses inside the edited blocks are recomputed from the edited blocks; implicit uses (``expr is
        None``, e.g. call-site argument registers) and all unedited blocks are left untouched.

        This is designed to be equivalent to a full SRDA rebuild on the edited graph for the kind of edits performed
        by dead-assignment removal: statements are only removed (turned into NoOp) or rewritten in place, never
        inserted or reordered, and removed vvars are dead (so they are never used elsewhere, including by phi nodes or
        implicit call-site uses). Tmp tracking is not updated (AILSimplifier does not track tmps).
        """

        edited_blocks = list(edited_blocks)
        self.uses_defs = None
        old_sites = self.current_sites
        if old_sites is not None:
            self.current_sites = old_sites.with_edited_blocks(edited_blocks)
            if not self._vvar_dicts_filled:
                # We fill the dicts from the new sites when they are read
                self._phi_dicts_filled = False
                self._drop_implicit_uses_of_unused_extern_vvars(old_sites, self.current_sites)
                return
        block_keys = {(b.addr, b.idx) for b in edited_blocks}
        # the indexes are updated in place below
        vvar_uses_by_loc = self.vvar_uses_by_loc

        def in_edited(loc: AILCodeLocation) -> bool:
            return (loc.block_addr, loc.block_idx) in block_keys

        # --- definitions ---
        new_phi: dict[int, set[int | None]] = {}
        uses_defs = UsesDefs(edited_blocks)
        new_deflocs = uses_defs.vvar_defs(new_phi)

        old_def_vids = {vid for vid, loc in self.all_vvar_definitions.items() if in_edited(loc)}
        for vid in old_def_vids - set(new_deflocs):
            # this definition no longer exists; keep its uses for now (if the vvar is still used elsewhere it becomes
            # a used-but-undefined extern vvar, reconciled below)
            self.varid_to_vvar.pop(vid, None)
            self._drop_vvar_def(vid)
            self.phi_vvar_ids.discard(vid)
            self.phivarid_to_varids.pop(vid, None)
            self.phivarid_to_varids_with_unknown.pop(vid, None)

        # surviving defs keep their (index-stable) location; refresh vvar and phi info from the rescan
        for vid, (vvar, defloc) in new_deflocs.items():
            self.varid_to_vvar[vid] = vvar
            self._set_vvar_def(vid, defloc)
            if vid in new_phi:
                src = new_phi[vid]
                self.phi_vvar_ids.add(vid)
                self.phivarid_to_varids_with_unknown[vid] = src
                self.phivarid_to_varids[vid] = {x for x in src if x is not None} if None in src else set(src)  # type: ignore
            else:
                self.phi_vvar_ids.discard(vid)
                self.phivarid_to_varids.pop(vid, None)
                self.phivarid_to_varids_with_unknown.pop(vid, None)

        # --- explicit uses ---
        # drop explicit uses (expr is not None) located in edited blocks; keep implicit uses (expr is None)
        for vid in list(self.all_vvar_uses):
            entries = self.all_vvar_uses[vid]
            kept = [(e, loc) for e, loc in entries if e is None or not in_edited(loc)]
            if len(kept) != len(entries):
                if kept:
                    self.all_vvar_uses[vid] = kept
                else:
                    del self.all_vvar_uses[vid]
        # re-add the recomputed explicit uses for the edited blocks
        for vid, uses in uses_defs.all_vvar_uses().items():
            for expr, loc in uses:
                self.all_vvar_uses[vid].append((expr, loc))

        # --- rebuild vvar_uses_by_loc for affected locations from the updated all_vvar_uses ---
        for loc in [loc for loc in vvar_uses_by_loc if in_edited(loc)]:
            del vvar_uses_by_loc[loc]
        for vid, entries in self.all_vvar_uses.items():
            for _expr, loc in entries:
                if in_edited(loc):
                    if loc not in vvar_uses_by_loc:
                        vvar_uses_by_loc[loc] = []
                    vvar_uses_by_loc[loc].append(vid)

        # --- reconcile extern (used-but-undefined) definitions to match a full rebuild ---
        # A vvar that is explicitly used but has no real definition (e.g. its defining statement was just removed) gets
        # a synthetic extern definition; an extern, non-argument vvar that is no longer explicitly used is dropped.
        func_arg_ids = {vvar.varid for vvar in self.func_args} if self.func_args else set()
        explicit_use_repr: dict[int, VirtualVariable] = {}
        for vid, entries in self.all_vvar_uses.items():
            for expr, _loc in entries:
                if expr is not None:
                    explicit_use_repr[vid] = expr
                    break
        for vid, expr in explicit_use_repr.items():
            if vid not in self.all_vvar_definitions:
                self.varid_to_vvar[vid] = expr
                self._set_vvar_def(vid, AILCodeLocation.make_extern(vid))
        dropped = [
            vid
            for vid, loc in self.all_vvar_definitions.items()
            if loc.is_extern and vid not in func_arg_ids and vid not in explicit_use_repr
        ]
        if dropped and self.implicit_use_ids.intersection(dropped):
            self.implicit_uses = [use for use in self.implicit_uses if use[0] not in dropped]
            for vid in dropped:
                self._implicit_use_locs.pop(vid, None)
        for vid in dropped:
            self.varid_to_vvar.pop(vid, None)
            self._drop_vvar_def(vid)
            self.all_vvar_uses.pop(vid, None)
            self.implicit_use_ids.discard(vid)
            self.phi_vvar_ids.discard(vid)
            self.phivarid_to_varids.pop(vid, None)
            self.phivarid_to_varids_with_unknown.pop(vid, None)

    def _drop_implicit_uses_of_unused_extern_vvars(self, old_sites: UsesDefs, new_sites: UsesDefs) -> None:
        """
        Drop the implicit uses of the vvars with extern definitions that lost their last explicit use.
        """
        if not self._fix_undefined_vvars:
            return
        dropped = {
            vvar_id
            for vvar_id in self.implicit_use_ids
            if not old_sites.has_vvar_def(vvar_id)
            and self._func_arg(vvar_id) is None
            and old_sites.has_vvar_uses(vvar_id)
            and not new_sites.has_vvar_uses(vvar_id)
        }
        if not dropped:
            return
        self.implicit_uses = [use for use in self.implicit_uses if use[0] not in dropped]
        for vvar_id in dropped:
            self._implicit_use_locs.pop(vvar_id, None)
            self.implicit_use_ids.discard(vvar_id)

    def canonical_form(self):
        """
        An order-insensitive snapshot of the model's vvar-keyed data, for asserting equivalence between an
        incrementally-updated model and a freshly-rebuilt one (used by the incremental-update verification harness).
        """
        return (
            set(self.varid_to_vvar),
            dict(self.all_vvar_definitions),
            {
                vid: Counter((e.varid if e is not None else None, loc) for e, loc in lst)
                for vid, lst in self.all_vvar_uses.items()
                if lst
            },
            set(self.phi_vvar_ids),
            {k: frozenset(v) for k, v in self.phivarid_to_varids.items()},
            {k: frozenset(v) for k, v in self.phivarid_to_varids_with_unknown.items()},
            {loc: Counter(vids) for loc, vids in self.vvar_uses_by_loc.items() if vids},
            {
                loc: frozenset(vids) if isinstance(vids, set) else frozenset((vids,))
                for loc, vids in self.vvar_defs_by_loc.items()
            },
        )

    @property
    def all_definitions(self) -> Iterator[Definition[atoms.VirtualVariable, AILCodeLocation]]:
        sites = self.current_sites
        if sites is not None:
            for vvar_id, (vvar, defloc) in sites.vvar_defs().items():
                yield Definition(atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident), defloc)
            for vvar_id in self.extern_vvar_ids():
                def_ = self._definition(sites, vvar_id)
                assert def_ is not None
                yield def_
            return
        for vvar_id, defloc in self.all_vvar_definitions.items():
            vvar = self.varid_to_vvar[vvar_id]
            yield Definition(atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident), defloc)

    def get_definition_by_varid(self, varid: int) -> Definition[atoms.VirtualVariable, AILCodeLocation] | None:
        """
        The definition of a vvar id, or None if it has none.
        """
        sites = self.current_sites
        if sites is not None:
            return self._definition(sites, varid)
        defloc = self.all_vvar_definitions.get(varid)
        if defloc is None:
            return None
        vvar = self.varid_to_vvar[varid]
        return Definition(atoms.VirtualVariable(varid, vvar.size, vvar.category, vvar.oident), defloc)

    def is_phi_vvar_id(self, idx: int) -> bool:
        return idx in self.phi_vvar_ids

    def get_all_definitions(
        self, block_loc: AILCodeLocation
    ) -> set[Definition[atoms.VirtualVariable | atoms.Tmp, AILCodeLocation]]:
        s: set[Definition[atoms.VirtualVariable | atoms.Tmp, AILCodeLocation]] = set()
        for vvar_id, codeloc in self.all_vvar_definitions.items():
            vvar = self.varid_to_vvar[vvar_id]
            if codeloc.addr == block_loc.addr and codeloc.block_idx == block_loc.block_idx:
                s.add(Definition(atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident), codeloc))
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
        if sites is not None:
            used: set = set()
            for vvar_id in self._vvar_ids_used_at(sites, loc):
                def_ = self._definition(sites, vvar_id)
                assert def_ is not None
                if exprs:
                    used.add((def_, self.get_vvar(vvar_id)))
                else:
                    used.add(def_)
            return used

        if exprs:
            def_with_exprs: set[tuple[Definition[atoms.VirtualVariable, AILCodeLocation], Any]] = set()
            if loc not in self.vvar_uses_by_loc:
                return def_with_exprs
            for vvar_id in self.vvar_uses_by_loc[loc]:
                vvar = self.varid_to_vvar[vvar_id]
                def_with_exprs.add(
                    (
                        Definition(
                            atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident),
                            self.all_vvar_definitions[vvar_id],
                        ),
                        vvar,
                    )
                )
            return def_with_exprs

        defs: set[Definition[atoms.VirtualVariable, AILCodeLocation]] = set()
        if loc not in self.vvar_uses_by_loc:
            return defs
        for vvar_id in self.vvar_uses_by_loc[loc]:
            vvar = self.varid_to_vvar[vvar_id]
            defs.add(
                Definition(
                    atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident),
                    self.all_vvar_definitions[vvar_id],
                )
            )
        return defs

    def get_defs_by_location(self, loc: AILCodeLocation) -> set[Definition[atoms.VirtualVariable, AILCodeLocation]]:
        """
        Retrieve all vvar definitions at a given location.

        :param loc:     The code location.
        :return:        A set of definitions that are defined at the given location.
        """
        sites = self.current_sites
        if sites is not None:
            defined: set[Definition[atoms.VirtualVariable, AILCodeLocation]] = set()
            for vvar_id in self._vvar_ids_defined_at(sites, loc):
                def_ = self._definition(sites, vvar_id)
                assert def_ is not None
                defined.add(def_)
            return defined

        vvar_ids = self.vvar_defs_by_loc.get(loc)
        if vvar_ids is None:
            return set()
        if isinstance(vvar_ids, int):
            vvar_ids = (vvar_ids,)  # type: ignore
        defs: set[Definition[atoms.VirtualVariable, AILCodeLocation]] = set()
        for vvar_id in vvar_ids:  # type: ignore
            vvar = self.varid_to_vvar[vvar_id]
            defs.add(
                Definition(
                    atoms.VirtualVariable(vvar_id, vvar.size, vvar.category, vvar.oident),
                    self.all_vvar_definitions[vvar_id],
                )
            )
        return defs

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

    # pylint:disable-next=protected-access
    assert not model._all_vvar_definitions and not model._all_vvar_uses, "populate_model() needs a new model"

    uses_defs = UsesDefs(blocks.values())
    if func_args:
        model.func_args = func_args

    # The dicts are filled from the sites when they are read
    model._vvar_dicts_filled = False  # pylint:disable=protected-access
    model._phi_dicts_filled = False  # pylint:disable=protected-access
    model._fix_undefined_vvars = fix_undefined_vvars  # pylint:disable=protected-access
    model.defer_loc_indexes()
    model.uses_defs = uses_defs
    model.current_sites = uses_defs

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
