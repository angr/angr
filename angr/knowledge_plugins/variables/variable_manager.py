# pylint:disable=protected-access
from __future__ import annotations

import json
import logging
import re
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterator
from itertools import chain, count
from typing import TYPE_CHECKING, Literal, cast, overload

import cle
import networkx
from cle.backends.elf.compilation_unit import CompilationUnit
from cle.backends.elf.variable import Variable

from angr import ailment
from angr.enums import Flavors
from angr.keyed_region import KeyedRegion
from angr.knowledge_plugins.plugin import KnowledgeBasePlugin
from angr.knowledge_plugins.types import TypesStore
from angr.protos import variables_pb2
from angr.serializable import Serializable
from angr.sim_type import (
    SimStruct,
    SimType,
    SimTypeBottom,
    SimTypeChar,
    SimTypeInt,
    SimTypeLong,
    SimTypeLongLong,
    SimTypeNum,
    SimTypeShort,
    TypeRef,
)
from angr.sim_variable import (
    SimComboRegisterVariable,
    SimConstantVariable,
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimVariable,
)
from angr.utils.ail import is_phi_assignment
from angr.utils.orderedset import OrderedSet
from angr.utils.types import relink_typerefs, replace_pointer_pts_to, unpack_pointer

from .data_symbols import DataSymbolTable
from .spilling_vardict import USE_SPILLING_DVARS, SpillingVariableInternalDict
from .variable_access import VariableAccess, VariableAccessSort

if TYPE_CHECKING:
    from angr.analyses.decompiler.stack_item import StackItem
    from angr.code_location import CodeLocation

    class SortedDict[K, T](dict[K, T]):  # pylint:disable=missing-class-docstring
        def irange(self, *args, **kwargs) -> Iterator[K]:  # pylint:disable=unused-argument, no-self-use
            ...

else:
    pass


l = logging.getLogger(name=__name__)


class VariableType:
    """
    Describes variable types.
    """

    REGISTER = 0
    MEMORY = 1


class LiveVariables:
    """
    A collection of live variables at a program point.
    """

    __slots__ = (
        "register_region",
        "stack_region",
    )

    def __init__(self, register_region, stack_region):
        self.register_region = register_region
        self.stack_region = stack_region


def _defaultdict_set():
    return defaultdict(set)


class VariableManagerInternal(Serializable):
    """
    Manage variables for a function. It is meant to be used internally by VariableManager, but it's common to be
    given a reference to one in response to a query for "the variables for a given function". Maybe a better name
    would be "VariableManagerScope".
    """

    def __init__(self, manager, func_addr=None):
        self.manager: VariableManager = manager

        self.func_addr = func_addr
        # decompiler flavor (e.g., "pseudocode" or "rust") that populated this manager. None means unknown (created
        # outside decompilation or loaded from older data); the first decompilation that uses it adopts its flavor.
        # Global managers always know their flavor: it is the key they are stored under.
        self.flavor: str | None = None

        self._variables: OrderedSet[SimVariable] = OrderedSet()  # all variables that are added to any region
        self._global_region = KeyedRegion()
        self._stack_region = KeyedRegion()
        self._register_region = KeyedRegion()
        self._live_variables = {}  # a mapping between addresses of program points and live variable collections

        self._variable_accesses: dict[SimVariable, set[VariableAccess]] = defaultdict(set)
        self._insn_to_variable: dict[int, set[tuple[SimVariable, int | None]]] = defaultdict(set)
        self._stmt_to_variable: dict[tuple[int, int] | tuple[int, int, int], set[tuple[SimVariable, int | None]]] = (
            defaultdict(set)
        )
        self._variable_to_stmt: dict[SimVariable, set[tuple[int, int] | tuple[int, int, int]]] = defaultdict(set)
        self._atom_to_variable: dict[
            tuple[int, int] | tuple[int, int, int], dict[int, set[tuple[SimVariable, int | None]]]
        ] = defaultdict(_defaultdict_set)
        self._ident_to_variable: dict[str, SimVariable] = {}
        self._vvarid_to_variable: dict[int, SimVariable] = {}
        self._variable_to_vvarids: dict[SimVariable, set[int]] = defaultdict(set)
        self._variable_counters = {
            "register": 0,
            "stack": 0,
            "argument": 0,
            "phi": 0,
            "global": 0,
            "constant": 0,
        }

        self._unified_variables: set[SimVariable] = set()
        self._variables_to_unified_variables: dict[SimVariable, SimVariable] = {}

        self._phi_variables: dict[SimVariable, set[SimVariable]] = {}
        self._variables_to_phivars = defaultdict(set)
        self._phi_variables_by_block = defaultdict(set)

        self.types = TypesStore(self.manager.kb)
        self.variable_to_types: dict[SimVariable, SimType] = {}
        self.variables_with_manual_types = set()

        # dimension expressions for variable-length arrays (VLAs). Maps a (unified) variable typed as a
        # length-less SimTypeArray to the ailment expression giving its runtime length, e.g. ``e->bs``.
        self.array_length_exprs: dict[SimVariable, ailment.Expression] = {}

        # optimization
        self._variables_without_writes = set()

        self.ret_val_size = None

        # The data-object symbol tables from which global variables were created. Clear it after removing a global
        # variable, because a symbol may no longer have a global variable.
        self._data_symbol_tables: dict[bool, DataSymbolTable] = {}

        # The layouts of local structs when they were stored in `self.types`. A struct with another layout was edited.
        self._stored_struct_layouts: dict[str, tuple] = {}

    #
    # Serialization
    #

    def __setstate__(self, state):
        self.flavor = None
        self._data_symbol_tables = {}
        self._stored_struct_layouts = {}
        self.__dict__.update(state)

    def __getstate__(self):
        attributes = [
            "func_addr",
            "flavor",
            "_variables",
            "_global_region",
            "_stack_region",
            "_register_region",
            "_live_variables",
            "_variable_accesses",
            "_insn_to_variable",
            "_stmt_to_variable",
            "_variable_to_stmt",
            "_atom_to_variable",
            "_ident_to_variable",
            "_vvarid_to_variable",
            "_variable_to_vvarids",
            "_variable_counters",
            "_unified_variables",
            "_variables_to_unified_variables",
            "_phi_variables",
            "_variables_to_phivars",
            "_phi_variables_by_block",
            "types",
            "variable_to_types",
            "variables_with_manual_types",
            "_variables_without_writes",
            "ret_val_size",
        ]
        d = {k: getattr(self, k) for k in attributes}
        d["manager"] = None
        d["types"].set_kb(None)
        return d

    def copy(self, manager: VariableManager) -> VariableManagerInternal:
        """
        Clone this manager for ``manager``. Every :class:`SimVariable` is copied, so renaming or retyping a variable in
        one manager does not affect the other; types, variable accesses' code locations and AIL expressions are
        shared.
        """
        copies: dict[SimVariable, SimVariable] = {}

        def var(v: SimVariable) -> SimVariable:
            c = copies.get(v)
            if c is None:
                c = copies[v] = v.copy()
            return c

        def var_offset(t: tuple[SimVariable, int | None]) -> tuple[SimVariable, int | None]:
            return (var(t[0]), t[1])

        def access(a: VariableAccess) -> VariableAccess:
            return VariableAccess(var(a.variable), a.access_type, a.location, a.offset, atom_hash=a.atom_hash)

        new = VariableManagerInternal(manager, func_addr=self.func_addr)
        new.flavor = self.flavor
        new._variables = OrderedSet(var(v) for v in self._variables)
        new._global_region = self._global_region.copy(var)
        new._stack_region = self._stack_region.copy(var)
        new._register_region = self._register_region.copy(var)
        new._live_variables = {k: {var(v) for v in vs} for k, vs in self._live_variables.items()}
        new._variable_accesses = defaultdict(
            set, {var(v): {access(a) for a in accs} for v, accs in self._variable_accesses.items()}
        )
        new._insn_to_variable = defaultdict(
            set, {k: {var_offset(t) for t in ts} for k, ts in self._insn_to_variable.items()}
        )
        new._stmt_to_variable = defaultdict(
            set, {k: {var_offset(t) for t in ts} for k, ts in self._stmt_to_variable.items()}
        )
        new._variable_to_stmt = defaultdict(set, {var(v): set(locs) for v, locs in self._variable_to_stmt.items()})
        new._atom_to_variable = defaultdict(
            _defaultdict_set,
            {
                k: defaultdict(set, {h: {var_offset(t) for t in ts} for h, ts in by_hash.items()})
                for k, by_hash in self._atom_to_variable.items()
            },
        )
        new._ident_to_variable = {k: var(v) for k, v in self._ident_to_variable.items()}
        new._vvarid_to_variable = {k: var(v) for k, v in self._vvarid_to_variable.items()}
        new._variable_to_vvarids = defaultdict(set, {var(v): set(ids) for v, ids in self._variable_to_vvarids.items()})
        new._variable_counters = dict(self._variable_counters)
        new._unified_variables = {var(v) for v in self._unified_variables}
        new._variables_to_unified_variables = {var(v): var(u) for v, u in self._variables_to_unified_variables.items()}
        new._phi_variables = {var(v): {var(p) for p in ps} for v, ps in self._phi_variables.items()}
        new._variables_to_phivars = defaultdict(
            set, {var(v): {var(p) for p in ps} for v, ps in self._variables_to_phivars.items()}
        )
        new._phi_variables_by_block = defaultdict(
            set, {k: {var(v) for v in vs} for k, vs in self._phi_variables_by_block.items()}
        )
        new.types = self.types.copy(manager.kb)
        new._stored_struct_layouts = dict(self._stored_struct_layouts)
        new.variable_to_types = {var(v): t for v, t in self.variable_to_types.items()}
        new.variables_with_manual_types = {var(v) for v in self.variables_with_manual_types}
        new.array_length_exprs = {var(v): e for v, e in self.array_length_exprs.items()}
        new._variables_without_writes = {var(v) for v in self._variables_without_writes}
        new.ret_val_size = self.ret_val_size
        return new

    def set_manager(self, manager: VariableManager):
        self.manager = manager
        self.types.set_kb(manager.kb)

    @classmethod
    def _get_cmsg(cls):
        return (
            variables_pb2.VariableManagerInternal()  # type: ignore[reportAttributeAccessIssue]  # pylint:disable=no-member
        )

    def serialize_to_cmessage(self):
        # pylint:disable=no-member,unused-variable
        cmsg = self._get_cmsg()

        # variables
        register_variables = []
        combo_register_variables = []
        stack_variables = []
        memory_variables = []
        const_variables = []

        for variable in self._variables:
            vc = variable.serialize_to_cmessage()
            if isinstance(variable, SimRegisterVariable):
                register_variables.append(vc)
            elif isinstance(variable, SimComboRegisterVariable):
                combo_register_variables.append(vc)
            elif isinstance(variable, SimStackVariable):
                stack_variables.append(vc)
            elif isinstance(variable, SimMemoryVariable):
                memory_variables.append(vc)
            elif isinstance(variable, SimConstantVariable):
                const_variables.append(vc)
            else:
                raise NotImplementedError(f"Unsupported variable type {type(variable)}")
        for variable in self._phi_variables:
            vc = variable.serialize_to_cmessage()
            vc.base.is_phi = True
            if isinstance(variable, SimRegisterVariable):
                register_variables.append(vc)
            elif isinstance(variable, SimComboRegisterVariable):
                combo_register_variables.append(vc)
            elif isinstance(variable, SimStackVariable):
                stack_variables.append(vc)
            elif isinstance(variable, SimMemoryVariable):
                memory_variables.append(vc)
            else:
                raise NotImplementedError(f"Unsupported phi variable type {type(variable)}")

        cmsg.regvars.extend(register_variables)
        cmsg.comboregvars.extend(combo_register_variables)
        cmsg.stackvars.extend(stack_variables)
        cmsg.memvars.extend(memory_variables)
        cmsg.constvars.extend(const_variables)

        # accesses
        accesses = []
        for variable_accesses in self._variable_accesses.values():
            for variable_access in variable_accesses:
                accesses.append(variable_access.serialize_to_cmessage())
        cmsg.accesses.extend(accesses)

        # unified variables
        unified_register_variables = []
        unified_combo_register_variables = []
        unified_stack_variables = []
        unified_memory_variables = []

        unified_variable_idents: set[str] = set()
        for variable in self._unified_variables:
            assert isinstance(variable.ident, str)
            unified_variable_idents.add(variable.ident)
            if isinstance(variable, SimRegisterVariable):
                unified_register_variables.append(variable.serialize_to_cmessage())
            elif isinstance(variable, SimComboRegisterVariable):
                unified_combo_register_variables.append(variable.serialize_to_cmessage())
            elif isinstance(variable, SimStackVariable):
                unified_stack_variables.append(variable.serialize_to_cmessage())
            elif isinstance(variable, SimMemoryVariable):
                unified_memory_variables.append(variable.serialize_to_cmessage())
            else:
                raise NotImplementedError(f"Unsupported unified variable type {type(variable)}")

        cmsg.unified_regvars.extend(unified_register_variables)
        cmsg.unified_comboregvars.extend(unified_combo_register_variables)
        cmsg.unified_stackvars.extend(unified_stack_variables)
        cmsg.unified_memvars.extend(unified_memory_variables)

        relations = []
        for variable, unified in self._variables_to_unified_variables.items():
            if unified.ident not in unified_variable_idents:
                l.error(
                    "The unified variable %s is missing from the unified variables of function %#x. Please "
                    "report it on GitHub.",
                    unified.ident,
                    self.func_addr,
                )
                continue
            relation = variables_pb2.Var2Unified()  # type: ignore[reportAttributeAccessIssue]
            relation.var_ident = variable.ident
            relation.unified_var_ident = unified.ident
            relations.append(relation)
        cmsg.var2unified.extend(relations)

        # phi vars
        phi_relations = []
        for phi, vars_ in self._phi_variables.items():
            for var in vars_:
                if var not in self._variables and var not in self._phi_variables:
                    l.error("Ignore variable %s because it is not in the registered list.", var.ident)
                    continue
                relation = variables_pb2.Phi2Var()  # type: ignore[reportAttributeAccessIssue]
                relation.phi_ident = phi.ident
                relation.var_ident = var.ident
                phi_relations.append(relation)
        cmsg.phi2var.extend(phi_relations)

        # Types: variable_to_types (SimVariable ident -> SimType), with the manual-type flag. SimType JSON strings
        # are interned into a shared type pool since many variables share the same type.
        type_pool: list[str] = []
        type_ref_by_json: dict[str, int] = {}
        type_entries = []
        for var, var_type in self.variable_to_types.items():
            if var.ident is None:
                continue
            type_json = json.dumps(var_type.to_json())
            ref = type_ref_by_json.get(type_json)
            if ref is None:
                type_pool.append(type_json)
                ref = len(type_pool)  # index+1
                type_ref_by_json[type_json] = ref
            entry = variables_pb2.VariableType()  # type: ignore[reportAttributeAccessIssue]
            entry.ident = var.ident
            entry.type_ref = ref
            entry.manual = var in self.variables_with_manual_types
            type_entries.append(entry)
        cmsg.types.extend(type_entries)

        # Named local types (self.types): the TypeRef targets, interned into the same pool
        local_type_entries = []
        for name in self.types.iter_own_keys():
            type_json = json.dumps(self.types.get_own(name).type.to_json())
            ref = type_ref_by_json.get(type_json)
            if ref is None:
                type_pool.append(type_json)
                ref = len(type_pool)
                type_ref_by_json[type_json] = ref
            entry = variables_pb2.LocalType()  # type: ignore[reportAttributeAccessIssue]
            entry.name = name
            entry.type_ref = ref
            local_type_entries.append(entry)
        cmsg.local_types.extend(local_type_entries)
        cmsg.type_pool.extend(type_pool)
        if self.flavor is not None:
            cmsg.flavor = self.flavor

        # TODO: vvarid_to_varialbes & variable_to_vvarids

        return cmsg

    @classmethod
    def parse_from_cmessage(cls, cmsg, variable_manager=None, func_addr=None, **kwargs) -> VariableManagerInternal:  # pylint:disable=arguments-differ
        model = VariableManagerInternal(variable_manager, func_addr=func_addr)
        model.flavor = cmsg.flavor if cmsg.HasField("flavor") else None

        variable_by_ident = {}

        # variables
        all_vars: list[tuple[bool, SimVariable]] = []

        for regvar_pb2 in cmsg.regvars:
            all_vars.append(
                (
                    regvar_pb2.base.is_phi,  # type: ignore[reportAttributeAccessIssue]
                    SimRegisterVariable.parse_from_cmessage(regvar_pb2),
                )
            )
        for comboregvar_pb2 in cmsg.comboregvars:
            all_vars.append(
                (
                    comboregvar_pb2.base.is_phi,  # type: ignore[reportAttributeAccessIssue]
                    SimComboRegisterVariable.parse_from_cmessage(comboregvar_pb2),
                )
            )
        for stackvar_pb2 in cmsg.stackvars:
            all_vars.append(
                (
                    stackvar_pb2.base.is_phi,  # type: ignore[reportAttributeAccessIssue]
                    SimStackVariable.parse_from_cmessage(stackvar_pb2),
                )
            )
        for memvar_pb2 in cmsg.memvars:
            all_vars.append(
                (
                    memvar_pb2.base.is_phi,  # type: ignore[reportAttributeAccessIssue]
                    SimMemoryVariable.parse_from_cmessage(memvar_pb2),
                )
            )
        for constvar_pb2 in cmsg.constvars:
            all_vars.append(
                (
                    False,
                    SimConstantVariable.parse_from_cmessage(constvar_pb2),
                )
            )
        for is_phi, var in all_vars:
            # a variable that is both a regular variable and a phi variable is stored twice; keep one object for it,
            # as in memory, so that every table refers to the same variable
            existing = variable_by_ident.get(var.ident) if var.ident is not None else None
            if existing is not None and existing == var:
                var = existing
            variable_by_ident[var.ident] = var
            if is_phi:
                model._phi_variables[var] = set()
            else:
                model._variables.add(var)
                model._ident_to_variable[var.ident] = var

        # variable accesses
        for varaccess_pb2 in cmsg.accesses:
            variable_access = VariableAccess.parse_from_cmessage(varaccess_pb2, variable_by_ident=variable_by_ident)
            variable = variable_access.variable
            offset = variable_access.offset
            assert variable is not None
            tpl = (variable, offset)

            model._variable_accesses[variable_access.variable].add(variable_access)
            assert variable_access.location.ins_addr is not None
            model._insn_to_variable[variable_access.location.ins_addr].add(tpl)
            assert variable_access.location.block_addr is not None
            assert variable_access.location.stmt_idx is not None
            loc = (
                (variable_access.location.block_addr, variable_access.location.stmt_idx)
                if variable_access.location.block_idx is None
                else (
                    variable_access.location.block_addr,
                    variable_access.location.block_idx,
                    variable_access.location.stmt_idx,
                )
            )
            model._stmt_to_variable[loc].add(tpl)
            model._variable_to_stmt[variable].add(loc)
            if variable_access.atom_hash is not None:
                model._atom_to_variable[loc][variable_access.atom_hash].add(tpl)

        # unified variables
        unified_variable_by_ident = {}
        for regvar_pb2 in cmsg.unified_regvars:
            regvar = SimRegisterVariable.parse_from_cmessage(regvar_pb2)
            unified_variable_by_ident[regvar.ident] = regvar
            model._unified_variables.add(regvar)
        for comboregvar_pb2 in cmsg.unified_comboregvars:
            comboregvar = SimComboRegisterVariable.parse_from_cmessage(comboregvar_pb2)
            unified_variable_by_ident[comboregvar.ident] = comboregvar
            model._unified_variables.add(comboregvar)
        for stackvar_pb2 in cmsg.unified_stackvars:
            stackvar = SimStackVariable.parse_from_cmessage(stackvar_pb2)
            unified_variable_by_ident[stackvar.ident] = stackvar
            model._unified_variables.add(stackvar)
        for memvar_pb2 in cmsg.unified_memvars:
            memvar = SimMemoryVariable.parse_from_cmessage(memvar_pb2)
            unified_variable_by_ident[memvar.ident] = memvar
            model._unified_variables.add(memvar)

        for var2unified in cmsg.var2unified:
            variable = variable_by_ident[var2unified.var_ident]
            unified = unified_variable_by_ident.get(var2unified.unified_var_ident)
            if unified is None:
                l.warning(
                    "Unified variable %s is not found in unified_variable_by_ident.", var2unified.unified_var_ident
                )
                # as a stop gap, we make the variable unify to itself
                model._variables_to_unified_variables[variable] = variable
                continue
            model._variables_to_unified_variables[variable] = unified

        for phi2var in cmsg.phi2var:
            phi = variable_by_ident.get(phi2var.phi_ident)
            if phi is None:
                l.warning("Phi variable %s is not found in variable_by_ident.", phi2var.phi_ident)
                continue
            var = variable_by_ident.get(phi2var.var_ident)
            if var is None:
                l.warning("Variable %s is not found in variable_by_ident.", phi2var.var_ident)
                continue
            model._phi_variables[phi].add(var)
            model._variables_to_phivars[var].add(phi)

        # Types: variable_to_types (keyed by both regular and unified variables) + variables_with_manual_types.
        # Each pooled type JSON is parsed once and shared across the variables that reference it.
        arch = model.manager.kb.project.arch if model.manager is not None else None
        type_by_ref: dict[int, SimType] = {}
        for ref, type_json in enumerate(cmsg.type_pool, start=1):
            var_type = SimType.from_json(json.loads(type_json))
            type_by_ref[ref] = var_type.with_arch(arch) if arch is not None else var_type

        # Named local types come back as fresh TypeRefs owned by model.types; TypeRefs of the same name inside the
        # decoded types are relinked to them so that the store stays the single owner of each named type.
        typerefs: dict[str, TypeRef] = {}
        if model.manager is not None:
            for local_type_pb2 in cmsg.local_types:
                ty = type_by_ref.get(local_type_pb2.type_ref)
                if ty is None:
                    continue
                if isinstance(ty, TypeRef):
                    ty = ty.type
                typerefs[local_type_pb2.name] = TypeRef(local_type_pb2.name, ty)
            for name, typeref in typerefs.items():
                relink_typerefs(typeref.type, typerefs)
                model.types[name] = typeref
            for ref, ty in type_by_ref.items():
                type_by_ref[ref] = relink_typerefs(ty, typerefs)

        for type_pb2 in cmsg.types:
            var = variable_by_ident.get(type_pb2.ident) or unified_variable_by_ident.get(type_pb2.ident)
            var_type = type_by_ref.get(type_pb2.type_ref)
            if var is None or var_type is None:
                continue
            model.variable_to_types[var] = var_type
            if type_pb2.manual:
                model.variables_with_manual_types.add(var)

        for var in model._variables:
            if isinstance(var, SimStackVariable):
                region = model._stack_region
                offset = var.offset
            elif isinstance(var, SimRegisterVariable):
                region = model._register_region
                offset = var.reg
            elif isinstance(var, SimMemoryVariable):
                region = model._global_region
                offset = var.addr
            elif isinstance(var, (SimConstantVariable, SimComboRegisterVariable)):
                # combo-register variables are never keyed into a region
                continue
            else:
                raise TypeError(f"Unsupported sort {type(var)} in parse_from_cmessage().")

            region.add_variable(offset, var)

        model._variables_without_writes = set(model.get_variables_without_writes())

        # restore the ident counters so that new variables never reuse the ident of a loaded one
        prefix_to_sort = {"r": "register", "s": "stack", "arg": "argument", "g": "global", "c": "constant", "m": "phi"}
        for var in chain(model._variables, model._phi_variables, model._unified_variables):
            if var.ident is None:
                continue
            m = re.fullmatch(r"i([a-z]+)_(\d+)", var.ident)
            if m is None or m.group(1) not in prefix_to_sort:
                continue
            sort = prefix_to_sort[m.group(1)]
            model._variable_counters[sort] = max(model._variable_counters[sort], int(m.group(2)) + 1)

        return model

    #
    # Public methods
    #

    def next_variable_ident(self, sort):
        if sort not in self._variable_counters:
            raise ValueError(f"Unsupported variable sort {sort}")

        if sort == "register":
            prefix = "r"
        elif sort == "stack":
            prefix = "s"
        elif sort == "argument":
            prefix = "arg"
        elif sort == "global":
            prefix = "g"
        elif sort == "constant":
            prefix = "c"
        else:
            prefix = "m"

        ident = self._variable_counters[sort]
        self._variable_counters[sort] = ident + 1
        return f"i{prefix}_{ident}"

    def add_variable(self, sort, start, variable: SimVariable):
        if sort == "stack":
            region = self._stack_region
        elif sort == "register":
            region = self._register_region
        elif sort == "global":
            region = self._global_region
        elif sort == "constant":
            region = None
        else:
            raise ValueError(f"Unsupported sort {sort} in add_variable().")

        if variable.ident is not None:
            self._supersede_variable(variable)
            self._ident_to_variable[variable.ident] = variable

        if region is not None:
            region.add_variable(start, variable)
        self._variables.add(variable)
        self._variables_without_writes.add(variable)

    def _supersede_variable(self, variable: SimVariable) -> None:
        """
        Remove the existing variable with the same identifier as `variable` from the variable manager, and transfer its
        name to `variable`.
        """

        assert variable.ident is not None
        existing = self._ident_to_variable.get(variable.ident)
        if existing is None or existing is variable:
            return
        if existing.name is not None and not variable.renamed:
            variable.name = existing.name
            variable.renamed = existing.renamed
            variable.auto_renamed = existing.auto_renamed
        if existing == variable:
            return

        self._variables.discard(existing)
        self._variables_without_writes.discard(existing)
        if isinstance(existing, SimStackVariable):
            self._stack_region.remove_variable(existing.offset, existing)
        elif isinstance(existing, SimRegisterVariable):
            self._register_region.remove_variable(existing.reg, existing)
        elif isinstance(existing, SimComboRegisterVariable):
            self._register_region.remove_variable(existing.reg_offsets[0], existing)
        elif isinstance(existing, SimMemoryVariable):
            self._global_region.remove_variable(existing.addr, existing)
            self._data_symbol_tables.clear()

        # drop it from the phi bookkeeping: a variable defined by a phi statement is also a phi variable, and a stale
        # one left here would be unified again next to its replacement
        if self._phi_variables.pop(existing, None) is not None:
            for phis in self._phi_variables_by_block.values():
                phis.discard(existing)
        for phi in self._variables_to_phivars.pop(existing, ()):
            if phi in self._phi_variables:
                self._phi_variables[phi].discard(existing)

        # re-key the stale unified variable to the new variable so that set_unified_variable() carries its name over
        old_unified = self._variables_to_unified_variables.pop(existing, None)
        if old_unified is not None:
            if all(u is not old_unified for u in self._variables_to_unified_variables.values()):
                self._unified_variables.discard(old_unified)
            self._variables_to_unified_variables[variable] = old_unified

    def set_variable(self, sort, start, variable: SimVariable):
        if sort == "stack":
            region = self._stack_region
        elif sort == "register":
            region = self._register_region
        elif sort == "global":
            region = self._global_region
        else:
            raise ValueError(f"Unsupported sort {sort} in set_variable().")
        # find if there is already an existing variable with the same identifier
        if variable.ident in self._ident_to_variable:
            existing_var = self._ident_to_variable[variable.ident]
            if existing_var.name is not None and not variable.renamed:
                variable.name = existing_var.name
                variable.renamed = existing_var.renamed
                variable.auto_renamed = existing_var.auto_renamed
        region.set_variable(start, variable)
        self._variables.add(variable)
        self._variables_without_writes.add(variable)

    def add_data_symbol_variables(self, table: DataSymbolTable, sized_only: bool = False) -> None:
        """
        Create a global variable for each data-object symbol whose address is not covered by any global variable. We
        do not recreate a global variable that already exists, because we would lose the types that earlier
        decompilations inferred for the global variable.

        :param table:      The data-object symbols of the main object.
        :param sized_only: True to skip symbols without sizes. False to create one-byte variables for them.
        """
        if self._data_symbol_tables.get(sized_only) is table:
            return
        for addr, size, name in table.symbols:
            if not size and sized_only:
                continue
            if self.get_global_variables(addr):
                continue
            variable = SimMemoryVariable(addr, size or 1, name=name, ident=self.next_variable_ident("global"))
            variable.renamed = True
            self.set_variable("global", addr, variable)
        self._data_symbol_tables[sized_only] = table

    def write_to(self, variable, offset, location, overwrite=False, atom=None):
        self._record_variable_access(
            VariableAccessSort.WRITE, variable, offset, location, overwrite=overwrite, atom=atom
        )

    def read_from(self, variable, offset, location, overwrite=False, atom=None):
        self._record_variable_access(
            VariableAccessSort.READ, variable, offset, location, overwrite=overwrite, atom=atom
        )

    def reference_at(self, variable, offset, location, overwrite=False, atom=None):
        self._record_variable_access(
            VariableAccessSort.REFERENCE, variable, offset, location, overwrite=overwrite, atom=atom
        )

    def _record_variable_access(
        self,
        sort: int,
        variable,
        offset,
        location: CodeLocation,
        overwrite=False,
        atom: ailment.expression.Atom | None = None,
    ):
        atom_hash = (hash(atom) & 0xFFFF_FFFF) if atom is not None else None
        vvar_id = atom.varid if isinstance(atom, ailment.Expr.VirtualVariable) else None
        self.record_variable_access_by_hash(sort, variable, offset, location, atom_hash, vvar_id, overwrite=overwrite)

    def record_variable_access_by_hash(
        self,
        sort: int,
        variable,
        offset,
        location: CodeLocation,
        atom_hash: int | None,
        vvar_id: int | None,
        overwrite=False,
    ):
        """
        Record an access to a variable.

        :param atom_hash:   The lower 32 bits of the hash of the atom that accesses the variable.
        :param vvar_id:     The ID of the atom if the atom is a virtual variable.
        """
        if overwrite:
            self._variable_accesses[variable] = {VariableAccess(variable, sort, location, offset, atom_hash=atom_hash)}
        else:
            self._variable_accesses[variable].add(VariableAccess(variable, sort, location, offset, atom_hash=atom_hash))
        self.record_variable_by_hash(location, variable, offset, atom_hash, vvar_id, overwrite=overwrite)
        if sort == VariableAccessSort.WRITE and variable in self._variables_without_writes:
            self._variables_without_writes.discard(variable)

    def record_variable(
        self,
        location: CodeLocation,
        variable,
        offset: int | None,
        overwrite=False,
        atom: ailment.expression.Atom | None = None,
    ):
        atom_hash = (hash(atom) & 0xFFFF_FFFF) if atom is not None else None
        vvar_id = atom.varid if isinstance(atom, ailment.Expr.VirtualVariable) else None
        self.record_variable_by_hash(location, variable, offset, atom_hash, vvar_id, overwrite=overwrite)

    def record_variable_by_hash(
        self,
        location: CodeLocation,
        variable,
        offset: int | None,
        atom_hash: int | None,
        vvar_id: int | None,
        overwrite=False,
    ):
        """
        Record a variable at a location.

        :param atom_hash:   The lower 32 bits of the hash of the atom that the variable is recorded for.
        :param vvar_id:     The ID of the atom if the atom is a virtual variable.
        """
        existing = self._ident_to_variable.get(variable.ident)
        if existing is None or existing != variable:
            if existing is not None:
                self._supersede_variable(variable)
            self._ident_to_variable[variable.ident] = variable
            self._variables.add(variable)
        var_and_offset = variable, offset
        key = (
            (
                (location.block_addr, location.stmt_idx)
                if location.block_idx is None
                else (location.block_addr, location.block_idx, location.stmt_idx)
            )
            if location.block_addr is not None and location.stmt_idx is not None
            else None
        )

        if overwrite:
            if location.ins_addr is not None:
                self._insn_to_variable[location.ins_addr] = {var_and_offset}
            if key is not None:
                self._stmt_to_variable[key] = {var_and_offset}
                self._variable_to_stmt[variable].add(key)
                if atom_hash is not None:
                    self._atom_to_variable[key][atom_hash] = {var_and_offset}
            if vvar_id is not None:
                self._vvarid_to_variable[vvar_id] = variable
                self._variable_to_vvarids[variable] = {vvar_id}
        else:
            if location.ins_addr is not None:
                self._insn_to_variable[location.ins_addr].add(var_and_offset)
            if key is not None:
                self._stmt_to_variable[key].add(var_and_offset)
                self._variable_to_stmt[variable].add(key)
                if atom_hash is not None:
                    self._atom_to_variable[key][atom_hash].add(var_and_offset)
            if vvar_id is not None:
                self._vvarid_to_variable[vvar_id] = variable
                self._variable_to_vvarids[variable].add(vvar_id)

    def remove_variable_by_atom(self, location: CodeLocation, variable: SimVariable, atom):
        atom_hash = (hash(atom) & 0xFFFF_FFFF) if atom is not None else None
        self.remove_variable_by_atom_hash(location, variable, atom_hash)

    def remove_variable_by_atom_hash(self, location: CodeLocation, variable: SimVariable, atom_hash: int | None):
        assert location.block_addr is not None and location.stmt_idx is not None
        key = (
            (location.block_addr, location.stmt_idx)
            if location.block_idx is None
            else (location.block_addr, location.block_idx, location.stmt_idx)
        )
        if key in self._stmt_to_variable:
            for var_and_offset in list(self._stmt_to_variable[key]):
                if var_and_offset[0] == variable:
                    self._stmt_to_variable[key].remove(var_and_offset)
            if not self._stmt_to_variable[key]:
                del self._stmt_to_variable[key]

        if key in self._atom_to_variable and atom_hash is not None and atom_hash in self._atom_to_variable[key]:
            for var_and_offset in list(self._atom_to_variable[key][atom_hash]):
                if var_and_offset[0] == variable:
                    self._atom_to_variable[key][atom_hash].discard(var_and_offset)
            if not self._atom_to_variable[key][atom_hash]:
                del self._atom_to_variable[key][atom_hash]
            if not self._atom_to_variable[key]:
                del self._atom_to_variable[key]

    def rebind_variable_records(self, old: SimVariable, new: SimVariable) -> None:
        """
        Re-point every instruction, statement and atom record of `old` to `new`.
        """
        for key in self._variable_to_stmt.pop(old, set()):
            self._stmt_to_variable[key] = {(new if v is old else v, off) for v, off in self._stmt_to_variable[key]}
            self._variable_to_stmt[new].add(key)
            if key in self._atom_to_variable:
                for atom_hash, entries in self._atom_to_variable[key].items():
                    self._atom_to_variable[key][atom_hash] = {(new if v is old else v, off) for v, off in entries}
        for ins_addr, entries in self._insn_to_variable.items():
            if any(v is old for v, _ in entries):
                self._insn_to_variable[ins_addr] = {(new if v is old else v, off) for v, off in entries}
        for vvar_id in self._variable_to_vvarids.pop(old, set()):
            self._vvarid_to_variable[vvar_id] = new
            self._variable_to_vvarids[new].add(vvar_id)

    def make_phi_node(self, block_addr, *variables):
        """
        Create a phi variable for variables at block `block_addr`.

        :param int block_addr:  The address of the current block.
        :param variables:       Variables that the phi variable represents.
        :return:                The created phi variable.
        """

        existing_phis = set()
        non_phis = set()
        for var in variables:
            if self.is_phi_variable(var):
                existing_phis.add(var)
            else:
                non_phis.add(var)
            if var in self._variables_to_phivars:
                for phivar in self._variables_to_phivars[var]:
                    existing_phis.add(phivar)

        if len(existing_phis) >= 1:
            # iterate through existing phi variables to see if any of it is already used as the phi variable for this
            # block. if so, we reuse it to avoid redundant variable allocations
            for phi in existing_phis:
                if block_addr in self._phi_variables_by_block and phi in self._phi_variables_by_block[block_addr]:
                    if not non_phis.issubset(self.get_phi_subvariables(phi)):
                        # Update the variables that this phi variable represents
                        self._phi_variables[phi] |= non_phis
                    return phi

        # allocate a new phi variable
        repre = min(variables, key=lambda val: val.key)
        repre_type = type(repre)
        repre_size = max(var.size for var in variables)
        if repre_type is SimRegisterVariable:
            ident_sort = "register"
            a = SimRegisterVariable(repre.reg, repre_size, ident=self.next_variable_ident(ident_sort))
        elif repre_type is SimMemoryVariable:
            ident_sort = "global"
            a = SimMemoryVariable(repre.addr, repre_size, ident=self.next_variable_ident(ident_sort))
        elif repre_type is SimStackVariable:
            ident_sort = "stack"
            a = SimStackVariable(repre.offset, repre_size, ident=self.next_variable_ident(ident_sort))
        else:
            raise TypeError(f'make_phi_node(): Unsupported variable type "{type(repre)}".')

        # Keep a record of all phi variables
        self._phi_variables[a] = set(variables)
        self._phi_variables_by_block[block_addr].add(a)
        for var in variables:
            self._variables_to_phivars[var].add(a)

        return a

    def set_live_variables(self, addr, register_region, stack_region):
        lv = LiveVariables(register_region, stack_region)
        self._live_variables[addr] = lv

    def find_variables_by_insn(self, ins_addr, sort):
        if ins_addr not in self._insn_to_variable:
            return None

        if sort in (VariableType.MEMORY, "memory"):
            vars_and_offset = [
                (var, offset)
                for var, offset in self._insn_to_variable[ins_addr]
                if isinstance(var, (SimStackVariable, SimMemoryVariable))
            ]
        elif sort in (VariableType.REGISTER, "register"):
            vars_and_offset = [
                (var, offset)
                for var, offset in self._insn_to_variable[ins_addr]
                if isinstance(var, SimRegisterVariable)
            ]
        else:
            l.error('find_variable_by_insn(): Unsupported variable sort "%s".', sort)
            return []

        return vars_and_offset

    def is_variable_used_at(self, variable: SimVariable, loc: tuple[int, int]) -> bool:
        return loc in self._variable_to_stmt[variable]

    def find_variable_by_stmt(self, block_addr, stmt_idx, sort, block_idx: int | None = None):
        variables = sorted(
            self.find_variables_by_stmt(block_addr, stmt_idx, sort, block_idx=block_idx),
            key=lambda var: (var[1], var[0].key),
        )
        if variables:
            return variables[0]
        return None

    def find_variables_by_stmt(
        self, block_addr: int, stmt_idx: int, sort: str, block_idx: int | None = None
    ) -> list[tuple[SimVariable, int | None]]:
        key = (block_addr, stmt_idx) if block_idx is None else (block_addr, block_idx, stmt_idx)

        if key not in self._stmt_to_variable:
            return []

        variables = self._stmt_to_variable[key]
        if not variables:
            return []

        var_and_offsets: list[tuple[SimVariable, int | None]]
        if sort == "memory":
            var_and_offsets = [
                (var, offset)
                for var, offset in self._stmt_to_variable[key]
                if isinstance(var, (SimStackVariable, SimMemoryVariable))
            ]
        elif sort == "register":
            var_and_offsets = [
                (var, offset) for var, offset in self._stmt_to_variable[key] if isinstance(var, SimRegisterVariable)
            ]
        elif sort == "constant":
            var_and_offsets = [
                (var, offset) for var, offset in self._stmt_to_variable[key] if isinstance(var, SimConstantVariable)
            ]
        else:
            l.error('find_variables_by_stmt(): Unsupported variable sort "%s".', sort)
            return []

        return var_and_offsets

    def find_variable_by_atom(self, block_addr, stmt_idx, atom, block_idx: int | None = None):
        variables = sorted(
            self.find_variables_by_atom(block_addr, stmt_idx, atom, block_idx=block_idx),
            key=lambda val: (val[1], val[0].key),
        )
        if variables:
            return variables[0]
        return None

    def variable_by_vvar_id(self, varid: int) -> SimVariable | None:
        """The variable that was assigned to the virtual variable with the given id, if any."""
        return self._vvarid_to_variable.get(varid)

    def find_variables_by_atom(
        self, block_addr, stmt_idx, atom: ailment.expression.Expression, block_idx: int | None = None
    ) -> set[tuple[SimVariable, int | None]]:
        key = (block_addr, stmt_idx) if block_idx is None else (block_addr, block_idx, stmt_idx)

        if key not in self._atom_to_variable:
            return set()

        atom_hash = hash(atom) & 0xFFFF_FFFF
        if atom_hash not in self._atom_to_variable[key]:
            return set()

        return self._atom_to_variable[key][atom_hash]

    def find_variables_by_stack_offset(self, offset: int) -> set[SimVariable]:
        return self._stack_region.get_variables_by_offset(offset)

    def find_variables_by_register(self, reg: str | int) -> set[SimVariable]:
        if type(reg) is str:
            reg_ = self.manager.kb.project.arch.registers.get(reg)
            if reg_ is None:
                raise KeyError(reg)
            reg = reg_[0]
        return self._register_region.get_variables_by_offset(reg)

    def get_variable_accesses(self, variable: SimVariable, same_name: bool = False) -> list[VariableAccess]:
        if not same_name:
            if variable in self._variable_accesses:
                return list(self._variable_accesses[variable])

            return []

        # find all variables with the same variable name

        vars_list = []

        for var in self._variable_accesses:
            if variable.name == var.name:
                vars_list.append(var)

        accesses: list[VariableAccess] = []
        for var in vars_list:
            accesses.extend(self.get_variable_accesses(var))

        return accesses

    @overload
    def get_variables(self, sort: Literal["stack"], collapse_same_ident: bool = False) -> list[SimStackVariable]: ...
    @overload
    def get_variables(self, sort: Literal["reg"], collapse_same_ident: bool = False) -> list[SimRegisterVariable]: ...
    @overload
    def get_variables(self, sort: None = None, collapse_same_ident: bool = False) -> list[SimRegisterVariable]: ...

    def get_variables(self, sort=None, collapse_same_ident=False):
        """
        Get a list of variables.

        :param sort:                Sort of the variable to get.
        :param collapse_same_ident: Whether variables of the same identifier should be collapsed or not.
        :return:                    A list of variables.
        """

        variables = []

        if collapse_same_ident:
            raise NotImplementedError

        for var in self._variables:
            if sort == "stack" and not isinstance(var, SimStackVariable):
                continue
            if sort == "reg" and not isinstance(var, SimRegisterVariable):
                continue
            variables.append(var)

        return variables

    def has_variable(self, variable: SimVariable) -> bool:
        """
        Whether a variable belongs to this manager.
        """
        return variable in self._variables

    @overload
    def get_unified_variables(self, sort: Literal["stack"]) -> list[SimStackVariable]: ...
    @overload
    def get_unified_variables(self, sort: Literal["reg"]) -> list[SimRegisterVariable]: ...
    @overload
    def get_unified_variables(self, sort: None) -> list[SimRegisterVariable]: ...

    def get_unified_variables(self, sort=None):
        """
        Get a list of unified variables.

        :param sort:    Sort of the variable to get.
        :return:        A list of variables.
        """

        variables = []

        for var in self._unified_variables:
            if sort == "stack" and not isinstance(var, SimStackVariable):
                continue
            if sort == "reg" and not isinstance(var, SimRegisterVariable):
                continue
            variables.append(var)

        return variables

    def get_global_variables(self, addr):
        """
        Get global variable by the address of the variable.

        :param int addr:    Address of the variable.
        :return:            A set of variables or an empty set if no variable exists.
        """
        return self._global_region.get_variables_by_offset(addr)

    def is_phi_variable(self, var):
        """
        Test if `var` is a phi variable.

        :param SimVariable var: The variable instance.
        :return:                True if `var` is a phi variable, False otherwise.
        :rtype:                 bool
        """

        return var in self._phi_variables

    def get_phi_subvariables(self, var):
        """
        Get sub-variables that phi variable `var` represents.

        :param SimVariable var: The variable instance.
        :return:                A set of sub-variables, or an empty set if `var` is not a phi variable.
        :rtype:                 set
        """

        if not self.is_phi_variable(var):
            return set()
        return self._phi_variables[var]

    def get_phi_variables(self, block_addr):
        """
        Get a dict of phi variables and their corresponding variables.

        :param int block_addr:  Address of the block.
        :return:                A dict of phi variables of an empty dict if there are no phi variables at the block.
        :rtype:                 dict
        """

        if block_addr not in self._phi_variables_by_block:
            return {}
        variables = {}
        for phi in self._phi_variables_by_block[block_addr]:
            variables[phi] = self._phi_variables[phi]
        return variables

    def get_variables_without_writes(self) -> list[SimVariable]:
        """
        Get all variables that have never been written to.

        :return: A list of variables that are never written to.
        """

        def has_write_access(accesses):
            return any(acc for acc in accesses if acc.access_type == VariableAccessSort.WRITE)

        input_variables = []

        for variable, accesses in self._variable_accesses.items():
            if variable in self._phi_variables:
                # a phi variable is definitely not an input variable
                continue
            if not has_write_access(accesses):
                input_variables.append(variable)

        return input_variables

    def input_variables(self, exclude_specials: bool = True):
        """
        Get all variables that have never been written to.

        :return: A list of variables that are never written to.
        """

        def has_read_access(accesses):
            return any(acc for acc in accesses if acc.access_type == VariableAccessSort.READ)

        input_variables = []

        for variable in self._variables_without_writes:
            if variable in self._phi_variables:
                # a phi variable is definitely not an input variable
                continue
            if variable in self._variable_accesses:
                accesses = self._variable_accesses[variable]
                if has_read_access(accesses) and (not exclude_specials or not variable.category):
                    input_variables.append(variable)

        return input_variables

    def assign_variable_names(self, labels=None, types=None):
        """
        Assign default names to all SSA variables.

        :param labels:  Known labels in the binary.
        :return:        None
        """

        for var in self._variables:
            if (types is None or SimStackVariable in types) and isinstance(var, SimStackVariable):
                if var.name is not None:
                    continue
                if var.ident and var.ident.startswith("iarg"):
                    var.name = f"arg_{var.offset:x}"
                else:
                    var.name = "s_%x" % (-var.offset)
                    # var.name = var.ident
            elif (types is None or SimRegisterVariable in types) and isinstance(var, SimRegisterVariable):
                if var.name is not None:
                    continue
                var.name = var.ident
            elif (types is None or SimMemoryVariable in types) and isinstance(var, SimMemoryVariable):
                if var.name is not None:
                    continue
                if labels is not None and var.addr in labels:
                    var.renamed = True
                    var.name = labels[var.addr]
                    # poor man's demangling
                    var.name = var.name.removeprefix("?")
                    if "@@" in var.name:
                        var.name = var.name[: var.name.index("@@")]
                    if "@" in var.name:
                        var.name = "::".join(var.name.split("@")[::-1])
                elif isinstance(var.addr, int):
                    var.name = f"g_{var.addr:x}"
                elif var.ident is not None:
                    var.name = var.ident
                else:
                    var.name = f"g_{var.addr}"

    def assign_unified_variable_names(
        self,
        labels=None,
        arg_names: list[str] | None = None,
        reset: bool = False,
        func_blocks: list[ailment.Block] | None = None,
    ) -> None:
        """
        Assign default names to all unified variables. If `func_blocks` is provided, we will find out variables that
        are only ever written to in Phi assignments and never used elsewhere, and put these variables at the end of
        the sorted list. These variables are likely completely removed during the dephication process.

        :param labels:    Known labels in the binary.
        :param arg_names: Known argument names.
        :param reset:     Reset all variable names or not.
        :param func_blocks: A list of function blocks of the function where these variables are accessed.
        """

        def _id_from_varident(ident: str) -> int:
            return int(ident[ident.find("_") + 1 :])

        if not self._unified_variables:
            return

        sorted_stack_variables = []
        sorted_reg_variables = []
        sorted_combo_reg_variables = []
        arg_vars = []

        for var in self._unified_variables:
            if isinstance(var, SimStackVariable):
                if var.ident and var.ident.startswith("arg_"):
                    arg_vars.append(var)
                else:
                    sorted_stack_variables.append(var)

            elif isinstance(var, SimRegisterVariable):
                if var.ident and var.ident.startswith("arg_"):
                    arg_vars.append(var)
                else:
                    sorted_reg_variables.append(var)

            elif isinstance(var, SimComboRegisterVariable):
                if var.ident and var.ident.startswith("arg_"):
                    arg_vars.append(var)
                else:
                    sorted_combo_reg_variables.append(var)

            elif isinstance(var, SimMemoryVariable):
                if var.auto_renamed and not var.renamed:
                    var.auto_renamed = False
                elif not reset and var.name is not None:
                    continue
                # assign names directly
                if labels is not None and var.addr in labels:
                    var.name = labels[var.addr]
                    if "@@" in var.name:
                        var.name = var.name[: var.name.index("@@")]
                elif var.ident:
                    var.name = var.ident
                else:
                    var.name = f"g_{var.addr:x}"

        # rename variables in a fixed order
        var_ctr = count(0)

        sorted_stack_variables = sorted(sorted_stack_variables, key=lambda v: (v.offset, v.ident))
        sorted_reg_variables = sorted(sorted_reg_variables, key=lambda v: _id_from_varident(v.ident))

        # find variables that are likely only used by phi assignments
        phi_only_vars = []
        if func_blocks:
            func_block_by_addr = {(block.addr, block.idx): block for block in func_blocks}
            for var in list(sorted_stack_variables):
                if self._is_variable_only_used_by_phi_stmt(var, func_block_by_addr):
                    sorted_stack_variables.remove(var)
                    phi_only_vars.append(var)
            for var in list(sorted_reg_variables):
                if self._is_variable_only_used_by_phi_stmt(var, func_block_by_addr):
                    sorted_reg_variables.remove(var)
                    phi_only_vars.append(var)

        for var in chain(sorted_stack_variables, sorted_reg_variables, sorted_combo_reg_variables, phi_only_vars):
            idx = next(var_ctr)
            if var.auto_renamed and not var.renamed:
                # a semantic name from an earlier run: drop it so this run can name the variable afresh
                var.auto_renamed = False
            elif var.name is not None and var.name != var.ident and not reset:
                continue
            if isinstance(var, (SimStackVariable, SimRegisterVariable, SimComboRegisterVariable)):
                var.name = f"v{idx}"
            # clear the hash cache
            var._hash = None

        # rename arguments but keeping the original order
        arg_ctr = count(0)
        arg_vars = sorted(arg_vars, key=lambda v: _id_from_varident(v.ident))
        for var in arg_vars:
            idx = next(arg_ctr)
            if var.auto_renamed and not var.renamed:
                var.auto_renamed = False
            elif var.name is not None and var.name != var.ident and not reset:
                continue
            # a re-decompilation may see more argument variables than the (since narrowed) prototype names
            var.name = arg_names[idx] if arg_names and idx < len(arg_names) else f"a{idx}"
            var._hash = None

    def _register_struct_type(self, ty: SimStruct, name: str | None = None) -> TypeRef:
        if not name:
            name = ty.name
        if not name:
            name = self.types.unique_type_name()
        if name in self.types:
            return cast(TypeRef, self.types[name])
        return self._store_struct_type(name, ty)

    def _store_struct_type(self, name: str, ty: SimStruct) -> TypeRef:
        ty_ref = TypeRef(name, ty).with_arch(self.manager.kb.project.arch)
        self.types[name] = ty_ref
        self._stored_struct_layouts[name] = self._struct_layout(ty_ref.type)
        return ty_ref

    @staticmethod
    def _struct_layout(struct: SimStruct) -> tuple:
        # Fields of unknown size do not have an offset
        offsets = struct.offsets
        return struct.name, tuple((name, offsets.get(name), ty.c_repr()) for name, ty in struct.fields.items())

    def update_struct_type(self, struct: SimStruct) -> None:
        """
        Replace the stored struct that has the same name as a new struct but other field offsets. We keep the stored
        struct if it was edited after we stored it.
        """
        name = struct.name
        if name not in self._stored_struct_layouts or name not in self.types:
            return
        stored = self.types.get_own(name).type
        if (
            isinstance(stored, SimStruct)
            and self._struct_layout(stored) == self._stored_struct_layouts[name]
            and set(stored.offsets.values()) != set(struct.offsets.values())
        ):
            # We do not update the existing TypeRef because the prototype of the function may use it
            self._store_struct_type(name, struct)

    def set_variable_type(
        self,
        var: SimVariable,
        ty: SimType,
        name: str | None = None,
        override_bot: bool = True,
        all_unified: bool = False,
        mark_manual: bool = False,
    ) -> None:
        # we fall back to assigning a default unsigned integer type for the variable
        if isinstance(ty, SimTypeBottom) and override_bot and var.size is not None:
            arch = self.manager.kb.project.arch
            size_to_type = {
                1: SimTypeChar,
                2: SimTypeShort,
                4: SimTypeInt,
                # long is 32 bits on 32-bit architectures (and on Windows x64)
                8: SimTypeLong if arch.sizeof["long"] == 64 else SimTypeLongLong,
            }
            if var.size in size_to_type:
                ty = size_to_type[var.size](signed=False, label=ty.label).with_arch(arch)
            elif var.size > 0:
                # e.g. a 16-byte xmm register variable: keep its width instead of the "int" that BOT renders as
                ty = SimTypeNum(var.size * arch.byte_width, signed=False, label=ty.label).with_arch(arch)

        if name:
            if name not in self.types:
                if isinstance(ty, SimStruct):
                    self._store_struct_type(name, ty)
                else:
                    self.types[name] = TypeRef(name, ty).with_arch(self.manager.kb.project.arch)
            ty = self.types[name]
        elif (inner_ty := unpack_pointer(ty, iterative=True)) and isinstance(inner_ty, SimStruct):
            typeref = self._register_struct_type(inner_ty)
            # rebuild the multi-layer pointer type
            replaced_ty = replace_pointer_pts_to(ty, inner_ty, typeref)
            assert replaced_ty is not None
            ty = replaced_ty.with_arch(self.manager.kb.project.arch)
        elif isinstance(ty, SimStruct):
            ty = self._register_struct_type(ty, name=name)

        self.variable_to_types[var] = ty
        if mark_manual:
            self.variables_with_manual_types.add(var)
        if all_unified:
            unified = self._variables_to_unified_variables.get(var, None)
            if unified is not None:
                for other_var, other_unified in self._variables_to_unified_variables.items():
                    if other_unified is unified and other_var is not var:
                        self.variable_to_types[other_var] = ty
                        if mark_manual:
                            self.variables_with_manual_types.add(other_var)

    def get_variable_type(self, var) -> SimType | None:
        return self.variable_to_types.get(var, None)

    def remove_types(self):
        self.types.clear()
        self.variable_to_types.clear()

    def same_offset_stack_vvarids(self) -> set[int]:
        """
        Return the IDs of the vvars of stack variables that share their offset with another stack variable, and
        the IDs of the vvars of phi variables and of the variables that the phi variables merge.
        `unify_variables()` only uses the interference of these vvars.
        """
        vars_by_offset: dict[int, list[SimStackVariable]] = defaultdict(list)
        for v in chain(self.get_variables(), self._phi_variables):
            if isinstance(v, SimStackVariable):
                vars_by_offset[v.offset].append(v)
        vvar_ids: set[int] = set()
        for vs in vars_by_offset.values():
            if len(vs) > 1:
                for v in vs:
                    vvar_ids |= self._variable_to_vvarids[v]
        for phi, subvs in self._phi_variables.items():
            if isinstance(phi, (SimRegisterVariable, SimStackVariable)):
                vvar_ids |= self._variable_to_vvarids.get(phi, set())
                for subv in subvs:
                    vvar_ids |= self._variable_to_vvarids.get(subv, set())
        return vvar_ids

    def _stack_vars_are_slot_reuse(self, v1: SimVariable, v2: SimVariable) -> bool:
        """Detect stack slot reuse: two variables at the same offset that
        represent different values rather than partial accesses to the same value.

        The compiler may reuse a stack slot for unrelated values at different
        program points (e.g. ``fistp dword`` writes a 4-byte int over an 8-byte
        double, or a 4-byte float slot is reused for a 4-byte int).

        We detect slot reuse by checking type domain incompatibility (FP vs
        integer).  Size differences alone are NOT sufficient -- a 1-byte read
        from a 4-byte int is a legitimate partial access, not slot reuse.
        """
        from angr.sim_type import SimTypeDouble, SimTypeFloat, SimTypeLongDouble

        t1 = self.get_variable_type(v1)
        t2 = self.get_variable_type(v2)
        if t1 is not None and t2 is not None:
            fp_types = (SimTypeFloat, SimTypeDouble, SimTypeLongDouble)
            t1_fp = isinstance(t1, fp_types)
            t2_fp = isinstance(t2, fp_types)
            if t1_fp != t2_fp:
                return True
        return False

    @staticmethod
    def _unify_variables_varkey(v_: SimVariable) -> tuple[str, int, str]:
        """Get a unique key for variable unification."""
        if isinstance(v_, SimRegisterVariable):
            return "reg", v_.reg, v_.ident
        if isinstance(v_, SimStackVariable):
            return "stack", v_.offset, v_.ident
        return "none", 0, ""

    def unify_variables(
        self,
        interference: networkx.Graph[int] | None = None,
        vvar_classes: dict[int, int] | None = None,
        slot_vvars: set[int] | None = None,
        memory_vvars: set[int] | None = None,
    ) -> None:
        """
        Map SSA variables to a unified variable. Fill in self._unified_variables.

        :param slot_vvars:   Vvars that are read as the memory of their own slot in devirtualized VM code. We do
                             not merge a stack variable that holds such a vvar with a variable of another offset
                             or of a register.
        :param memory_vvars: Vvars whose value is read through their stack slot in devirtualized VM code. When two
                             variables at one offset are live together, we declare the variable that holds none
                             of these vvars without the frame offset.

        :param vvar_classes: A map from a vvar ID to the vvar that dephication rewrites it to. Vvars of one class
                             are one variable already and do not interfere.
        """

        if interference is not None and vvar_classes:
            interference = networkx.Graph(
                (a, b) for a, b in interference.edges if a not in vvar_classes or vvar_classes[a] != vvar_classes.get(b)
            )

        congruence_classes = {
            v: {v} for v in self.get_variables() + list(self._phi_variables) if not isinstance(v, SimConstantVariable)
        }

        def unify(v1: SimVariable, v2: SimVariable):
            canon_partition = congruence_classes[v1]
            old_partition = congruence_classes[v2]
            if canon_partition is old_partition:
                return
            canon_partition.update(old_partition)
            for v in old_partition:
                congruence_classes[v] = canon_partition

        # the vvar IDs of the congruence class of each variable and the vvar IDs that interfere with the class
        class_vvarids: dict[SimVariable, tuple[set[int], set[int]]] = {}

        def vvarids_of_class(v: SimVariable, interference: networkx.Graph[int]) -> tuple[set[int], set[int]]:
            cached = class_vvarids.get(v)
            if cached is not None:
                return cached
            ids: set[int] = set()
            for member in congruence_classes[v]:
                ids |= self._variable_to_vvarids[member]
            interfering_ids: set[int] = set()
            for vvar_id in ids:
                if vvar_id in interference:
                    interfering_ids.update(interference.adj[vvar_id])
            for member in congruence_classes[v]:
                class_vvarids[member] = ids, interfering_ids
            return ids, interfering_ids

        # `id()` of the classes of stack variables that we declare without a frame offset
        off_slot: set[int] = set()
        self._off_slot_variables: list[SimRegisterVariable] = []
        # True when a unified stack variable takes the size of its widest SSA variable
        self.widest_declared = False
        if interference is not None:
            # unify variables based on phi nodes
            for v, subvs in self._phi_variables.items():
                if not isinstance(v, (SimRegisterVariable, SimStackVariable)):
                    continue
                # merging is greedy, so we use a fixed order to get a deterministic result
                for subv in sorted(subvs, key=lambda s: (*VariableManagerInternal._unify_variables_varkey(s), s.ident)):
                    if (
                        slot_vvars
                        and (isinstance(v, SimStackVariable) or isinstance(subv, SimStackVariable))
                        and (type(v) is not type(subv) or v.offset != subv.offset)  # type: ignore[union-attr]
                        and not (
                            vvarids_of_class(v, interference)[0].isdisjoint(slot_vvars)
                            and vvarids_of_class(subv, interference)[0].isdisjoint(slot_vvars)
                        )
                    ):
                        continue
                    ids_v, interfering_ids_v = vvarids_of_class(v, interference)
                    ids_subv, interfering_ids_subv = vvarids_of_class(subv, interference)
                    if not interfering_ids_v.isdisjoint(ids_subv):
                        # A phi variable can name the variable of another slot or register, which is a forwarded copy
                        # source or a source that is read before its definition. We do not merge variables that are
                        # live together.
                        continue
                    if congruence_classes[v] is not congruence_classes[subv]:
                        ids_v |= ids_subv
                        interfering_ids_v |= interfering_ids_subv
                        for member in congruence_classes[subv]:
                            class_vvarids[member] = ids_v, interfering_ids_v
                    unify(subv, v)

            # unify stack variables at the same offsets only if their corresponding vvars do not interfere
            stack_vars_by_offset: dict[int, set[SimStackVariable]] = defaultdict(set)
            for v in sorted(
                (v for v in congruence_classes if isinstance(v, SimStackVariable)),
                key=lambda v: v.ident or "",
            ):
                stack_vars_by_offset[v.offset].add(v)
            for vs in stack_vars_by_offset.values():
                elems = sorted(vs, key=lambda v: v.ident or "")
                for v1 in elems:
                    for v2 in sorted(
                        vs - cast(set[SimStackVariable], congruence_classes[v1]), key=lambda v: v.ident or ""
                    ):
                        if v1.size != v2.size and (
                            v1 in self.variables_with_manual_types or v2 in self.variables_with_manual_types
                        ):
                            # a variable an analysis sized and typed (a multi-word value spilled to the stack) keeps
                            # its shape; a narrower use of the same slot is another variable
                            continue
                        if self._stack_vars_are_slot_reuse(v1, v2):
                            continue
                        if (
                            slot_vvars
                            and v1.size == v2.size
                            and not vvarids_of_class(v1, interference)[0].isdisjoint(slot_vvars)
                            and not vvarids_of_class(v2, interference)[0].isdisjoint(slot_vvars)
                        ):
                            # both variables are the slot as memory reads the slot, so we unify them
                            if congruence_classes[v1] is not congruence_classes[v2]:
                                ids1, interfering_ids1 = vvarids_of_class(v1, interference)
                                ids2, interfering_ids2 = vvarids_of_class(v2, interference)
                                ids1 |= ids2
                                interfering_ids1 |= interfering_ids2
                                for member in congruence_classes[v2]:
                                    class_vvarids[member] = ids1, interfering_ids1
                            unify(v1, v2)
                            continue
                        # we must not merge interfering variables
                        class1 = congruence_classes[v1]
                        class2 = congruence_classes[v2]
                        if class1 is not class2:
                            ids1, interfering_ids1 = vvarids_of_class(v1, interference)
                            ids2, interfering_ids2 = vvarids_of_class(v2, interference)
                            if not interfering_ids1.isdisjoint(ids2):
                                if memory_vvars is not None:
                                    # Both variables are live at once and the slot holds one value. The variable that
                                    # is read through the slot is the slot. The other variable is only used by name.
                                    in_memory1 = not ids1.isdisjoint(memory_vvars)
                                    in_memory2 = not ids2.isdisjoint(memory_vvars)
                                    if not (in_memory1 and in_memory2):
                                        off_slot.add(id(class1) if in_memory2 else id(class2))
                                continue
                            ids1 |= ids2
                            interfering_ids1 |= interfering_ids2
                            for member in class2:
                                class_vvarids[member] = ids1, interfering_ids1
                        unify(v1, v2)

        classes_dedup = {
            min(p, key=VariableManagerInternal._unify_variables_varkey): p for p in congruence_classes.values()
        }
        for exemplar, class_ in sorted(
            classes_dedup.items(), key=lambda x: VariableManagerInternal._unify_variables_varkey(x[0])
        ):
            if slot_vvars is not None and isinstance(exemplar, SimStackVariable):
                # In devirtualized VM code, the variable is declared once and its SSA variables are printed by
                # name. The variable takes the size and the type of the widest SSA variable at its offset.
                widest = max(
                    (v.size or 0) for v in class_ if isinstance(v, SimStackVariable) and v.offset == exemplar.offset
                )
                if (exemplar.size or 0) < widest:
                    exemplar = min(
                        (
                            v
                            for v in class_
                            if isinstance(v, SimStackVariable) and v.offset == exemplar.offset and v.size == widest
                        ),
                        key=VariableManagerInternal._unify_variables_varkey,
                    )
                self.widest_declared = True
            uv = exemplar.copy()
            if id(class_) in off_slot and isinstance(exemplar, SimStackVariable):
                # This is a variable of its own, like a temporary. No register of the architecture has this offset.
                uv = SimRegisterVariable(
                    0x100000 + 16 * len(self._off_slot_variables),
                    exemplar.size,
                    ident=exemplar.ident,
                    name=exemplar.name,
                    region=exemplar.region,
                    category=exemplar.category,
                )
                self._off_slot_variables.append(uv)
            for v in sorted(class_, key=lambda v: v.ident or ""):
                self.set_unified_variable(v, uv)

    def set_unified_variable(self, variable: SimVariable, unified: SimVariable) -> None:
        """
        Set the unified variable for a given SSA variable.

        :param variable:    The SSA variable.
        :param unified:     The unified variable.
        :return:            None
        """
        old_unified = self._variables_to_unified_variables.get(variable, None)
        if old_unified is not None and old_unified is not unified:
            self._unified_variables.discard(old_unified)
            if old_unified.name is not None and not unified.renamed:
                unified.name = old_unified.name
                unified.renamed = old_unified.renamed
                unified.auto_renamed = old_unified.auto_renamed

        self._unified_variables.add(unified)
        self._variables_to_unified_variables[variable] = unified

    def unified_variable(self, variable: SimVariable) -> SimVariable | None:
        """
        Return the unified variable for a given SSA variable,

        :param variable:    The SSA variable.
        :return:            The unified variable, or None if there is no such SSA variable.
        """

        return self._variables_to_unified_variables.get(variable, None)

    def _is_variable_only_used_by_phi_stmt(
        self, var: SimVariable, func_block_by_addr: dict[tuple[int, int], ailment.Block]
    ) -> bool:
        accesses = self.get_variable_accesses(var)
        if not accesses:
            # not used at all?
            return False
        for acc in accesses:
            assert acc.location.block_addr is not None
            assert acc.location.block_idx is not None
            block = func_block_by_addr.get((acc.location.block_addr, acc.location.block_idx))
            if (
                block is not None
                and acc.location.stmt_idx is not None
                and acc.location.stmt_idx < len(block.statements)
            ):
                stmt = block.statements[acc.location.stmt_idx]
                if not is_phi_assignment(stmt):
                    return False
        return True

    def get_stackvar_max_sizes(self, stack_items: dict[int, StackItem]) -> dict[SimStackVariable, int]:
        """
        Get the maximum size of each stack variable regardless of the type of each stack variable, under the assumption
        that stack variables do not overlap.

        :return:        A dictionary from SimStackVariable to its maximum size.
        """

        stackvars_by_offset = defaultdict(list)
        for v in self._variables:
            if isinstance(v, SimStackVariable):
                offset = v.offset
                stackvars_by_offset[offset].append(v)

        max_sizes = {}
        offsets = sorted(list(stackvars_by_offset) + list(stack_items))
        for i, offset in enumerate(offsets):
            if i + 1 < len(offsets) and offset in stackvars_by_offset:
                for v in stackvars_by_offset[offset]:
                    # find the next offset after the end of this variable
                    next_off_idx_after_variable_end = bisect_left(offsets, offset + v.size)
                    if next_off_idx_after_variable_end < len(offsets):
                        next_off = offsets[next_off_idx_after_variable_end]
                        sz = next_off - offset
                        max_sizes[v] = max(v.size, sz)

        return max_sizes


class VariableManager(KnowledgeBasePlugin):
    """
    Manage variables.
    """

    function_managers: dict[int, VariableManagerInternal] | SpillingVariableInternalDict
    # global variables per decompilation flavor ("pseudocode", "rust", ...): names of globals come from
    # labels and are flavor-independent, but their types are not. Created lazily by get_global_manager().
    global_managers: dict[str, VariableManagerInternal]

    def __init__(self, kb):
        super().__init__(kb=kb)
        self.global_managers = {}
        self.function_managers = {}

    def __setstate__(self, state: dict) -> None:
        # data pickled before global managers were per flavor holds a single global_manager: the default flavor's
        legacy = state.pop("global_manager", None)
        self.__dict__.update(state)
        if "global_managers" not in state:
            self.global_managers = {}
        if isinstance(legacy, VariableManagerInternal):
            self.global_managers[Flavors.DEFAULT_FLAVOR] = legacy
            legacy.flavor = Flavors.DEFAULT_FLAVOR

    @property
    def global_manager(self) -> VariableManagerInternal:
        """
        The global manager of the default flavor. Code with no decompilation flavor (CFG, DWARF, SimProcedures)
        uses it.
        """
        return self.get_global_manager(None)

    @global_manager.setter
    def global_manager(self, manager: VariableManagerInternal) -> None:
        self.set_global_manager(None, manager)

    def get_global_manager(self, flavor: str | None) -> VariableManagerInternal:
        """
        The global manager that a decompilation of the given flavor (None means the default flavor) reads and
        writes. A new flavor starts empty: global names are re-derived from labels, types are re-inferred.
        """
        key = Flavors.DEFAULT_FLAVOR if flavor is None else flavor
        manager = self.global_managers.get(key)
        if manager is None:
            manager = VariableManagerInternal(self)
            manager.flavor = key
            self.global_managers[key] = manager
        return manager

    def set_global_manager(self, flavor: str | None, manager: VariableManagerInternal) -> None:
        key = Flavors.DEFAULT_FLAVOR if flavor is None else flavor
        manager.flavor = key
        self.global_managers[key] = manager

    def __contains__(self, key) -> bool:
        if key == "global":
            return True
        return key in self.function_managers

    def __getitem__(self, key) -> VariableManagerInternal:
        """
        Get the VariableManagerInternal object for a function or a region.

        :param str or int key: Key of the region. "global" for the global region, or a function address for the
                               function.
        :return:               The VariableManagerInternal object.
        """

        if key == "global":  # pylint:disable=no-else-return
            return self.global_manager

        # key refers to a function address
        return self.get_function_manager(key)

    def __delitem__(self, key) -> None:
        """
        Remove the existing VariableManagerInternal object for a function or a region.

        :param Union[str,int] key:  Key of the region. "global" for the global region, or a function address for the
                                    function.
        :return:                    None
        """

        if key == "global":
            self.global_managers.pop(Flavors.DEFAULT_FLAVOR, None)
        else:
            del self.function_managers[key]

    def has_function_manager(self, key: int) -> bool:
        return key in self.function_managers

    def has_function_manager_for_flavor(self, key: int, flavor: str) -> bool:
        """
        Whether a function manager exists and can be reused by a decompilation of the given flavor. A manager of
        unknown flavor (None) is compatible with any flavor.
        """
        if key not in self.function_managers:
            return False
        stored = self.function_managers[key].flavor
        return stored is None or stored == flavor

    def get_function_manager(self, func_addr) -> VariableManagerInternal:
        if isinstance(func_addr, str):
            func_addr = self._kb.labels.lookup(func_addr)
        elif not isinstance(func_addr, int):
            raise TypeError('Argument "func_addr" must be an int.')

        if func_addr not in self.function_managers:
            self.function_managers[func_addr] = VariableManagerInternal(self, func_addr=func_addr)

        return self.function_managers[func_addr]

    def initialize_variable_names(self) -> None:
        for manager in self.global_managers.values():
            manager.assign_variable_names()
        for manager in self.function_managers.values():
            manager.assign_variable_names()

    def get_variable_accesses(self, variable: SimVariable, same_name: bool = False) -> list[VariableAccess]:
        """
        Get a list of all references to the given variable.

        :param variable:        The variable.
        :param same_name:       Whether to include all variables with the same variable name, or just based on the
                                variable identifier.
        :return:                All references to the variable.
        """

        if variable.region == "global":
            for manager in self.global_managers.values():
                if variable in manager._variables:
                    return manager.get_variable_accesses(variable, same_name=same_name)
            return self.global_manager.get_variable_accesses(variable, same_name=same_name)

        if variable.region in self.function_managers:
            return self.function_managers[variable.region].get_variable_accesses(variable, same_name=same_name)

        l.warning("get_variable_accesses(): Region %s is not found.", variable.region)
        return []

    def copy(self) -> VariableManager:
        new = type(self)(self._kb)
        for key, vmi in self.global_managers.items():
            new.global_managers[key] = vmi.copy(new)
        for addr, vmi in self.function_managers.items():
            new.function_managers[addr] = vmi.copy(new)
        return new

    @staticmethod
    def convert_variable_list(vlist: list[Variable], manager: VariableManagerInternal):
        for v in vlist:
            simv = None
            if v.type is None:
                l.warning("skipped unknown type for %s", v.name)
                continue
            if v.sort == "global":
                simv = SimMemoryVariable(v.addr, v.type.byte_size)
            elif v.sort == "register":
                simv = SimRegisterVariable(v.addr, v.type.byte_size)
            elif v.sort == "stack":
                simv = SimStackVariable(v.addr, v.type.byte_size)
            else:
                l.warning("undefined variable sort %s for %s", v.sort, v.addr)
                continue
            simv.name = v.name
            manager.add_variable(v.sort, v.addr, simv)

    def load_from_dwarf(self, cu_list: list[CompilationUnit] | None = None):
        assert isinstance(self._kb.project.loader.main_object, cle.ELF)
        cu_list = cu_list or self._kb.project.loader.main_object.compilation_units
        if cu_list is None:
            l.warning("no CompilationUnit found")
            return
        for cu in cu_list:
            self.convert_variable_list(cu.global_variables, self.global_manager)
            for low_pc, subp in cu.functions.items():
                manager = self.get_function_manager(low_pc)
                self.convert_variable_list(subp.local_variables, manager)


class DecompilationVariableManager(VariableManager):
    """
    Holds variables discovered during decompilation, kept separate from the disassembly-level ``kb.variables``.
    Exposed as ``kb.dec_variables``. Per-function managers are held in a :class:`SpillingVariableInternalDict`, which
    spills least-recently-used entries to the RuntimeDb LMDB store (disable via ``USE_SPILLING_DVARS``).
    """

    def __init__(self, kb):
        super().__init__(kb)
        if USE_SPILLING_DVARS:
            self.function_managers = SpillingVariableInternalDict(self)


KnowledgeBasePlugin.register_default("variables", VariableManager)
KnowledgeBasePlugin.register_default("dec_variables", DecompilationVariableManager)
