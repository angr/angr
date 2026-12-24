from __future__ import annotations

from typing import TYPE_CHECKING, Any

from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
from angr.analyses.calling_convention.utils import CALLSITE_PASSTHROUGH_LABEL
from angr.analyses.typehoon import typeconsts, typevars
from angr.analyses.typehoon.typevars import DerivedTypeVariable, TypeVariable
from angr.code_location import CodeLocation, ExternalCodeLocation
from angr.errors import AngrVariableRecoveryError
from angr.knowledge_plugins.variables.variable_access import VariableAccessSort
from angr.rustylib.variable_recovery_ssa import ConstraintKind, LabelTag, TypeTag
from angr.sim_type import SimTypeArray, SimTypeBottom, SimTypePointer
from angr.sim_variable import (
    SimComboRegisterVariable,
    SimConstantVariable,
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimVariable,
)
from angr.utils.types import dereference_simtype_by_lib

from .engine_ail import format_string_arg_types, load_string_from_loader
from .variable_recovery_base import VariableAnnotation

if TYPE_CHECKING:
    from .variable_recovery_ssa import VariableRecoverySSA

_SORTS = ("stack", "register")
_ACCESS_SORTS = (VariableAccessSort.WRITE, VariableAccessSort.READ, VariableAccessSort.REFERENCE)

_TYPE_FLOAT = 1
_TYPE_STRUCT_LIKE = 2
_TYPE_ACCEPTED = 4

# The native engine encodes type tags and constraint kinds as integers
_TAG_VAR = int(TypeTag.VAR)
_TAG_DERIVED = int(TypeTag.DERIVED)
_TAG_INT = int(TypeTag.INT)
_TAG_SINT = int(TypeTag.SINT)
_TAG_UINT = int(TypeTag.UINT)
_TAG_FLOAT = int(TypeTag.FLOAT)
_TAG_TOP = int(TypeTag.TOP)
_TAG_PY_CONST = int(TypeTag.PY_CONST)
_KIND_SUBTYPE = int(ConstraintKind.SUBTYPE)
_KIND_EQUIVALENCE = int(ConstraintKind.EQUIVALENCE)
_KIND_ADD = int(ConstraintKind.ADD)
_KIND_SUB = int(ConstraintKind.SUB)
_KIND_EXISTENCE = int(ConstraintKind.EXISTENCE)


class VariableRecoverySSANativeSupport:
    """
    The interface between the native engine of VariableRecoverySSA and the Python objects of a project, which include
    the variable managers, the loader, the knowledge base and the type translator.
    """

    def __init__(self, analysis: VariableRecoverySSA, variable_map):
        self._analysis = analysis
        self._project = analysis.project
        self._loader = analysis.project.loader
        self._arch = analysis.project.arch
        self._kb = analysis.kb
        self._func_addr = analysis.function.addr
        self._flavor = analysis.flavor
        self._variable_map = variable_map
        self._lifter = analysis.type_lifter
        self._manager = analysis.variable_manager[self._func_addr]
        self._global_manager = analysis.global_variable_manager

    @staticmethod
    def error(message: str) -> AngrVariableRecoveryError:
        return AngrVariableRecoveryError(message)

    #
    # Loader and architecture
    #

    def object_containing(self, addr: int) -> bool:
        return self._loader.find_object_containing(addr) is not None

    def segment_containing(self, addr: int) -> bool:
        return self._loader.find_segment_containing(addr) is not None

    def likely_pointer(self, addr: int) -> bool:
        if self._loader.find_object_containing(addr) is None:
            return False
        if self._loader.find_segment_containing(addr) is not None:
            return True
        if self._loader.find_section_containing(addr) is not None:
            return True
        # the loader also maps bytes outside of segments and sections, like the headers of a PE image
        return addr in self._loader.memory

    def is_artificial_register(self, offset: int, size: int) -> bool:
        return self._arch.is_artificial_register(offset, size)

    #
    # Variables
    #

    @staticmethod
    def describe(var: SimVariable) -> tuple[int, int, int]:
        """
        :return: The kind, the location and the size of a variable.
        """
        size = var.size if isinstance(var.size, int) else 0
        if isinstance(var, SimStackVariable):
            return 1, var.offset, size
        if isinstance(var, SimMemoryVariable):
            return 2, var.addr if isinstance(var.addr, int) else 0, size
        if isinstance(var, SimRegisterVariable):
            return 0, var.reg, size
        if isinstance(var, SimComboRegisterVariable):
            return 3, 0, size
        if isinstance(var, SimConstantVariable):
            return 4, 0, size
        return 5, 0, size

    def new_register(self, reg: int, size: int, ident: str) -> SimRegisterVariable:
        return SimRegisterVariable(reg, size, ident=ident, region=self._func_addr)

    def new_stack(self, offset: int, size: int, ident: str, region: bool) -> SimStackVariable:
        if region:
            return SimStackVariable(offset, size, base="bp", ident=ident, region=self._func_addr)
        return SimStackVariable(offset, size, ident=ident)

    def new_combo(self, regs: list[int], size: int, ident: str) -> SimComboRegisterVariable:
        return SimComboRegisterVariable(regs, size, ident=ident, region=self._func_addr)

    @staticmethod
    def new_const(size: int, ident: str, value: int) -> SimConstantVariable:
        return SimConstantVariable(size, ident=ident, value=value)

    @staticmethod
    def sort_variables(items: list[tuple[int, SimVariable]]) -> list[int]:
        return sorted(range(len(items)), key=lambda i: (items[i][0], items[i][1].key), reverse=True)

    @staticmethod
    def first_of_set(variables: list[SimVariable]) -> SimVariable:
        return next(iter(set(variables)))

    @staticmethod
    def first_of_pairs(pairs: list[tuple[int, SimVariable]], keep: list[bool]) -> tuple[SimVariable, int]:
        kept = {pair for pair, k in zip(pairs, keep, strict=True) if k}
        return next(iter({(pair[1], pair[0]) for pair in set(pairs) if pair in kept}))

    @staticmethod
    def annotation(variables: list[tuple[int, SimVariable]]) -> VariableAnnotation:
        return VariableAnnotation(variables)

    #
    # The variable manager of the function
    #

    def fm_apply(self, ops: list[tuple]) -> None:
        """
        Apply the operations that the native engine recorded to the variable manager of the function.
        """
        manager = self._manager
        for op in ops:
            code = op[0]
            if code == 0:
                manager.add_variable(_SORTS[op[1]], op[2], op[3])
            elif code == 1:
                manager.set_variable(_SORTS[op[1]], op[2], op[3])
            elif code <= 5:
                _, var, offset, block_addr, block_idx, stmt_idx, ins_addr, atom_hash, vvar_id = op
                loc = CodeLocation(block_addr, stmt_idx, ins_addr=ins_addr, block_idx=block_idx)
                if code == 5:
                    manager.record_variable_by_hash(loc, var, offset, atom_hash, vvar_id)
                else:
                    manager.record_variable_access_by_hash(
                        _ACCESS_SORTS[code - 2], var, offset, loc, atom_hash, vvar_id
                    )
            elif code == 6:
                _, var, block_addr, block_idx, stmt_idx, atom_hash = op
                loc = CodeLocation(block_addr, stmt_idx, block_idx=block_idx)
                manager.remove_variable_by_atom_hash(loc, var, atom_hash)
            elif code == 8:
                # a stack virtual variable that a call defines
                _, var, offset, varid, stack_offset, bits = op
                cvvar = VirtualVariable(None, varid, bits, VirtualVariableCategory.STACK, oident=stack_offset)
                manager.record_variable(ExternalCodeLocation(), var, offset, atom=cvvar)
            else:
                manager._phi_variables.setdefault(op[1], set()).add(op[2])

    def fm_find(
        self, block_addr: int, block_idx: int | None, stmt_idx: int, atom_hash: int | None, memory: bool
    ) -> list[tuple[SimVariable, int | None]]:
        manager = self._manager
        if atom_hash is None:
            sort = "memory" if memory else "register"
            return manager.find_variables_by_stmt(block_addr, stmt_idx, sort, block_idx=block_idx)
        key = (block_addr, stmt_idx) if block_idx is None else (block_addr, block_idx, stmt_idx)
        atoms = manager._atom_to_variable.get(key)
        return list(atoms.get(atom_hash, ())) if atoms is not None else []

    def fm_stack_vars_at(self, offset: int) -> list[SimVariable]:
        return list(self._manager.find_variables_by_stack_offset(offset))

    def fm_input_variables(self) -> list[SimVariable]:
        return self._manager.input_variables()

    #
    # The global variable manager
    #

    def g_vars_at(self, addr: int) -> list[SimVariable]:
        return list(self._global_manager.get_global_variables(addr))

    def g_symbol_size(self, addr: int) -> int:
        sym = self._loader.find_symbol(addr)
        return sym.size if sym and sym.size else 1

    def g_new(self, addr: int, size: int, replace: bool) -> SimMemoryVariable:
        manager = self._global_manager
        variable = SimMemoryVariable(addr, size, ident=manager.next_variable_ident("global"))
        if replace:
            manager.set_variable("global", addr, variable)
        else:
            manager.add_variable("global", addr, variable)
        return variable

    def g_find(
        self, block_addr: int, block_idx: int | None, stmt_idx: int, atom_hash: int | None
    ) -> list[tuple[SimVariable, Any, int | None]]:
        manager = self._global_manager
        key = (block_addr, stmt_idx) if block_idx is None else (block_addr, block_idx, stmt_idx)
        if atom_hash is None:
            found = [
                (var, offset)
                for var, offset in manager._stmt_to_variable.get(key, ())
                if isinstance(var, (SimStackVariable, SimMemoryVariable))
            ]
        else:
            atoms = manager._atom_to_variable.get(key)
            found = list(atoms.get(atom_hash, ())) if atoms is not None else []
        result = []
        for var, offset in found:
            concrete = None
            if isinstance(offset, tuple) and offset[0] is not None and offset[0].concrete:
                concrete = offset[0].concrete_value * offset[1]
            result.append((var, offset, concrete))
        return result

    def g_access(
        self,
        access: int,
        var: SimVariable,
        offset,
        block_addr: int,
        block_idx: int | None,
        stmt_idx: int,
        ins_addr: int | None,
        atom_hash: int | None,
        vvar_id: int | None,
    ) -> None:
        loc = CodeLocation(block_addr, stmt_idx, ins_addr=ins_addr, block_idx=block_idx)
        if access == 3:
            self._global_manager.record_variable_by_hash(loc, var, offset, atom_hash, vvar_id)
        else:
            self._global_manager.record_variable_access_by_hash(
                _ACCESS_SORTS[access], var, offset, loc, atom_hash, vvar_id
            )

    #
    # Types and calls
    #

    @staticmethod
    def classify_type(ty) -> int:
        flags = 0
        if isinstance(ty, typeconsts.Float):
            flags |= _TYPE_FLOAT
        if isinstance(ty, (typeconsts.Struct, typeconsts.RustEnum)):
            flags |= _TYPE_STRUCT_LIKE
        if isinstance(ty, (typeconsts.TypeConstant, TypeVariable)):
            flags |= _TYPE_ACCEPTED
        return flags

    def lift(self, ty):
        return self._lifter.lift(ty)

    def call_info(self, expr_idx: int, target: int | None, symbol: str | None = None):
        """
        :param symbol: The name of the callee if the target of the call is a name. None otherwise.
        :return:    The prototype of a call, the library of the prototype, the name of the callee, the address of the
                    callee if its prototype is refinable, and the number of parameters.
        """
        prototype = self._variable_map.prototype(expr_idx) if self._variable_map is not None else None
        libname = None
        func = None
        functions = self._kb.functions
        if target is not None and isinstance(target, functions.address_types) and target in functions:
            func = functions[target]
            if prototype is None:
                prototype = func.get_prototype(self._flavor)
            libname = func.prototype_libname
        if func is None:
            return prototype, libname, symbol, None, len(prototype.args) if prototype is not None else 0
        refinable = func.addr if func.is_prototype_refinable_for(self._flavor) else None
        return prototype, libname, func.name, refinable, len(prototype.args) if prototype is not None else 0

    def arg_info(self, prototype, libname: str | None, arg_idx: int):
        """
        :return:    The type of a parameter, whether the type is a pointer and a typed pointer, the lifted type, and the
                    pointed-to struct of the lifted type with its size and whether it is a C++ class. None for a
                    parameter that gets no type constraint.
        """
        arg_type = prototype.args[arg_idx]
        if arg_type.label == CALLSITE_PASSTHROUGH_LABEL:
            # the call site did not set this register, so we ignore the type of the register
            return None
        if libname:
            arg_type = dereference_simtype_by_lib(arg_type, libname)
        flags = 0
        if isinstance(arg_type, SimTypePointer):
            flags |= 1
            if not isinstance(arg_type.pts_to, SimTypeBottom):
                flags |= 2
        lifted = self._lifter.lift(arg_type)
        struct_info = None
        if isinstance(lifted, typeconsts.Pointer) and isinstance(lifted.basetype, typeconsts.Struct):
            base = lifted.basetype
            struct_info = base, base.size, bool(base.is_cppclass)
        return arg_type, flags, lifted, struct_info

    def return_type(self, prototype, strict: bool):
        if strict and prototype.returnty is None:
            return None
        return self._lifter.lift(prototype.returnty)

    def format_types(self, func_name: str, prototype, arg_values: list[int | None]):
        """
        :return: The number of fixed arguments and the types of the variadic arguments of a format string call.
        """
        typed_args = format_string_arg_types(self._project, func_name, arg_values)
        if not typed_args:
            return None
        # C11 6.5.6p7 treats a pointer to one object as a pointer to an array of length one. The explicit length
        # keeps the pointee from growing into an array that fills its stack slot.
        types = [
            ty if obj_ty is None else SimTypePointer(SimTypeArray(obj_ty, length=1)).with_arch(self._arch)
            for ty, obj_ty in typed_args
        ]
        if prototype is not None and prototype.variadic:
            return len(prototype.args), types
        for idx, value in enumerate(arg_values):
            if value is not None:
                candidate = load_string_from_loader(self._project, value)
                if candidate and b"%" in candidate:
                    return idx + 1, types
        return None

    #
    # Results
    #

    def apply_results(self, results: tuple) -> None:
        """
        Store the type variables and the type constraints of the native engine in the analysis.
        """
        analysis = self._analysis
        (
            derived,
            inst_managed_ids,
            constraints,
            var_tvs,
            stack_offset_tvs,
            observations,
            sinks,
            py_consts,
            counters,
            tv_counter,
        ) = results
        func_addr = self._func_addr

        tvs: dict[int, TypeVariable] = {analysis.func_typevar.idx[1]: analysis.func_typevar}
        dtvs: dict[int, DerivedTypeVariable] = {}

        def ty(encoded: tuple[int, int, int]):
            tag, value, inst = encoded
            if tag == _TAG_VAR:
                tv = tvs.get(value)
                if tv is None:
                    tv = tvs[value] = TypeVariable((func_addr, value))
                return tv
            if tag == _TAG_DERIVED:
                return dtvs[inst]
            if tag == _TAG_INT:
                return typeconsts.int_type(value)
            if tag == _TAG_SINT:
                return typeconsts.signed_int_type(value)
            if tag == _TAG_UINT:
                return typeconsts.unsigned_int_type(value)
            if tag == _TAG_FLOAT:
                return typeconsts.float_type(value)
            if tag == _TAG_TOP:
                return typeconsts.TopType()
            if tag == _TAG_PY_CONST:
                return py_consts[value]
            raise AngrVariableRecoveryError(f"Unsupported type tag {tag}")

        # Typehoon sorts type variables by their identifiers, so we create one object for each derivation of a type
        # variable in the order of the derivations.
        used = {t[2]: t[1] for _, types in constraints for t in types if t[0] == _TAG_DERIVED}
        used.update((t[2], t[1]) for _, all_tvs, last in var_tvs for t in (*all_tvs, last) if t[0] == _TAG_DERIVED)
        used.update((t[2], t[1]) for _, t in stack_offset_tvs if t[0] == _TAG_DERIVED)
        used.update((o[0][2], o[0][1]) for o in observations if o[0][0] == _TAG_DERIVED)
        used.update((t[2], t[1]) for t in sinks if t[0] == _TAG_DERIVED)
        for inst in sorted(used):
            base, labels = derived[used[inst]]
            managed_id = inst_managed_ids[inst]
            dtvs[inst] = DerivedTypeVariable(
                ty((*base, 0)),
                None,
                labels=[_tag_to_label(lbl) for lbl in labels],
                idx=None if managed_id is None else (func_addr, managed_id),
            )

        constraint_set = analysis.type_constraints[analysis.func_typevar]
        for kind, types in constraints:
            args = [ty(t) for t in types]
            if kind == _KIND_SUBTYPE:
                constraint_set.add(typevars.Subtype(*args))
            elif kind == _KIND_EQUIVALENCE:
                constraint_set.add(typevars.Equivalence(*args))
            elif kind == _KIND_ADD:
                constraint_set.add(typevars.Add(*args))
            elif kind == _KIND_SUB:
                constraint_set.add(typevars.Sub(*args))
            elif kind == _KIND_EXISTENCE:
                constraint_set.add(typevars.Existence(*args))
            else:
                raise AngrVariableRecoveryError(f"Unsupported constraint kind {kind}")

        typevar_store = analysis.typevars
        for var, all_tvs, last in var_tvs:
            typevar_store._typevars[var] = {ty(t) for t in all_tvs}
            typevar_store._last_typevars[var] = ty(last)
            for t in all_tvs:
                typevar_store._typevar2var[ty(t)] = var
        for offset, t in stack_offset_tvs:
            analysis.stack_offset_typevars[offset] = ty(t)
        for t, callee, arg_idx, arg_type, value_id in observations:
            analysis.arg_struct_observations[ty(t)].append((callee, arg_idx, arg_type, value_id))
        for t in sinks:
            analysis.arg_typed_sink_typevars.add(ty(t))

        manager_counters = self._manager._variable_counters
        manager_counters["register"], manager_counters["stack"], manager_counters["constant"] = counters
        analysis.tv_manager._counter = tv_counter


def _tag_to_label(encoded: tuple):
    tag: LabelTag = encoded[0]
    if tag == LabelTag.ADD_N:
        return typevars.AddN(encoded[1])
    if tag == LabelTag.SUB_N:
        return typevars.SubN(encoded[1])
    if tag == LabelTag.CONVERT_TO:
        return typevars.ConvertTo(encoded[1])
    if tag == LabelTag.REINTERPRET_AS:
        return typevars.ReinterpretAs(encoded[1], encoded[2])
    if tag == LabelTag.HAS_FIELD:
        return typevars.HasField(encoded[1], encoded[2])
    if tag == LabelTag.LOAD:
        return typevars.Load()
    if tag == LabelTag.STORE:
        return typevars.Store()
    if tag == LabelTag.IS_ARRAY:
        return typevars.IsArray()
    raise AngrVariableRecoveryError(f"Unsupported label tag {tag!r}")
