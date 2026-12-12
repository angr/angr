# pylint:disable=bad-builtin
from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.errors import AngrRuntimeError
from angr.sim_type import (
    SimStruct,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeInt,
    SimTypeLongLong,
    SimTypePointer,
    SimTypeShort,
)
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable, SimVariable

from .simple_solver import SimpleSolver
from .translator import TypeTranslator
from .typeconsts import Array, BottomType, Float, Int, Pointer, Struct, TopType, TypeConstant
from .typevars import Add, DerivedTypeVariable, Equivalence, Sub, Subtype, TypeVariable, TypeVariableManager

if TYPE_CHECKING:
    from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
    from angr.sim_type import SimType

    from .typevars import TypeConstraint


class Typehoon(Analysis):
    """
    A spiritual tribute to the long-standing typehoon project that @jmg (John Grosen) worked on during his days in the
    angr team. Now I feel really bad of asking the poor guy to work directly on VEX IR without any fancy static analysis
    support as we have right now...

    Typehoon analysis implements a pushdown system that simplifies and solves type constraints. Our type constraints are
    largely an implementation of the paper Polymorphic Type Inference for Machine Code by Noonan, Loginov, and Cok from
    GrammaTech (with missing functionality support and bugs, of course). Type constraints are collected by running
    VariableRecoveryFast (maybe VariableRecovery later as well) on a function, and then solved using this analysis.

    User may specify ground truth, which will override all types at certain program points during constraint solving.
    """

    def __init__(
        self,
        constraints,
        func_var,
        ground_truth=None,
        var_mapping: dict[SimVariable, set[TypeVariable]] | None = None,
        must_struct: set[TypeVariable] | None = None,
        stackvar_max_sizes: dict[TypeVariable, int] | None = None,
        stack_offset_tvs: dict[int, TypeVariable] | None = None,
        constraint_set_degradation_threshold: int = 150,
        type_translator: TypeTranslator | None = None,
        tv_manager: TypeVariableManager | None = None,
    ):
        """

        :param constraints:
        :param ground_truth:        A set of SimType-style solutions for some or all type variables. They will be
                                    respected during type solving.
        :param var_mapping:
        :param must_struct:
        """

        self.func_var: TypeVariable = func_var
        self._constraints: dict[TypeVariable, set[TypeConstraint]] = constraints
        self._ground_truth: dict[TypeVariable, SimType] | None = ground_truth
        self._var_mapping = var_mapping
        self._must_struct = must_struct
        self._stackvar_max_sizes = stackvar_max_sizes if stackvar_max_sizes is not None else {}
        self._stack_offset_tvs = stack_offset_tvs if stack_offset_tvs is not None else {}
        self._constraint_set_degradation_threshold = constraint_set_degradation_threshold
        self._type_translator = type_translator if type_translator is not None else TypeTranslator(self.project.arch)
        self.tv_manager = tv_manager if tv_manager is not None else TypeVariableManager(0x1337)

        self.bits = self.project.arch.bits
        self.solution = None
        self.structs = None
        self.simtypes_solution = None

        # stats
        self.processed_constraints_count: int = 0
        self.eqclass_constraints_count: list[int] = []

        # import pprint
        # pprint.pprint(self._var_mapping)
        # pprint.pprint(self._constraints)
        self._analyze()
        # pprint.pprint(self.solution)

    #
    # Public methods
    #

    def update_variable_types(
        self,
        func_addr: int | str,
        var_to_typevars: dict[SimVariable, set[TypeVariable]],
        stack_offset_tvs: dict[int, TypeVariable] | None = None,
        flavor: str | None = None,
    ) -> None:
        """
        :param flavor:  The decompilation flavor whose global manager receives the types when func_addr is "global".
        """
        if not self.simtypes_solution:
            return

        manager = self._variable_manager_for(func_addr, flavor)
        manual = manager.variables_with_manual_types
        if stack_offset_tvs and func_addr != "global":
            # The stack variables at one offset are versions of one variable. A version without a type variable takes
            # the type of the stack offset, like the versions with type variables.
            typed_offsets = {var.offset for var in var_to_typevars if isinstance(var, SimStackVariable)}
            var_to_typevars = dict(var_to_typevars)
            for var in manager.get_variables(sort="stack"):
                if var.offset in stack_offset_tvs and var.offset in typed_offsets:
                    var_to_typevars.setdefault(var, set())
        for var, typevars in var_to_typevars.items():
            if var in manual:
                # a type an analysis or the user set is ground truth; the solution never replaces it
                continue
            # if the variable is a stack variable, does the stack offset have any corresponding type variable?
            typevars_list = sorted(typevars, key=lambda tv: tv.idx)
            if stack_offset_tvs and isinstance(var, SimStackVariable) and var.offset in stack_offset_tvs:
                typevars_list.append(stack_offset_tvs[var.offset])

            type_candidates: list[SimType] = []
            for typevar in typevars_list:
                type_ = self.simtypes_solution.get(typevar, None)
                # print("{} -> {}: {}".format(var, typevar, type_))
                # Hack: if a global address is of a pointer type and it is not an array, we unpack the type
                if (
                    func_addr == "global"
                    and isinstance(type_, SimTypePointer)
                    and not isinstance(type_.pts_to, SimTypeArray)
                ):
                    type_ = type_.pts_to
                if type_ is not None:
                    type_candidates.append(type_)

            # determine the best type - this logic can be made better!
            if not type_candidates:
                continue
            if len(type_candidates) > 1:
                types_by_size: dict[int, list[SimType]] = defaultdict(list)
                for t in type_candidates:
                    if t.size is not None:
                        types_by_size[t.size].append(t)
                if not types_by_size:
                    # we only have BOT and TOP? damn
                    the_type = type_candidates[0]
                else:
                    max_size = max(types_by_size.keys())
                    widest = types_by_size[max_size]
                    # The declaration of the variable shows an array or a struct before a scalar, so a variable that
                    # is as wide as the array or the struct at its stack offset takes that type.
                    composite = [
                        t for t in widest if isinstance(t, SimStruct) or (isinstance(t, SimTypeArray) and t.length != 1)
                    ]
                    the_type = composite[0] if composite else widest[0]
            else:
                the_type = type_candidates[0]

            if func_addr != "global":
                the_type = self._flatten_pointer_to_array(the_type, self.project.arch)
                one_object = isinstance(the_type, SimTypeArray) and the_type.length == 1
                if one_object:
                    # C11 6.5.6p7 treats an object as an array of length one
                    the_type = the_type.elem_type

                the_type = self._at_least_variable_sized(var, the_type, self.project.arch)
                var_bits = (var.size or 0) * self.project.arch.byte_width
                if one_object and the_type.size and the_type.size < var_bits:
                    # The object only covers the leading bytes of the variable, so the type of the variable is unknown
                    the_type = SimTypeBottom().with_arch(self.project.arch)

            name = the_type.name if isinstance(the_type, SimStruct) else None
            if func_addr == "global" and isinstance(the_type, SimStruct) and isinstance(var, SimMemoryVariable):
                # struct names are per-function and may collide in the global variable manager. We name the struct after
                # the global variable and update the existing definition.
                name = f"struct_{var.name}" if getattr(var, "name", None) else f"struct_{var.addr:x}"
                if name in manager.types:
                    manager.types.get_own(name).type = the_type
            manager.set_variable_type(var, the_type, name=name)

    def update_generated_structs(self, func_addr: int) -> None:
        """
        Update the generated structs that an earlier type inference on the same function stored in the variable manager.
        The numbers in struct names start from 0 in each type inference, so the name of a stored struct may now belong
        to a struct with other fields.
        """
        manager = self._variable_manager_for(func_addr, None)
        for tc, struct in (self.structs or {}).items():
            if tc.name is None and isinstance(struct, SimStruct):
                manager.update_struct_type(struct)

    def _global_object_sizes(self) -> dict[TypeVariable, int]:
        """
        For global variables with symbols, returns a dict of global variable typevars -> the sizes of the gloval variables.
        """
        sizes: dict[TypeVariable, int] = {}
        if self._var_mapping is None:
            return sizes
        for var, tvs in self._var_mapping.items():
            if not isinstance(var, SimMemoryVariable) or isinstance(var, SimStackVariable):
                continue
            if not isinstance(var.addr, int):
                continue
            symbol = self.project.loader.find_symbol(var.addr)
            if symbol is not None and symbol.size:
                for tv in tvs:
                    sizes[tv] = symbol.size
        return sizes

    @staticmethod
    def _at_least_variable_sized(var: SimVariable, the_type: SimType, arch) -> SimType:
        """
        Widen a char type or a short type to the integer type of the size of the variable when the variable is wider.

        We do not change wider integer types, because the ABI passes an int in a 64-bit register.
        """
        if not isinstance(the_type, (SimTypeChar, SimTypeShort)) or not var.size:
            return the_type
        if the_type.size is None or the_type.size >= var.size * arch.byte_width:
            return the_type
        wider = {16: SimTypeShort, 32: SimTypeInt, 64: SimTypeLongLong}.get(var.size * arch.byte_width)
        if wider is None:
            return the_type
        return wider(signed=the_type.signed).with_arch(arch)

    def _variable_manager_for(self, func_addr: int | str, flavor: str | None) -> VariableManagerInternal:
        if func_addr == "global":
            return self.kb.variables.get_global_manager(flavor)
        return self.kb.variables[func_addr]

    @staticmethod
    def _flatten_pointer_to_array(ty: SimType, arch) -> SimType:
        """
        Flatten a pointer-to-array type (``T(*)[N]``) into a pointer to the array's element type (``T*``).

        Function-scope variables hold pointer *values*; a pointer-to-array solution would be declared in C
        with the pointer level dropped (see ``SimTypePointer.c_repr``), yielding an array declaration that is
        not assignable. Only global variables, which denote the array objects themselves, may keep the
        pointer-to-array form.
        """
        while isinstance(ty, SimTypePointer) and isinstance(ty.pts_to, SimTypeArray):
            ty = SimTypePointer(ty.pts_to.elem_type).with_arch(arch)
        return ty

    def pp_constraints(self) -> None:
        """
        Pretty-print constraints between *variables* using the variable mapping.
        """
        if self._var_mapping is None:
            raise ValueError("Variable mapping does not exist.")

        typevar_to_var = {}
        for k, typevars in self._var_mapping.items():
            for tv in typevars:
                typevar_to_var[tv] = k

        print(f"### {sum(map(len, self._constraints.values()))} constraints")
        for func_var in self._constraints:
            print(f"{func_var}:")
            lst = []
            for constraint in self._constraints[func_var]:
                lst.append("    " + constraint.pp_str(typevar_to_var))
            lst = sorted(lst)
            print("\n".join(lst))
        print("### end of constraints ###")

    def pp_solution(self) -> None:
        """
        Pretty-print solutions using the variable mapping.
        """
        if self._var_mapping is None:
            raise ValueError("Variable mapping does not exist.")
        if self.solution is None:
            raise AngrRuntimeError("Please run type solver before calling pp_solution().")

        typevar_to_var = {}
        for k, typevars in self._var_mapping.items():
            for tv in typevars:
                typevar_to_var[tv] = k

        print(f"### {len(self.solution)} solutions")
        for typevar in sorted(self.solution.keys(), key=str):
            sol = self.solution[typevar]
            var_and_typevar = f"{typevar_to_var[typevar]} ({typevar})" if typevar in typevar_to_var else typevar
            print(f"    {var_and_typevar} -> {sol}")
        for stack_off, tv in self._stack_offset_tvs.items():
            print(f"    stack_{stack_off:#x} ({tv}) -> {self.solution[tv]}")
        print("### end of solutions ###")

    #
    # Private methods
    #

    def _analyze(self):
        # convert ground truth into constraints
        if self._ground_truth:
            translator = self._type_translator
            for tv, sim_type in self._ground_truth.items():
                self._constraints[self.func_var].add(Equivalence(tv, translator.simtype2tc(sim_type)))

        # self.pp_constraints()

        # the solver rewrites constraints in place; collect the FP bounds first
        fp_bounds = self._sole_fp_bounds()
        self._solve()
        self._prefer_fp_for_conflicts(fp_bounds)
        self._specialize()
        self._translate_to_simtypes()

        # apply ground truth
        if self._ground_truth and self.simtypes_solution is not None:
            self.simtypes_solution.update(self._ground_truth)

        # self.pp_solution()

    @staticmethod
    def _resolve_derived(tv: TypeVariable | DerivedTypeVariable) -> TypeVariable:
        return tv.type_var if isinstance(tv, DerivedTypeVariable) else tv

    def _solve(self):
        typevars = {self.func_var: set()}
        if self._var_mapping:
            for variable_typevars in self._var_mapping.values():
                typevars[self.func_var] |= variable_typevars
            typevars[self.func_var] |= set(self._stack_offset_tvs.values())
        else:
            # collect type variables from constraints
            for constraint in self._constraints[self.func_var]:
                if isinstance(constraint, Subtype):
                    if isinstance(constraint.sub_type, TypeVariable):
                        typevars[self.func_var].add(self._resolve_derived(constraint.sub_type))
                    if isinstance(constraint.super_type, TypeVariable):
                        typevars[self.func_var].add(self._resolve_derived(constraint.super_type))

        solver = SimpleSolver(
            self.bits,
            self._constraints,
            typevars,
            stackvar_max_sizes=self._stackvar_max_sizes,
            constraint_set_degradation_threshold=self._constraint_set_degradation_threshold,
            tv_manager=self.tv_manager,
            global_object_sizes=self._global_object_sizes(),
        )
        self.solution = solver.solution
        self.processed_constraints_count = solver.processed_constraints_count
        self.eqclass_constraints_count = solver.eqclass_constraints_count

    def _sole_fp_bounds(self) -> dict[TypeVariable, Float]:
        """
        Type variables whose only type-constant bound is a single sized FP type and that are never used as an address
        (the base of a load, store or field, or an operand of an addition or subtraction).
        """
        const_bounds: dict[TypeVariable, set[TypeConstant]] = defaultdict(set)
        address_tvs: set[TypeVariable] = set()
        for constraints in self._constraints.values():
            for c in constraints:
                if isinstance(c, (Add, Sub)):
                    address_tvs |= {t for t in (c.type_0, c.type_1, c.type_r) if type(t) is TypeVariable}
                    continue
                if not isinstance(c, Subtype):
                    continue
                for t in (c.sub_type, c.super_type):
                    if isinstance(t, DerivedTypeVariable) and isinstance(t.type_var, TypeVariable):
                        address_tvs.add(t.type_var)
                if isinstance(c.sub_type, TypeConstant) and type(c.super_type) is TypeVariable:
                    const_bounds[c.super_type].add(c.sub_type)
                elif isinstance(c.super_type, TypeConstant) and type(c.sub_type) is TypeVariable:
                    const_bounds[c.sub_type].add(c.super_type)
        result = {}
        for tv, bounds in const_bounds.items():
            if tv in address_tvs:
                continue
            bounds = {b for b in bounds if not isinstance(b, (TopType, BottomType))}
            if len(bounds) == 1 and isinstance(fp := next(iter(bounds)), Float) and fp.SIZE is not None:
                result[tv] = fp
        return result

    def _prefer_fp_for_conflicts(self, fp_bounds: dict[TypeVariable, Float]) -> None:
        """
        A variable whose only type-constant bound is one FP type, but whose solution is TOP or an integer of another
        width, holds FP values: the conflict came in through other variables (e.g. a struct field punned as a pointer,
        an integer and a double). Keep the FP type instead of an integer type, which would convert every value stored
        in it.
        """
        assert self.solution is not None
        for tv, fp in fp_bounds.items():
            sol = self.solution.get(tv)
            if sol is None or isinstance(sol, Float):
                continue
            if isinstance(sol, TopType) or (
                isinstance(sol, (Int, Pointer)) and sol.SIZE is not None and sol.SIZE != fp.SIZE
            ):
                self.solution[tv] = fp

    def _specialize(self):
        """
        Heuristics to make types more natural and more readable.

        - structs where every element is of the same type will be converted to an array of that element type.
        """

        if not self.solution:
            return

        memo: set[int] = set()
        for tv in list(self.solution.keys()):
            if self._must_struct and tv in self._must_struct:
                continue
            sol = self.solution[tv]
            specialized = self._specialize_struct(sol, memo=memo)
            if specialized is not None:
                self.solution[tv] = specialized

        # special handling for function argument types; replace ptr(array[N]) with ptr(element)
        if self._var_mapping is not None:
            for v, tvs in self._var_mapping.items():
                if (
                    isinstance(v, (SimRegisterVariable, SimStackVariable))
                    and isinstance(v.ident, str)
                    and v.ident.startswith("arg_")
                ):
                    for tv in tvs:
                        sol = self.solution.get(tv, None)
                        if sol is None:
                            continue
                        if isinstance(sol, Pointer) and isinstance(sol.basetype, Array):
                            self.solution[tv] = sol.__class__(sol.basetype.element)

    def _specialize_struct(self, tc, memo: set[int] | None = None):
        if isinstance(tc, Pointer):
            # Only pointers recurse. Track them by identity: hashing one walks its entire pointee graph.
            # Leave failed attempts in the memo, but allow every alias of a successful one to specialize.
            if memo is None:
                memo = set()
            if id(tc) in memo:
                return None
            memo.add(id(tc))
            specialized = self._specialize_struct(tc.basetype, memo=memo)
            if specialized is None:
                return None
            memo.remove(id(tc))
            return tc.new(specialized)

        if isinstance(tc, Struct) and tc.is_cppclass:
            # C++ classes have known layouts and identities; never specialize them away
            return None

        if isinstance(tc, Struct) and tc.fields and min(tc.fields) >= 0:
            offsets: list[int] = sorted(tc.fields.keys())  # get a sorted list of offsets
            offset0 = offsets[0]
            field0: TypeConstant = tc.fields[offset0]

            if len(tc.fields) == 1 and 0 in tc.fields:
                return field0

            # are all fields the same? (a named struct keeps its shape: an interface value is two pointers, not an
            # array of two)
            if (
                len(tc.fields) > 1
                and not tc.name
                and not self._is_pointer_to(field0, tc)
                and all(tc.fields[off] == field0 for off in offsets)
            ):
                # are all fields aligned properly?
                try:
                    alignment = field0.size
                except NotImplementedError:
                    alignment = 1
                if alignment <= 0:
                    return None
                if all(off % alignment == 0 for off in offsets):
                    # yeah!
                    max_offset = offsets[-1]
                    field0_size = 1
                    if not isinstance(field0, TopType):
                        try:
                            field0_size = field0.size
                        except NotImplementedError:
                            field0_size = 1
                    count = (max_offset + field0_size) // alignment
                    return Array(field0, count=count)

        return None

    @staticmethod
    def _is_pointer_to(pointer_to: TypeConstant, base_type: TypeConstant) -> bool:
        return isinstance(pointer_to, Pointer) and pointer_to.basetype == base_type

    def _translate_to_simtypes(self):
        """
        Translate solutions in type variables to solutions in SimTypes.
        """

        if not self.solution:
            return

        simtypes_solution = {}
        translator = self._type_translator
        needs_backpatch = set()

        for tv, sol in self.solution.items():
            simtypes_solution[tv], has_nonexistent_ref = translator.tc2simtype(sol)
            if has_nonexistent_ref:
                needs_backpatch.add(tv)

        # back patch
        for tv in needs_backpatch:
            translator.backpatch(simtypes_solution[tv], simtypes_solution)

        self.simtypes_solution = simtypes_solution
        self.structs = translator.structs


AnalysesHub.register_default("Typehoon", Typehoon)
