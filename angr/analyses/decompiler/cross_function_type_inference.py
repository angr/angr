from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from angr import ailment
from angr.ailment import Assignment
from angr.analyses.typehoon import typevars
from angr.errors import AngrTypeError
from angr.knowledge_plugins.variables.data_symbols import data_symbol_table
from angr.sim_type import (
    SimStruct,
    SimType,
    SimTypeBottom,
    SimTypeChar,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeShort,
    TypeRef,
)
from angr.sim_variable import SimMemoryVariable, SimStackVariable

from .struct_union import (
    fill_struct,
    layout_of_candidates,
    pointee_field_candidates,
    pointer_to_layout,
    union_pointer_struct_types,
)

# The maximum number of member structs of a union struct.
MAX_MEMBER_STRUCTS = 32

if TYPE_CHECKING:
    from angr import Project
    from angr.knowledge_base import KnowledgeBase
    from angr.knowledge_plugins.functions import Function
    from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal


@dataclass
class CrossFunctionInferenceState:
    """
    The evidence that cross-function type inference collects for one decompilation flavor.

    The evidence is shared by all functions in a knowledge base. We do not copy or serialize the evidence with the
    knowledge base.

    A union struct is a struct that we create by merging the struct layouts that several functions recovered for the
    same object. Union structs are named `ustruct_N`.
    The own layout of a function argument is the type that the function's own accesses give to the argument.
    A weak layout is a struct layout that we build from the constant offsets that a function accesses when Typehoon did
    not infer a struct. A weak layout can add members to a union struct, but we never create a union struct from weak
    layouts alone.

    The keys of most tables are tuples of a function address and an argument index.

    :ivar own_arg_layouts:           The own layout of each function argument.
    :ivar own_local_layouts:         The layouts recorded for each local value and each global variable. The key is a
                                     function address and an SSA value ID, or "global" and the address of a global
                                     variable.
    :ivar pushed_arg_unions:         The pointer to a union struct that callers pushed into each function argument.
    :ivar arg_downward_evidence:     The layouts that a function and its callees learned about each function argument.
    :ivar global_union_contributors: The callee arguments that received each global variable.
    :ivar union_struct_evidence:     The layouts that each union struct was built from.
    :ivar arg_accessed_fields:       The constant offsets that a function accesses through each function argument, and
                                     the size of the widest access in bits at each offset.
    :ivar arg_forward_targets:       The callee arguments that a function passes each function argument on to.
    :ivar arg_typed_sink_uses:       The function arguments that are passed to a typed pointer parameter of a function
                                     with a fixed prototype.
    :ivar weak_layouts:              The `id()` of each weak layout.
    :ivar weak_layout_cache:         The weak layout of each set of accessed fields.
    :ivar union_struct_layouts:      The name of the union struct of each layout signature.
    """

    own_arg_layouts: dict[tuple[int, int], SimType] = field(default_factory=dict)
    own_local_layouts: dict[tuple[int, int] | tuple[str, int], list[SimType]] = field(default_factory=dict)
    pushed_arg_unions: dict[tuple[int, int], SimTypePointer] = field(default_factory=dict)
    arg_downward_evidence: dict[tuple[int, int], list[SimType]] = field(default_factory=dict)
    global_union_contributors: dict[int, set[tuple[int, int]]] = field(default_factory=dict)
    union_struct_evidence: dict[str, list[SimType]] = field(default_factory=dict)
    arg_accessed_fields: dict[tuple[int, int], dict[int, int]] = field(default_factory=dict)
    arg_forward_targets: dict[tuple[int, int], set[tuple[int, int]]] = field(default_factory=dict)
    arg_typed_sink_uses: set[tuple[int, int]] = field(default_factory=set)
    weak_layouts: set[int] = field(default_factory=set)
    weak_layout_cache: dict[tuple, SimTypePointer] = field(default_factory=dict)
    union_struct_layouts: dict[tuple, str] = field(default_factory=dict)


class CrossFunctionTypeInference:
    """
    Cross-function type inference for struct pointers and global variables.

    Each function only accesses some members of a struct. We merge the struct layouts that a function and its callees
    recovered for the same value into one union struct, and we update the prototypes of the callees with the union
    struct.

    An instance works on one function. The evidence is in `CrossFunctionInferenceState`, which is stored in `kb.types`.
    """

    def __init__(self, project: Project, kb: KnowledgeBase, function: Function, flavor: str):
        self.project = project
        self.kb = kb
        self.function = function
        self.flavor = flavor
        states = kb.types._cross_function_inference  # pylint:disable=protected-access
        if flavor not in states:
            states[flavor] = CrossFunctionInferenceState()
        self._state = states[flavor]
        # the new member structs and the pointer types that each member struct was built from. The key is the `id()`
        # of the member struct.
        self._member_evidence: dict[int, tuple[SimStruct, list[SimTypePointer]]] = {}

    @staticmethod
    def _pointee_struct(ty) -> SimStruct | None:
        """Return the struct that a pointer type points to, or None if the type is not a pointer to a struct."""
        if not isinstance(ty, SimTypePointer):
            return None
        pts_to = ty.pts_to
        seen = set()
        while isinstance(pts_to, TypeRef) and id(pts_to) not in seen:
            seen.add(id(pts_to))
            pts_to = pts_to.ty
        return pts_to if isinstance(pts_to, SimStruct) else None

    @staticmethod
    def _struct_of(ty) -> SimStruct | None:
        """Return the struct behind a type or a TypeRef, or None if the type is not a struct."""
        seen = set()
        while isinstance(ty, TypeRef) and id(ty) not in seen:
            seen.add(id(ty))
            ty = ty.ty
        return ty if isinstance(ty, SimStruct) else None

    def _global_object_view(self, variable, current) -> bool:
        """
        Check if `current` is the type that this function gives to a global object that it accesses by value.

        `current` is either a struct or a scalar that is narrower than the global object. A function that only accesses
        the first member of a global struct sees the global object as a scalar, so we treat the scalar as the member at
        offset 0.
        """
        if current is None or isinstance(current, SimTypePointer):
            return False
        if self._struct_of(current) is not None:
            return True
        size = getattr(variable, "size", None)
        try:
            width = current.size // self.project.arch.byte_width if current.size else None
        except (ValueError, AngrTypeError):
            return False
        return width is not None and size is not None and size > width

    @staticmethod
    def _real_field_count(struct: SimStruct) -> int:
        """Return the number of fields that are not padding."""
        return sum(1 for name in struct.fields if not name.startswith("padding_"))

    def _struct_layout_signature(self, struct: SimStruct) -> tuple | None:
        """
        Return a signature of the field layout of a struct and of the structs that its fields point to. The signature
        does not include the names of the structs.
        """
        positions: dict[int, int] = {}
        layouts: list[tuple] = []

        def _walk(st: SimStruct) -> int:
            position = positions.get(id(st))
            if position is not None:
                return position
            position = positions[id(st)] = len(layouts)
            layouts.append(())
            offsets = st.offsets
            layout = []
            for fld_name, fld_ty in st.fields.items():
                offset = offsets.get(fld_name)
                if fld_name.startswith("padding_") or offset is None:
                    continue
                member = self._pointee_struct(fld_ty)
                if member is not None:
                    layout.append((offset, "", _walk(member)))
                else:
                    layout.append((offset, fld_ty.c_repr() if hasattr(fld_ty, "c_repr") else repr(fld_ty), -1))
            layouts[position] = tuple(sorted(layout))
            return position

        try:
            _walk(struct)
        except (ValueError, AngrTypeError):
            return None
        return tuple(layouts) if layouts[0] else None

    def pushed_union_for_argument(self, arg_idx: int) -> SimTypePointer | None:
        """
        Return the pointer to a union struct that callers pushed into an argument of this function.

        We return None if the union struct does not cover what this function accesses through the argument.
        """
        pushed = self._state.pushed_arg_unions.get((self.function.addr, arg_idx))
        if pushed is None:
            return None
        union_struct = self._pointee_struct(pushed)
        if union_struct is None or not self._is_minted_union_type(pushed):
            return None
        if not self._covers_own_layout(union_struct, self.function.addr, arg_idx):
            return None
        accessed = self._state.arg_accessed_fields.get((self.function.addr, arg_idx))
        if accessed and not self._union_covers_accesses(union_struct, accessed):
            return None
        return pushed

    def _global_manager(self):
        return self.kb.dec_variables.get_global_manager(self.flavor)

    @staticmethod
    def _is_global_variable(variable) -> bool:
        return isinstance(variable, SimMemoryVariable) and not isinstance(variable, SimStackVariable)

    def _global_content_observations(self, observations) -> dict:
        """
        Collect the call-site observations of arguments that are loaded from global pointers.

        An argument that is loaded from a global pointer has the type variable `base.load.<pointer bits>@0`, where
        `base` is the type variable of the global variable. We return a mapping from `base` to the observations.
        """
        out: dict = {}
        bits = self.project.arch.bits
        for tv, obs in observations.items():
            if not isinstance(tv, typevars.DerivedTypeVariable) or len(tv.labels) != 2:
                continue
            load, field = tv.labels
            if (
                isinstance(load, typevars.Load)
                and isinstance(field, typevars.HasField)
                and field.offset == 0
                and field.bits == bits
            ):
                out.setdefault(tv.type_var, []).extend(obs)
        return out

    def _minted_union_struct_names(self) -> set[str]:
        registry: dict[tuple, str] = self._state.union_struct_layouts
        return set(registry.values())

    def _expand_union_evidence(self, ty) -> list[SimType]:
        """Return the layouts that a union struct was built from."""
        struct = self._pointee_struct(ty)
        if struct is None:
            inner = ty.ty if isinstance(ty, TypeRef) else ty
            struct = inner if isinstance(inner, SimStruct) else None
        if struct is None or struct._name is None:  # pylint:disable=protected-access
            return []
        return list(self._state.union_struct_evidence.get(struct._name, ()))  # pylint:disable=protected-access

    def _is_minted_union_type(self, ty) -> bool:
        """Check if a type is a union struct or a pointer to a union struct."""
        struct = self._pointee_struct(ty)
        if struct is None:
            inner = ty.ty if isinstance(ty, TypeRef) else ty
            struct = inner if isinstance(inner, SimStruct) else None
        return struct is not None and struct._name in self._minted_union_struct_names()  # pylint:disable=protected-access

    def record_own_argument_layouts(self, arg_vvars, var_manager, vr=None) -> None:
        """
        Record the own layout of each argument of this function.

        We do not record a type that comes from the prototype or from a union struct that callers pushed, because such a
        type is not evidence from this function.

        Typehoon may infer a pointer to a scalar or to an array for an argument that this function accesses at constant
        offsets other than 0. For example, `a->x * a->y` and `a[4] * a[5]` are the same accesses. In this case we record
        a weak layout of the accessed offsets instead.
        """
        if not arg_vvars:
            return
        proto = self.function.get_prototype(self.flavor)
        pinned = proto is not None and self.function.is_prototype_args_groundtruth_for(self.flavor)
        for arg_idx, (_, variable) in arg_vvars.items():
            if vr is not None:
                accessed = self._accessed_fields(vr, variable)
                if accessed is None:
                    self._state.arg_accessed_fields.pop((self.function.addr, arg_idx), None)
                else:
                    self._state.arg_accessed_fields[(self.function.addr, arg_idx)] = accessed
                if any(tv in vr.arg_typed_sink_typevars for tv in vr.var_to_typevars.get(variable, ())):
                    self._state.arg_typed_sink_uses.add((self.function.addr, arg_idx))
                else:
                    self._state.arg_typed_sink_uses.discard((self.function.addr, arg_idx))
            if (
                pinned
                and proto is not None
                and arg_idx < len(proto.args)
                and self._pointee_struct(proto.args[arg_idx]) is not None
            ):
                continue
            if self.pushed_union_for_argument(arg_idx) is not None:
                continue
            ty = var_manager.get_variable_type(variable)
            if ty is None or self._is_minted_union_type(ty):
                continue
            if vr is not None and self._pointee_struct(ty) is None:
                accessed = self._accessed_member_layout(vr, variable)
                if accessed is not None:
                    ty = accessed
            self._state.own_arg_layouts[(self.function.addr, arg_idx)] = ty

    @staticmethod
    def _accessed_fields(vr, variable) -> dict[int, int] | None:
        """
        Collect the constant offsets at which this function loads from or stores to `variable`.

        :return: A mapping from each offset to the size of the widest access in bits, or None if this function accesses
                 `variable` as an array.
        """
        tvs = set(vr.var_to_typevars.get(variable, ()))
        fields: dict[int, int] = {}
        if not tvs:
            return fields
        for constraints in vr.type_constraints.values():
            for constraint in constraints:
                for side in (getattr(constraint, "sub_type", None), getattr(constraint, "super_type", None)):
                    if not isinstance(side, typevars.DerivedTypeVariable) or side.type_var not in tvs:
                        continue
                    if any(isinstance(label, typevars.IsArray) for label in side.labels):
                        # this function accesses the variable as an array
                        return None
                    if len(side.labels) != 2:
                        continue
                    access, field = side.labels
                    if not isinstance(access, (typevars.Load, typevars.Store)) or not isinstance(
                        field, typevars.HasField
                    ):
                        continue
                    if field.offset is None or field.bits is None or field.bits % 8 or field.bits > 64:
                        continue
                    fields[field.offset] = max(fields.get(field.offset, 0), field.bits)
        return fields

    def _accessed_member_layout(self, vr, variable) -> SimTypePointer | None:
        """
        Build a weak layout from the constant offsets at which this function accesses `variable`.

        :return: The weak layout, or None if this function only accesses offset 0 or accesses `variable` as an array.
        """
        fields = self._accessed_fields(vr, variable)
        if not fields or not any(offset != 0 for offset in fields):
            return None
        return self._weak_layout(fields)

    def _weak_layout(self, fields: dict[int, int]) -> SimTypePointer:
        """Return the weak layout for a mapping from offsets to access sizes in bits."""
        # we reuse one object for each distinct weak layout, because layouts are compared by identity
        key = tuple(sorted(fields.items()))
        cache = self._state.weak_layout_cache
        ptr = cache.get(key)
        if ptr is None:
            sized = {8: SimTypeChar, 16: SimTypeShort, 32: SimTypeInt, 64: SimTypeLongLong}
            layout: dict[int, SimType] = {
                offset: (sized[bits](signed=False) if bits in sized else SimTypeNum(bits, signed=False)).with_arch(
                    self.project.arch
                )
                for offset, bits in key
            }
            ptr = pointer_to_layout(layout, self.project.arch)
            cache[key] = ptr
            self._state.weak_layouts.add(id(ptr))
        return ptr

    def _covers_own_layout(self, union_struct: SimStruct, func_addr: int, arg_idx: int) -> bool:
        """
        Check if a union struct covers the own layout of a function argument.

        If the own layout is a struct that Typehoon inferred, the union struct must have every member of the own layout
        at the same offset with at least the same size.
        If the own layout is a weak layout, every accessed offset must fall inside a member of the union struct.
        """
        own = self._state.own_arg_layouts.get((func_addr, arg_idx))
        own_struct = self._pointee_struct(own)
        if own_struct is None:
            return True
        if id(own) not in self._state.weak_layouts:
            return self._layout_covers(union_struct, own_struct)
        offsets = own_struct.offsets
        accessed = {
            offsets[name]: (fld_ty.size or 8)
            for name, fld_ty in own_struct.fields.items()
            if not name.startswith("padding_") and name in offsets
        }
        return self._union_covers_accesses(union_struct, accessed)

    def _has_struct_evidence(self, func_addr: int, arg_idx: int, seen: set[tuple[int, int]] | None = None) -> bool:
        """
        Check if a function uses an argument as a pointer to a typed object.

        A function uses an argument as a pointer to a typed object when the function accesses the argument at a constant
        offset, or passes the argument to a typed pointer parameter of a function with a fixed prototype, such as the
        `char *` of strcmp. We also check the callees that the function passes the argument on to.

        A function that only passes the argument to a `void *` parameter, such as the `void *` of memcpy, may receive
        any object.
        """
        key = (func_addr, arg_idx)
        if self._state.arg_accessed_fields.get(key) or key in self._state.arg_typed_sink_uses:
            return True
        if seen is None:
            seen = set()
        if key in seen:
            return False
        seen.add(key)
        return any(self._has_struct_evidence(f, i, seen) for f, i in self._state.arg_forward_targets.get(key, ()))

    @staticmethod
    def _union_covers_accesses(union_struct: SimStruct, accessed: dict[int, int]) -> bool:
        """Check if every access in `accessed` falls inside one member of `union_struct` that is not padding."""
        spans = []
        offsets = union_struct.offsets
        for name, fld_ty in union_struct.fields.items():
            if name.startswith("padding_") or name not in offsets:
                continue
            size = fld_ty.size // 8 if fld_ty.size else 1
            spans.append((offsets[name], offsets[name] + size))
        return all(any(lo <= off and off + bits // 8 <= hi for lo, hi in spans) for off, bits in accessed.items())

    def _contributor_evidence(self, callee_addr: int, arg_idx: int, observed: SimType) -> list[SimType]:
        """
        Collect the layouts that a callee argument contributes to a union struct.

        We use the first item that exists in the following list.

        - The layouts that the callee and its callees learned about the argument, which are in `arg_downward_evidence`.
        - The own layout of the callee argument.
        - The type that is observed at the call site. If the type is a union struct, we use the layouts that the union
          struct was built from.

        We do not use the prototype of the callee. The prototype may have a union struct that another caller pushed, and
        that union struct describes the object of the other caller.
        """
        down = self._state.arg_downward_evidence.get((callee_addr, arg_idx))
        if down:
            evidence = list(down)
        else:
            own = self._state.own_arg_layouts.get((callee_addr, arg_idx))
            if own is not None:
                evidence = [own]
            elif self._is_minted_union_type(observed):
                evidence = self._expand_union_evidence(observed)
            else:
                evidence = [observed]
        # we also add the offsets that the callee accesses, so that the union struct covers them
        accessed = self._state.arg_accessed_fields.get((callee_addr, arg_idx))
        if accessed:
            weak = self._weak_layout(accessed)
            if all(x is not weak for x in evidence):
                evidence.append(weak)
        return evidence

    def _caller_evidence(self, variable, current, arg_vvars, contaminated: set[int]) -> list[SimType]:
        """
        Collect the layouts that the caller's own accesses give to a value.

        - If the value is an argument of the caller, we return its own layout and the layouts behind the union struct
          that the callers of this function pushed into the argument. The callers saw the same object, so their evidence
          must reach the callees that this function passes the argument on to.
        - If the value is a local variable whose type is a union struct, we return the layouts that the union struct was
          built from.
        - For any other local variable, we return its inferred type without the fields in `contaminated`. Typehoon
          copies the layouts of callee prototypes into the local variables that are passed to the callees, so these
          fields are not evidence from the caller.
        """
        if arg_vvars:
            for arg_idx, (_, arg_var) in arg_vvars.items():
                if arg_var is variable:
                    evidence = []
                    own = self._state.own_arg_layouts.get((self.function.addr, arg_idx))
                    if own is not None:
                        evidence.append(own)
                    # the union struct that callers pushed is either the current type of the argument or in
                    # `pushed_arg_unions`
                    known = {id(x) for x in evidence}
                    for pushed in (current, self.pushed_union_for_argument(arg_idx)):
                        if pushed is None or not self._is_minted_union_type(pushed):
                            continue
                        for layout in self._expand_union_evidence(pushed):
                            if id(layout) not in known:
                                evidence.append(layout)
                                known.add(id(layout))
                    return evidence
        if not isinstance(current, SimTypePointer):
            return []
        if self._is_minted_union_type(current):
            return self._expand_union_evidence(current)
        struct = self._pointee_struct(current)
        if struct is None or not contaminated:
            return [current]
        offsets = struct.offsets
        kept: dict[int, SimType] = {}
        for fld_name, fld_ty in struct.fields.items():
            if fld_name.startswith("padding_"):
                continue
            offset = offsets.get(fld_name)
            if offset is None or offset in contaminated:
                continue
            kept[offset] = fld_ty
        if not kept:
            return []
        return [pointer_to_layout(kept, self.project.arch)]

    def _unify_member_structs(self, union_struct: SimStruct, candidates: list[SimType]) -> None:
        """
        Replace the pointee of each field that points to a struct with a member struct.

        A member struct is a new struct that merges the structs to which the candidates point at the offset of the
        field. The structs of the candidates have per-function names such as `st_401000_0`, which would collide with
        the struct names of a later decompilation of the same function.
        """
        self._member_evidence = {}
        self._unify_members(union_struct, pointee_field_candidates(candidates, self.project.arch), {})

    def _unify_members(self, struct: SimStruct, collected: dict[int, list[SimType]], memo: dict) -> None:
        arch = self.project.arch
        offsets = struct.offsets
        for fld_name, fld_ty in list(struct.fields.items()):
            if fld_name.startswith("padding_") or not isinstance(fld_ty, SimTypePointer):
                continue
            pointers = [ty for ty in collected.get(offsets[fld_name], ()) if isinstance(ty, SimTypePointer)]
            # we also create a member struct when the field is a pointer to a scalar and another candidate points to
            # a struct
            if all(self._pointee_struct(ty) is None for ty in pointers):
                continue
            member = self._union_of_pointees(pointers, memo)
            struct.fields[fld_name] = SimTypePointer(
                member if member is not None else SimTypeBottom(label="void")
            ).with_arch(arch)

    def _union_of_pointees(self, pointers: list[SimTypePointer], memo: dict) -> SimType | None:
        """
        Merge the pointees of several pointer types into a member struct.

        :param memo: The merged type of each set of pointees.
        :return:     The member struct, a scalar type if the merged layout only has one scalar field at offset 0, or
                     None if the pointees do not have fields or the union struct has too many member structs.
        """
        arch = self.project.arch
        # we never use a union struct as the input of another union struct
        expanded: list[SimTypePointer] = []
        for ptr in pointers:
            evidence = self._expand_union_evidence(ptr) if self._is_minted_union_type(ptr) else []
            expanded.extend(x for x in evidence or [ptr] if isinstance(x, SimTypePointer))
        key = frozenset(
            id(struct) if (struct := self._pointee_struct(ptr)) is not None else ptr.c_repr()
            for ptr in expanded
            if not isinstance(ptr.pts_to, SimTypeBottom)
        )
        if key in memo:
            return memo[key]
        if len(memo) >= MAX_MEMBER_STRUCTS:
            return None
        collected = pointee_field_candidates(expanded, arch)
        fields = layout_of_candidates(collected, arch)
        if not fields:
            return None
        if len(fields) == 1 and 0 in fields and not isinstance(fields[0], SimTypePointer):
            # a struct with only one scalar field is a scalar
            memo[key] = fields[0]
            return fields[0]
        member = SimStruct({}, name=None, pack=True).with_arch(arch)
        memo[key] = member
        self._member_evidence[id(member)] = member, expanded
        fill_struct(member, fields, arch)
        self._unify_members(member, collected, memo)
        return member

    def _canonicalize_union_struct(self, union_struct: SimStruct) -> TypeRef:
        """
        Return the canonical TypeRef for a struct layout.

        We reuse an existing union struct if it has the same layout. Otherwise we register the given struct and its
        member structs in `kb.types` under new `ustruct_N` names.
        We only reuse union structs. A struct that the type translator or the user named may collide with per-function
        type names.
        """
        registry: dict[tuple, str] = self._state.union_struct_layouts

        signature = self._struct_layout_signature(union_struct)
        if signature is not None and signature in registry:
            existing_name = registry[signature]
            if existing_name in self.kb.types:
                existing = self.kb.types.get_own(existing_name)
                if isinstance(existing.ty, SimStruct):
                    return existing

        # we do not use `kb.types.unique_type_name()` because it may return random names
        ctr = len(registry)
        while f"ustruct_{ctr}" in self.kb.types:
            ctr += 1
        name = f"ustruct_{ctr}"
        union_struct._name = name  # pylint:disable=protected-access
        ref = TypeRef(name, union_struct).with_arch(self.project.arch)
        self.kb.types[name] = ref
        if signature is not None:
            registry[signature] = name

        for fld_name, fld_ty in list(union_struct.fields.items()):
            member = self._pointee_struct(fld_ty)
            if member is None or id(member) not in self._member_evidence:
                continue
            member_ref = self._canonicalize_union_struct(member)
            union_struct.fields[fld_name] = SimTypePointer(member_ref.ty).with_arch(self.project.arch)
            # record the layouts that the member struct was built from
            provenance = self._state.union_struct_evidence.setdefault(member_ref.name, [])
            known = {id(x) for x in provenance}
            provenance.extend(x for x in self._member_evidence[id(member)][1] if id(x) not in known)
        return ref

    def register_referenced_union_structs(self, var_manager, vr=None, solved_types=()) -> None:
        """
        Add the union structs that this function references to the type store of this function.

        The code generator declares the types in the type store of each function. Union structs are registered in
        `kb.types`, so we must also add them to the type store of this function.
        """
        registry: dict[tuple, str] = self._state.union_struct_layouts
        minted_names = set(registry.values())
        if not minted_names:
            return
        worklist: list = list(var_manager.variable_to_types.values())
        if vr is not None:
            global_manager = self._global_manager()
            worklist += [global_manager.get_variable_type(v) for v in vr.var_to_typevars if self._is_global_variable(v)]
        own_proto = self.function.get_prototype(self.flavor)
        if own_proto is not None:
            worklist += list(own_proto.args or ())
            worklist.append(own_proto.returnty)
        # the types of expressions come from the Typehoon solution
        worklist += list(solved_types)
        # type casts at call sites use the argument types of callees
        callgraph = self.kb.functions.callgraph
        if self.function.addr in callgraph:
            for callee_addr in callgraph.successors(self.function.addr):
                if self.kb.functions.contains_addr(callee_addr):
                    callee_proto = self.kb.functions.get_by_addr(callee_addr).get_prototype(self.flavor)
                    if callee_proto is not None:
                        worklist += list(callee_proto.args or ())
        # we also visit the types of struct fields, because a union struct may only be referenced by a field of another
        # struct
        seen: set[int] = set()
        while worklist:
            ty = worklist.pop()
            if ty is None:
                continue
            struct = self._pointee_struct(ty)
            if struct is None:
                inner = ty.ty if isinstance(ty, TypeRef) else ty
                struct = inner if isinstance(inner, SimStruct) else None
            if struct is None or id(struct) in seen:
                continue
            seen.add(id(struct))
            name = struct._name  # pylint:disable=protected-access
            if name in minted_names and name not in var_manager.types and name in self.kb.types:
                var_manager.types[name] = self.kb.types.get_own(name)
            worklist.extend(struct.fields.values())

    @staticmethod
    def _layouts_consistent(structs: list[SimStruct]) -> bool:
        """
        Check if several layouts can describe the same object.

        The fields that different layouts have at the same offset must have the same size, and no field may start inside
        a field of another layout.
        """
        spans: dict[int, int] = {}
        for struct in structs:
            offsets = struct.offsets
            for name, fld_ty in struct.fields.items():
                if name.startswith("padding_"):
                    continue
                offset = offsets.get(name)
                if offset is None:
                    continue
                size = fld_ty.size // 8 if fld_ty.size else 1
                if offset in spans:
                    if spans[offset] != size:
                        return False
                    continue
                for other_off, other_size in spans.items():
                    if other_off < offset < other_off + other_size or offset < other_off < offset + size:
                        return False
                spans[offset] = size
        return True

    def _union_of_evidence(self, candidates: list[SimType]) -> tuple[TypeRef, SimStruct] | None:
        """
        Merge the candidate layouts into a union struct.

        :return: The TypeRef and the struct of the union struct, or None if the candidate layouts do not make a struct.
        """
        # we never create a union struct from weak layouts alone
        weak = self._state.weak_layouts
        if not any(id(c) not in weak and self._pointee_struct(c) is not None for c in candidates):
            return None
        union = union_pointer_struct_types(candidates, self.project.arch)
        union_struct = self._pointee_struct(union)
        if union_struct is None:
            return None
        # a struct with only one field is a pointer to a scalar, so we do not create a union struct for it
        if self._real_field_count(union_struct) < 2:
            return None
        self._unify_member_structs(union_struct, candidates)
        canonical_ref = self._canonicalize_union_struct(union_struct)
        # record the layouts that the union struct was built from
        provenance = self._state.union_struct_evidence.setdefault(canonical_ref.name, [])
        known = {id(x) for x in provenance}
        for layout in candidates:
            if id(layout) not in known and not self._is_minted_union_type(layout):
                provenance.append(layout)
                known.add(id(layout))
        return canonical_ref, union_struct

    @staticmethod
    def value_sources(ail_graph) -> dict[int, set[int]]:
        """
        Collect the source values of every SSA value that is defined by a phi or by a copy of another SSA value.

        :return: A mapping from the ID of each SSA value to the IDs of its source values.
        """
        sources: dict[int, set[int]] = defaultdict(set)
        if ail_graph is None:
            return sources
        for block in ail_graph:
            for stmt in block.statements:
                if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, ailment.Expr.VirtualVariable)):
                    continue
                src = stmt.src
                if isinstance(src, ailment.Expr.Phi):
                    for _, vvar in src.src_and_vvars:
                        if vvar is not None:
                            sources[stmt.dst.varid].add(vvar.varid)
                elif isinstance(src, ailment.Expr.VirtualVariable):
                    sources[stmt.dst.varid].add(src.varid)
        return sources

    @staticmethod
    def _reaching_values(value_id: int, sources: dict[int, set[int]]) -> set[int]:
        """Return `value_id` and all SSA values that `value_id` may come from through phis and copies."""
        seen = {value_id}
        stack = [value_id]
        while stack:
            for src in sources.get(stack.pop(), ()):
                if src not in seen:
                    seen.add(src)
                    stack.append(src)
        return seen

    def _argument_derived_observations(self, observations, arg_vvars, value_sources) -> dict[int, list]:
        """
        Collect the call-site observations of values that come from an argument of this function.

        A value comes from an argument through phis and copies.

        :return: A mapping from the `id()` of each argument variable to the observations.
        """
        derived: dict[int, list] = defaultdict(list)
        if not value_sources or not arg_vvars:
            return derived
        arg_by_value = {vvar.varid: arg_var for vvar, arg_var in arg_vvars.values() if vvar is not None}
        for entries in observations.values():
            for entry in entries:
                value_id = entry[3]
                if not isinstance(value_id, int) or value_id in arg_by_value:
                    continue
                for src in self._reaching_values(value_id, value_sources):
                    arg_var = arg_by_value.get(src)
                    if arg_var is not None:
                        derived[id(arg_var)].append(entry)
        return derived

    def unify_callee_argument_structs(self, vr, var_manager, arg_vvars=None, value_sources=None) -> None:
        """
        Merge the partial struct layouts that this function and its callees recovered for the same value.

        For each value that this function passes to callees as a pointer argument, we merge the layouts from the
        callees' own accesses and the layout from this function's own accesses into one union struct. We set the union
        struct as the type of the variable in this function, and we update the prototypes of the callees with the union
        struct.
        We never use a union struct as the input of another union struct. We use the layouts that the union struct was
        built from instead.

        We group the observations by the SSA value that reaches the call site, and each SSA value gets its own union
        struct. Variable recovery may map several SSA values to the same variable. We only set the type of the variable
        when the union structs of these SSA values are consistent.
        """
        # we continue without observations, because this function may access a global variable that already has recorded
        # layouts
        observations = getattr(vr, "arg_struct_observations", None) or {}
        arch = self.project.arch
        global_content = self._global_content_observations(observations)
        arg_index = {id(arg_var): arg_idx for arg_idx, (_, arg_var) in (arg_vvars or {}).items()}
        derived = self._argument_derived_observations(observations, arg_vvars, value_sources)
        for variable, tvs in vr.var_to_typevars.items():
            is_global = self._is_global_variable(variable)
            groups: dict = {}
            per_tv = [(tv, list(observations.get(tv, ()))) for tv in tvs]
            if id(variable) in derived:
                # values that come from this argument are passed to callees under other variables, so we add their
                # observations to this argument
                per_tv.append((None, derived[id(variable)]))
            for tv, observed_here in per_tv:
                if is_global:
                    # the callees receive the value that is loaded from the global variable, so all call sites share one
                    # group
                    observed_here += [(a, i, t, ("global", variable.addr)) for a, i, t, _ in global_content.get(tv, ())]
                for callee_addr, arg_idx, simtype, value_id in observed_here:
                    key = value_id if value_id is not None else ("tv", tv)
                    group = groups.setdefault(key, {"observed": [], "contributors": [], "contaminated": set()})
                    group["contributors"].append((callee_addr, arg_idx))
                    if self._is_minted_union_type(simtype):
                        # the fields of a union struct that was pushed into this callee are not evidence. Typehoon also
                        # copies these fields into the local variable of the caller, so we record their offsets.
                        pushed = self._pointee_struct(simtype)
                        if pushed is not None:
                            group["contaminated"].update(
                                off for name, off in pushed.offsets.items() if not name.startswith("padding_")
                            )
                    group["observed"].extend(self._contributor_evidence(callee_addr, arg_idx, simtype))
            type_manager = self._global_manager() if is_global else var_manager
            current = type_manager.get_variable_type(variable)
            # for a global struct that is accessed by value, we merge the layouts in the same way and use the global
            # object as the pointee
            by_value = False
            if (
                is_global
                and current is not None
                and self._struct_of(current) is None
                and self._pointee_struct(current) is None
            ):
                # Typehoon inferred a scalar or an array for a global object that this function accesses at constant
                # offsets. For example, `g.x` and `g.y` are the same accesses as `g[0]` and `g[1]`. We use a weak layout
                # of the accessed offsets instead.
                accessed = self._accessed_member_layout(vr, variable)
                if accessed is not None:
                    by_value = True
                    current = accessed
            if (
                is_global
                and not by_value
                and current is not None
                and not isinstance(current, SimTypePointer)
                and self._global_object_view(variable, current)
            ):
                by_value = True
                current = SimTypePointer(self._struct_of(current) or current).with_arch(arch)
            if is_global and (("global", variable.addr) in self._state.own_local_layouts or by_value):
                # this global variable has recorded layouts or is accessed by value. We merge the layout of this
                # function into the recorded layouts, and we update every callee that received the global variable.
                group = groups.setdefault(
                    ("global", variable.addr), {"observed": [], "contributors": [], "contaminated": set()}
                )
                group["contributors"] += sorted(self._state.global_union_contributors.get(variable.addr, ()))
            if id(variable) in arg_index:
                self._state.arg_forward_targets[(self.function.addr, arg_index[id(variable)])] = {
                    contributor for group in groups.values() for contributor in group["contributors"]
                }
            if not groups:
                continue
            if id(variable) in arg_index:
                # record the layouts that this function and its callees learned about the argument. We exclude what
                # callers pushed.
                arg_idx = arg_index[id(variable)]
                own = self._state.own_arg_layouts.get((self.function.addr, arg_idx))
                down = [own] if own is not None else []
                known = {id(x) for x in down}
                for group in groups.values():
                    for layout in group["observed"]:
                        if id(layout) not in known:
                            down.append(layout)
                            known.add(id(layout))
                self._state.arg_downward_evidence[(self.function.addr, arg_idx)] = down
            unions: list[tuple[TypeRef, SimStruct, list[tuple[int, int]]]] = []
            for key, group in groups.items():
                candidates = list(group["observed"])
                # we also add the layouts from the caller's own accesses
                caller_evidence = self._caller_evidence(variable, current, arg_vvars, group["contaminated"])
                if isinstance(key, int) or is_global:
                    # we keep the layouts that earlier decompilations recorded for this value, because we cannot tell
                    # the caller's own fields apart after the variable gets a union struct type. For a global variable,
                    # we also record the layouts from callees.
                    record_key = ("global", variable.addr) if is_global else (self.function.addr, key)
                    recorded = self._state.own_local_layouts.setdefault(record_key, [])
                    known = {id(x) for x in recorded}
                    for layout in (caller_evidence + candidates) if is_global else caller_evidence:
                        if id(layout) not in known:
                            recorded.append(layout)
                            known.add(id(layout))
                    caller_evidence = list(recorded) if not is_global else []
                    if is_global:
                        candidates = list(recorded)
                candidates.extend(caller_evidence)
                if not candidates:
                    continue
                result = self._union_of_evidence(candidates)
                if result is None:
                    continue
                canonical_ref, union_struct = result
                unions.append((canonical_ref, union_struct, group["contributors"]))
            if not unions:
                continue

            # update the callees that received each value with the union struct of the value
            for canonical_ref, _, contributors in unions:
                if is_global:
                    self._state.global_union_contributors.setdefault(variable.addr, set()).update(contributors)
                self._propagate_arg_struct_to_callees(contributors, SimTypePointer(canonical_ref).with_arch(arch))

            # we only set the type of the variable when the union structs of all its values are consistent
            if len(unions) == 1:
                canonical_ref, union_struct, _ = unions[0]
            else:
                if not self._layouts_consistent([us for _, us, _ in unions]):
                    continue
                result = self._union_of_evidence([SimTypePointer(us).with_arch(arch) for _, us, _ in unions])
                if result is None:
                    continue
                canonical_ref, union_struct = result
            union_ptr = SimTypePointer(canonical_ref).with_arch(arch)

            # we keep the current type if it has more fields than the union struct, or if it already has every member of
            # the union struct
            current_struct = self._pointee_struct(current)
            if current_struct is not None and (
                self._real_field_count(current_struct) > self._real_field_count(union_struct)
                or self._layout_covers(current_struct, union_struct)
            ):
                continue

            type_manager.set_variable_type(variable, canonical_ref if by_value else union_ptr, all_unified=True)

    @staticmethod
    def _layout_covers(big: SimStruct, small: SimStruct) -> bool:
        """Check if `big` has every non-padding field of `small` at the same offset with at least the same size."""

        def sizes(struct: SimStruct) -> dict[int, int]:
            offsets = struct.offsets
            out: dict[int, int] = {}
            for name, fld_ty in struct.fields.items():
                if name.startswith("padding_") or offsets.get(name) is None:
                    continue
                out[offsets[name]] = fld_ty.size // 8 if fld_ty.size else 1
            return out

        big_sizes = sizes(big)
        return all(offset in big_sizes and big_sizes[offset] >= size for offset, size in sizes(small).items())

    def _propagate_arg_struct_to_callees(self, contributors: list[tuple[int, int]], union_ptr: SimTypePointer) -> None:
        """
        Update the argument types in the prototypes of callees with the union struct.

        We only update a callee argument when the union struct covers the own layout of the callee argument. Otherwise
        the callee would lose the fields that are missing from the union struct.
        """
        union_struct = self._pointee_struct(union_ptr)
        if union_struct is None:
            return
        union_count = self._real_field_count(union_struct)
        for callee_addr, arg_idx in set(contributors):
            if not self.kb.functions.contains_addr(callee_addr):
                continue
            callee = self.kb.functions.get_by_addr(callee_addr)
            proto = callee.get_prototype(self.flavor)
            if proto is None or arg_idx >= len(proto.args):
                continue
            if not callee.is_prototype_refinable_for(self.flavor):
                continue
            # a callee that does not use the argument as a pointer to a typed object may receive any object
            if not self._has_struct_evidence(callee_addr, arg_idx):
                continue
            if not self._covers_own_layout(union_struct, callee_addr, arg_idx):
                continue
            # every offset that the callee accesses must fall inside a member of the union struct
            accessed = self._state.arg_accessed_fields.get((callee_addr, arg_idx))
            if accessed and not self._union_covers_accesses(union_struct, accessed):
                continue
            existing_struct = self._pointee_struct(proto.args[arg_idx])
            if existing_struct is not None:
                count = self._real_field_count(existing_struct)
                if count > union_count or (count == union_count and existing_struct.name == union_struct.name):
                    continue
                if count == union_count and self._layout_covers(existing_struct, union_struct):
                    signature = self._struct_layout_signature(existing_struct)
                    if signature is not None and self._state.union_struct_layouts.get(signature) == union_struct.name:
                        continue
                    # Recursive members may be shared differently after merging identical structs.
                    inputs = [
                        ty for ty in self._expand_union_evidence(union_ptr) if id(ty) not in self._state.weak_layouts
                    ]
                    if inputs and all(self._pointee_struct(ty) == existing_struct for ty in inputs):
                        continue
            self._state.pushed_arg_unions[(callee_addr, arg_idx)] = union_ptr
            new_args = list(proto.args)
            new_args[arg_idx] = union_ptr
            callee.set_prototype(
                self.flavor,
                SimTypeFunction(new_args, proto.returnty, arg_names=proto.arg_names, variadic=proto.variadic).with_arch(
                    self.project.arch
                ),
            )

    def populate_global_variables(self, global_manager: VariableManagerInternal) -> None:
        """
        Populate a global variable manager with the boundaries of known global data objects, so that variable recovery
        groups accesses landing inside the same object.
        """
        table = data_symbol_table(self.project.loader.main_object)
        global_manager.add_data_symbol_variables(table, sized_only=True)
