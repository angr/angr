# Utilities for merging the partial struct layouts that different functions recovered for the same value.
from __future__ import annotations

from collections.abc import Sequence

from angr.errors import AngrTypeError
from angr.sim_type import (
    SimStruct,
    SimType,
    SimTypeBottom,
    SimTypeChar,
    SimTypeFixedSizeArray,
    SimTypePointer,
    TypeRef,
)
from angr.utils.types import field_needs_packing


def _resolve(ty: SimType | None) -> SimType | None:
    """Resolve a TypeRef to the type that it refers to."""
    seen = set()
    while isinstance(ty, TypeRef):
        if id(ty) in seen:
            break
        seen.add(id(ty))
        ty = ty.ty
    return ty


def _byte_size(ty: SimType, arch) -> int | None:
    try:
        size = ty.size
    except (ValueError, AngrTypeError):
        return None
    if size is None:
        return None
    return size // arch.byte_width


def _pointee_fields(ptr_ty: SimType, arch) -> dict[int, SimType] | None:
    """
    Return the fields of the object that a pointer type points to, as a mapping from byte offsets to field types.

    We treat a pointer to a scalar as a single field at offset 0. A pointer to `void` or to a type without a size has no
    fields.

    :return: The mapping, or None if the type is not a pointer.
    """
    if not isinstance(ptr_ty, SimTypePointer):
        return None
    pts_to = _resolve(ptr_ty.pts_to)
    if pts_to is None or isinstance(pts_to, SimTypeBottom):
        return {}
    if isinstance(pts_to, SimStruct):
        fields: dict[int, SimType] = {}
        offsets = pts_to.offsets
        for name, field_ty in pts_to.fields.items():
            if name.startswith("padding_"):
                continue
            offset = offsets.get(name)
            if offset is None:
                continue
            resolved = _resolve(field_ty)
            if resolved is not None:
                fields[offset] = resolved
        return fields
    if _byte_size(pts_to, arch):
        return {0: pts_to}
    return {}


def _field_rank(ty: SimType) -> int:
    inner = _resolve(ty)
    if isinstance(inner, SimStruct):
        return 2
    if isinstance(inner, SimTypePointer):
        return 1
    return 0


def _best_field(candidates: list[SimType], arch) -> SimType:
    """
    Pick the best candidate type for a field.

    We prefer a larger type, then a struct over a pointer, and a pointer over a scalar.
    """
    return max(candidates, key=lambda t: (_byte_size(t, arch) or 0, _field_rank(t)))


def _resolve_overlaps(fields: dict[int, SimType], arch) -> dict[int, SimType]:
    """Drop each field that starts inside an earlier field."""
    chosen: dict[int, SimType] = {}
    covered_end = None
    for offset in sorted(fields):
        if covered_end is not None and offset < covered_end:
            continue
        field_ty = fields[offset]
        chosen[offset] = field_ty
        size = _byte_size(field_ty, arch) or 1
        covered_end = offset + size
    return chosen


def _array_element(fields: dict[int, SimType], arch) -> SimType | None:
    """
    Check if a layout is an array instead of a struct.

    A layout is an array when every field has the same scalar type and the fields are contiguous from offset 0.
    Two contiguous `char` fields are enough for an array, because they are usually a string. Wider scalar types need at
    least three contiguous fields, because a struct with two fields of the same type, such as `{int x; int y;}`, is
    common.

    :return: The element type, or None if the layout is not an array.
    """
    if len(fields) < 2:
        return None
    offsets = sorted(fields)
    if offsets[0] != 0:
        return None
    first = _resolve(fields[0])
    if first is None or isinstance(first, (SimStruct, SimTypePointer, SimTypeFixedSizeArray)):
        return None
    size = _byte_size(first, arch)
    if not size:
        return None
    first_repr = first.c_repr()
    for idx, offset in enumerate(offsets):
        if offset != idx * size:
            return None
        ty = _resolve(fields[offset])
        if ty is None or ty.c_repr() != first_repr or _byte_size(ty, arch) != size:
            return None
    if size > 1 and len(offsets) < 3:
        return None
    return first


def fill_struct(s: SimStruct, fields: dict[int, SimType], arch) -> None:
    """
    Fill an empty SimStruct at the given byte offsets, retaining natural alignment when the layout permits it.
    """
    next_offset = 0
    for offset in sorted(fields):
        if offset > next_offset:
            s.fields[f"padding_{next_offset:x}"] = SimTypeFixedSizeArray(
                SimTypeChar(signed=False).with_arch(arch), offset - next_offset
            ).with_arch(arch)
        field_ty = fields[offset].with_arch(arch)
        s.fields[f"field_{offset:x}"] = field_ty
        size = _byte_size(field_ty, arch)
        # Weak layouts may still contain overlapping accesses or fields of unknown size.
        if offset < next_offset or not size or field_needs_packing(field_ty, offset):
            s._pack = True
        next_offset = offset + (size or 1)


def _build_struct(fields: dict[int, SimType], arch, name: str | None) -> SimStruct:
    """Build a SimStruct from a mapping from byte offsets to field types."""
    s = SimStruct({}, name=name).with_arch(arch)
    fill_struct(s, fields, arch)
    return s


def pointer_to_layout(fields: dict[int, SimType], arch) -> SimTypePointer:
    """Build a pointer to a struct from a mapping from byte offsets to field types."""
    return SimTypePointer(_build_struct(fields, arch, None)).with_arch(arch)


def pointee_field_candidates(types: Sequence[SimType], arch) -> dict[int, list[SimType]]:
    """For the pointees of several pointer types, returns a dict of byte offsets -> the field types at the offsets."""
    collected: dict[int, list[SimType]] = {}
    for ty in types:
        fields = _pointee_fields(ty, arch)
        if not fields:
            continue
        for offset, field_ty in fields.items():
            collected.setdefault(offset, []).append(field_ty)
    return collected


def layout_of_candidates(collected: dict[int, list[SimType]], arch) -> dict[int, SimType]:
    """Pick the best candidate type at each offset, and drop each field that starts inside an earlier field."""
    best = {offset: _best_field(cands, arch) for offset, cands in collected.items()}
    return _resolve_overlaps(best, arch)


def union_pointer_struct_types(types: Sequence[SimType], arch, name: str | None = None) -> SimTypePointer | None:
    """
    Merge the partial struct layouts that different functions recovered for the same pointer value.

    Each input type should be a pointer to a struct or a pointer to a scalar. We merge the layouts by offset. At each
    offset we keep the best candidate type, and we drop each field that starts inside an earlier field.

    :param types: The pointer types to merge.
    :param arch:  The architecture.
    :param name:  The name of the merged struct.
    :return:      A pointer to the merged struct, a pointer to the element type if the merged layout is an array, or
                  None if the input types have no fields.
    """
    collected = pointee_field_candidates(types, arch)
    if not collected:
        return None

    resolved = layout_of_candidates(collected, arch)
    if not resolved:
        return None

    # the merged layout is an array, so we return a pointer to the element type
    element = _array_element(resolved, arch)
    if element is not None:
        return SimTypePointer(element).with_arch(arch)

    struct = _build_struct(resolved, arch, name)
    return SimTypePointer(struct).with_arch(arch)
