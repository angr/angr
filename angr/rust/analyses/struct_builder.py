from __future__ import annotations

from collections import OrderedDict
from typing import TYPE_CHECKING

from archinfo import Endness

from angr import claripy
from angr.ailment.expression import Array, BinaryOp, BinaryOpKind, Const, Load, Struct, UnaryOp, UnaryOpKind
from angr.analyses.analysis import AnalysesHub, Analysis
from angr.rust.sim_type import RustSimStruct, RustSimTypeReference, RustSimTypeSlice
from angr.utils.ail import unwrap_stack_vvar_reference

if TYPE_CHECKING:
    from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass


class StructBuilder(Analysis):
    """Build Rust struct types from memory write patterns."""

    def __init__(self, context: OptimizationPass, strict=False):
        self.context = context
        self.pending_potential_structs = []
        self.strict = strict

    def _resolve_field(self, struct_ty, offset):
        offsets = struct_ty.offsets
        for name, field_ty in struct_ty.fields.items():
            field_offset = offsets[name]
            if offset == field_offset and field_ty.size > 0:
                return name, field_ty
            if isinstance(field_ty, RustSimStruct) and offsets[name] < offset < offsets[name] + field_ty.size // 8:
                return self._resolve_field(field_ty, offset - field_offset)
        return None, None

    def _truncate(self, data, bits):
        if bits < data.bits:
            if isinstance(data, Const):
                bv = claripy.BVV(data.value_int, data.bits)
                if self.project.arch.memory_endness == Endness.LE:
                    value = bv[bits - 1 : 0].concrete_value
                    leftover_value = bv[bv.size() - 1 : bits].concrete_value
                else:
                    value = bv[bv.size() - 1 : bv.size() - bits].concrete_value
                    leftover_value = bv[bv.size() - bits - 1 : 0].concrete_value
                leftover = Const(data.idx, leftover_value, bv.size() - bits, **data.tags)
                return Const(data.idx, value, bits, **data.tags), leftover
            if isinstance(data, Load) and isinstance(data.addr, UnaryOp) and data.addr.op == UnaryOpKind.Reference:
                size = bits // self.project.arch.byte_width
                leftover_size = (data.bits - bits) // self.project.arch.byte_width
                size_expr = Const(self.context.manager.next_atom(), size, data.addr.bits)
                leftover_addr = BinaryOp(
                    self.context.manager.next_atom(),
                    BinaryOpKind.Add,
                    (data.addr, size_expr),
                    signed=False,
                    bits=data.addr.bits,
                    **data.tags,
                )
                leftover = Load(
                    self.context.manager.next_atom(), leftover_addr, leftover_size, data.endness, **data.tags
                )
                new_data = Load(self.context.manager.next_atom(), data.addr, size, data.endness, **data.tags)
                return new_data, leftover
        return None, None

    def _fix_field_exprs(self, field_exprs, struct_ty):
        fixed_field_exprs = {}
        for offset in field_exprs:
            expr = field_exprs[offset]
            _, field_ty = self._resolve_field(struct_ty, offset)
            if field_ty and expr.size > field_ty.size // 8:
                new_expr, leftover = self._truncate(expr, field_ty.size)
                if new_expr is None:
                    return field_exprs
                fixed_field_exprs[offset] = new_expr
                fixed_field_exprs[offset + field_ty.size // 8] = leftover
            else:
                fixed_field_exprs[offset] = expr
        return fixed_field_exprs

    @staticmethod
    def _rebase_field_exprs(field_exprs, field_offset):
        rebased_field_exprs = {}
        for offset in field_exprs:
            if offset - field_offset >= 0:
                rebased_field_exprs[offset - field_offset] = field_exprs[offset]
        return rebased_field_exprs

    def _build_array(self, field_exprs, struct_ty) -> Array | None:
        ptr_offset = struct_ty.offsets.get("ptr", None) or struct_ty.offsets.get("data_ptr", None)
        len_offset = struct_ty.offsets.get("len", None) or struct_ty.offsets.get("length", None)
        if ptr_offset is None or len_offset is None or ptr_offset not in field_exprs or len_offset not in field_exprs:
            return None
        elements = []
        ptr_expr = field_exprs[ptr_offset]
        ele_ptr = struct_ty.fields.get("ptr", None) or struct_ty.fields.get("data_ptr", None)
        ele_ty = ele_ptr.pts_to
        len_expr = field_exprs[len_offset]
        if isinstance(len_expr, Const):
            if len_expr.value_int > 64:
                # That's insane
                return None
            if isinstance(ptr_expr, Const):
                for i in range(len_expr.value_int):
                    ele_expr = Const(
                        ptr_expr.idx,
                        ptr_expr.value + ele_ty.size // 8 * i,
                        ptr_expr.bits,
                        **{**ptr_expr.tags, "type": ele_ty},
                    )
                    elements.append(ele_expr)
            elif vvar := unwrap_stack_vvar_reference(ptr_expr):
                for i in range(len_expr.value_int):
                    ele_expr = self.context.new_stack_vvar(  # type:ignore
                        vvar.stack_offset + i * (ele_ty.size // 8), ele_ty.size, vvar.tags, record=False
                    )
                    # Looking for nested structs or struct references
                    if isinstance(ele_ty, RustSimTypeReference) and isinstance(ele_ty.pts_to, RustSimStruct):
                        self.pending_potential_structs.append((ele_expr, ele_ty.pts_to))
                    elif isinstance(ele_ty, RustSimStruct):
                        self.pending_potential_structs.append((ele_expr, ele_ty))
                    elements.append(ele_expr)
            else:
                return None
            return Array(0, elements, struct_ty.size)
        return None

    def build(self, field_exprs, struct_ty) -> Struct | Array | None:
        if field_exprs is None:
            return None
        field_exprs = self._fix_field_exprs(field_exprs, struct_ty)
        if isinstance(struct_ty, RustSimTypeSlice):
            # Special handling for RustSimTypeSlice type
            array = self._build_array(field_exprs, struct_ty)
            if array:
                return array
            if self.strict:
                return None
        fields = {}
        for field_name, field_ty in struct_ty.fields.items():
            field_offset = struct_ty.offsets[field_name]
            if isinstance(field_ty, RustSimStruct):
                field_struct = self.build(self._rebase_field_exprs(field_exprs, field_offset), field_ty)
                if field_struct is None:
                    return None
                fields[field_offset] = field_struct
            else:
                if field_offset in field_exprs:
                    fields[field_offset] = field_exprs[field_offset]
                elif self.strict:
                    return None
        fields = OrderedDict(sorted(fields.items(), key=lambda t: t[0]))
        return Struct(0, struct_ty.name, fields, struct_ty.offsets, struct_ty.size)


AnalysesHub.register_default("StructBuilder", StructBuilder)
