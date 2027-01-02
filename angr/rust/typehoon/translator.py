from __future__ import annotations

from angr import sim_type
from angr.analyses.typehoon import typeconsts
from angr.analyses.typehoon.translator import SimTypeTempRef, TypeTranslator
from angr.analyses.typehoon.typeconsts import IntVar, TypeConstant
from angr.rust.sim_type import (
    EnumVariant,
    RustSimEnum,
    RustSimStruct,
    RustSimType,
    RustSimTypeArray,
    RustSimTypeInt,
    RustSimTypeOption,
    RustSimTypeReference,
    RustSimTypeResult,
    RustSimTypeSize,
)
from angr.sim_type import SimTypeNum


class RustSimTypeTempRef(RustSimType, SimTypeTempRef):
    """Temporary reference to an unresolved type variable during translation."""

    def repr(self, name=None, full=0, memo=None, indent=0):
        return "<RustSimTypeTempRef>"


class RustTypeTranslator(TypeTranslator):
    """
    Bidirectional translator between Rust SimTypes and type constants.

    - tc2simtype / concretize: TypeConstant -> RustSimType
    - simtype2tc / lift: RustSimType -> TypeConstant
    """

    # ----------------------------------------------------------------
    # TypeConstant -> RustSimType (tc2simtype direction)
    # ----------------------------------------------------------------

    def _translate_Pointer(self, tc):
        if isinstance(tc.basetype, typeconsts.BottomType):
            internal = sim_type.SimTypeBottom(label="void").with_arch(self.arch)
        else:
            internal = self._tc2simtype(tc.basetype)
        return RustSimTypeReference(internal).with_arch(self.arch)

    def _translate_Int8(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=8, signed=False).with_arch(self.arch)

    def _translate_Int16(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=16, signed=False).with_arch(self.arch)

    def _translate_Int24(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=24, signed=False).with_arch(self.arch)

    def _translate_SInt24(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=24, signed=True).with_arch(self.arch)

    def _translate_UInt24(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=24, signed=False).with_arch(self.arch)

    def _translate_Int32(self, tc):
        return RustSimTypeInt(size=32, signed=False).with_arch(self.arch)

    def _translate_Int64(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=64, signed=False).with_arch(self.arch)

    def _translate_Int128(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=128, signed=False).with_arch(self.arch)

    def _translate_SInt8(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=8, signed=True).with_arch(self.arch)

    def _translate_SInt16(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=16, signed=True).with_arch(self.arch)

    def _translate_SInt32(self, tc):
        return RustSimTypeInt(size=32, signed=True).with_arch(self.arch)

    def _translate_SInt64(self, tc):  # type: ignore[override]
        return RustSimTypeInt(size=64, signed=True).with_arch(self.arch)

    def _translate_IntVar(self, tc: IntVar):
        return RustSimTypeInt(size=tc.size, signed=False).with_arch(self.arch)

    def _translate_Array(self, tc: typeconsts.Array):
        elem_type = self._tc2simtype(tc.element)
        return RustSimTypeArray(elem_type, tc.count).with_arch(self.arch)

    def _translate_Struct(self, tc):
        if tc in self.structs:
            return self.structs[tc]

        name = tc.name or self.struct_name()

        s = RustSimStruct({}, name=name).with_arch(self.arch)
        self.structs[tc] = s

        next_offset = 0
        for offset, typ in sorted(tc.fields.items(), key=lambda item: item[0]):
            if offset > next_offset and tc.name is None:
                # we need padding!
                # If struct's name is known, do not pad
                padding_size = offset - next_offset
                s.fields[f"padding_{next_offset}"] = RustSimTypeArray(
                    RustSimTypeInt(size=8, signed=False).with_arch(self.arch), padding_size
                ).with_arch(self.arch)

            translated_type = self._tc2simtype(typ)

            if isinstance(translated_type, sim_type.SimTypeBottom):
                translated_type = RustSimTypeInt(self.arch.bytes * self.arch.byte_width).with_arch(self.arch)

            field_name = f"field_{offset:x}"
            if tc.field_names and offset in tc.field_names:
                field_name = tc.field_names[offset]
            s.fields[field_name] = translated_type

            if isinstance(translated_type, RustSimTypeTempRef):
                next_offset = self.arch.bytes + offset
            else:
                next_offset = (translated_type.size or 0) // self.arch.byte_width + offset

        return s

    def _translate_Result(self, tc: typeconsts.RustEnum):
        ok_variant = tc.get_variant("Ok")
        err_variant = tc.get_variant("Err")
        assert ok_variant is not None
        assert err_variant is not None
        ok_type = self._tc2simtype(ok_variant.fields[0][0])
        err_type = self._tc2simtype(err_variant.fields[0][0])
        return RustSimTypeResult(
            ok_type,
            ok_variant.discriminant,
            ok_variant.discriminant_size,
            err_type,
            err_variant.discriminant,
            err_variant.discriminant_size,
            name=tc.name,
        ).with_arch(self.arch)

    def _translate_Option(self, tc: typeconsts.RustEnum):
        none_variant = tc.get_variant("None")
        some_variant = tc.get_variant("Some")
        assert none_variant is not None
        assert some_variant is not None
        some_type = self._tc2simtype(some_variant.fields[0][0])
        return RustSimTypeOption(
            none_variant.discriminant,
            none_variant.discriminant_size,
            some_type,
            some_variant.discriminant,
            some_variant.discriminant_size,
            name=tc.name,
        ).with_arch(self.arch)

    def _translate_RustEnum(self, tc: typeconsts.RustEnum):
        name = tc.name or f"enum_{tc.size}"
        if name.startswith(("core::result::Result<", "Result<")):
            return self._translate_Result(tc)
        if name.startswith(("core::option::Option<", "Option<")):
            return self._translate_Option(tc)
        return RustSimEnum(
            name,
            [
                EnumVariant(
                    variant.name,
                    [(self._tc2simtype(field_ty), field_name) for field_ty, field_name in variant.fields],
                    variant.discriminant,
                    variant.discriminant_size,
                )
                for variant in tc.variants
            ],
        ).with_arch(self.arch)

    def _tc2simtype(self, tc):
        if tc is None:
            return sim_type.SimTypeBottom().with_arch(self.arch)

        try:
            handler = RustTypeConstHandlers[tc.__class__]
        except KeyError:
            return sim_type.SimTypeBottom().with_arch(self.arch)

        return handler(self, tc)

    # ----------------------------------------------------------------
    # RustSimType -> TypeConstant (simtype2tc / lift direction)
    # ----------------------------------------------------------------

    def _simtype2tc(self, simtype):
        if simtype in self.translated_simtypes:
            return self.translated_simtypes[simtype]
        try:
            handler = RustSimTypeHandlers[simtype.__class__]
            return handler(self, simtype)
        except KeyError:
            # fall back to parent for non-Rust types
            return super()._simtype2tc(simtype)

    def _translate_RustSimTypeInt(self, ty: RustSimTypeInt):  # pylint: disable=no-self-use
        if ty.size == 8:
            return typeconsts.Int8()
        if ty.size == 16:
            return typeconsts.Int16()
        if ty.size == 24:
            return typeconsts.Int24()
        if ty.size == 32:
            return typeconsts.Int32()
        if ty.size == 64:
            return typeconsts.Int64()
        if ty.size == 128:
            return typeconsts.Int128()
        return IntVar(size=ty.size)

    def _translate_RustSimStruct(self, ty: RustSimStruct) -> TypeConstant | typeconsts.BottomType:
        if ty in self.memo:
            return self.memo[ty]

        obj = typeconsts.Struct(fields={}, name=ty.name)
        self.memo[ty] = obj
        converted_fields = {}
        field_names = {}
        ty_offsets = ty.offsets
        for field_name, simtype in ty.fields.items():
            if field_name not in ty_offsets:
                return typeconsts.BottomType()
            converted_fields[ty_offsets[field_name]] = self.simtype2tc(simtype)
            field_names[ty_offsets[field_name]] = field_name
        obj.fields = converted_fields
        obj.field_names = field_names
        return obj

    def _translate_RustSimEnum(self, ty: RustSimEnum):
        obj = typeconsts.RustEnum(ty.name, [self._translate_RustEnumVariant(variant) for variant in ty.variants])
        self.memo[ty] = obj
        return obj

    def _translate_RustEnumVariant(self, variant):
        return typeconsts.EnumVariant(
            variant.name,
            [(self.simtype2tc(field_ty), field_name) for field_ty, field_name in variant.fields],
            variant.discriminant,
            variant.discriminant_size,
            variant.size,
        )

    def _translate_RustSimTypeReference(self, ty: RustSimTypeReference):
        base = self._simtype2tc(ty.pts_to)
        return typeconsts.pointer_type(self.arch.bits)(base)

    def _translate_RustSimTypeArray(self, ty: RustSimTypeArray):
        elem_type = self._simtype2tc(ty.elem_type)
        return typeconsts.Array(elem_type, count=ty.length)

    # ----------------------------------------------------------------
    # Utility
    # ----------------------------------------------------------------

    def ctype2rust(self, simtype: sim_type.SimType):
        if isinstance(simtype, RustSimType):
            return simtype
        if isinstance(simtype, SimTypeNum):
            simtype = RustSimTypeInt(size=simtype.size, signed=simtype.signed).with_arch(self.arch)
        tc = self.simtype2tc(simtype)
        return self.tc2simtype(tc)[0]


# pylint: disable=protected-access
RustTypeConstHandlers = {
    typeconsts.Pointer64: RustTypeTranslator._translate_Pointer,
    typeconsts.Pointer32: RustTypeTranslator._translate_Pointer,
    typeconsts.Pointer24: RustTypeTranslator._translate_Pointer,
    typeconsts.Pointer16: RustTypeTranslator._translate_Pointer,
    typeconsts.Array: RustTypeTranslator._translate_Array,
    typeconsts.Struct: RustTypeTranslator._translate_Struct,
    typeconsts.Int8: RustTypeTranslator._translate_Int8,
    typeconsts.Int16: RustTypeTranslator._translate_Int16,
    typeconsts.Int24: RustTypeTranslator._translate_Int24,
    typeconsts.SInt24: RustTypeTranslator._translate_SInt24,
    typeconsts.UInt24: RustTypeTranslator._translate_UInt24,
    typeconsts.Int32: RustTypeTranslator._translate_Int32,
    typeconsts.Int64: RustTypeTranslator._translate_Int64,
    typeconsts.Int128: RustTypeTranslator._translate_Int128,
    typeconsts.SInt8: RustTypeTranslator._translate_SInt8,
    typeconsts.UInt8: RustTypeTranslator._translate_Int8,
    typeconsts.SInt16: RustTypeTranslator._translate_SInt16,
    typeconsts.UInt16: RustTypeTranslator._translate_Int16,
    typeconsts.SInt32: RustTypeTranslator._translate_SInt32,
    typeconsts.UInt32: RustTypeTranslator._translate_Int32,
    typeconsts.SInt64: RustTypeTranslator._translate_SInt64,
    typeconsts.UInt64: RustTypeTranslator._translate_Int64,
    typeconsts.IntVar: RustTypeTranslator._translate_IntVar,
    # there are no Rust float SimTypes; the Rust codegen already uses the C ones
    typeconsts.Float32: RustTypeTranslator._translate_Float32,
    typeconsts.Float64: RustTypeTranslator._translate_Float64,
    typeconsts.TypeVariableReference: RustTypeTranslator._translate_TypeVariableReference,
    typeconsts.RustEnum: RustTypeTranslator._translate_RustEnum,
}
# pylint: enable=protected-access


RustSimTypeHandlers = {
    RustSimTypeInt: RustTypeTranslator._translate_RustSimTypeInt,
    RustSimTypeSize: RustTypeTranslator._translate_RustSimTypeInt,
    RustSimTypeReference: RustTypeTranslator._translate_RustSimTypeReference,
    RustSimStruct: RustTypeTranslator._translate_RustSimStruct,
    RustSimTypeArray: RustTypeTranslator._translate_RustSimTypeArray,
    RustSimEnum: RustTypeTranslator._translate_RustSimEnum,
    RustSimTypeResult: RustTypeTranslator._translate_RustSimEnum,
    RustSimTypeOption: RustTypeTranslator._translate_RustSimEnum,
}
