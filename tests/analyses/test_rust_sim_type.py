from __future__ import annotations

import json
import unittest
from collections import OrderedDict

import archinfo

import angr
import angr.rust.knowledge_plugins  # pylint:disable=unused-import
from angr.analyses.typehoon import typeconsts
from angr.rust.analyses.type_db_loader import TypeDBLoader
from angr.rust.sim_type import (
    EnumVariant,
    RustSimEnum,
    RustSimStruct,
    RustSimTypeArray,
    RustSimTypeBottom,
    RustSimTypeFunction,
    RustSimTypeInt,
    RustSimTypeOption,
    RustSimTypeReference,
    RustSimTypeResult,
    RustSimTypeSize,
    RustSimTypeSlice,
    RustSimTypeStrRef,
    RustSimTypeUnit,
    RustSimTypeVec,
    is_composite_type,
)
from angr.rust.typehoon.translator import RustTypeTranslator
from angr.sim_type import (
    SimType,
    SimTypeArray,
    SimTypeChar,
    SimTypeDouble,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypePointer,
    SimTypeShort,
    TypeRef,
)


def _blank_type_db_loader() -> TypeDBLoader:
    project = angr.load_shellcode(b"\x90", arch="amd64")
    loader = object.__new__(TypeDBLoader)
    loader.project = project
    loader.kb = project.kb
    loader._struct_db = {}
    loader._prototype_db = {}
    loader._pending_types = set()
    return loader


class TestRustSimType(unittest.TestCase):
    def test_with_arch_never_strips_an_existing_arch(self):
        # Function.prototype's setter copies arch-less prototypes, and copy() ends in with_arch(self._arch);
        # rebuilding there instead of returning self strips the arch off every argument
        arch = archinfo.ArchAMD64()
        u64 = RustSimTypeInt(64, signed=False).with_arch(arch)
        ok_ty = RustSimStruct(OrderedDict({"field_0": u64}), name="struct8", pack=True).with_arch(arch)
        err_ty = RustSimStruct(OrderedDict({"field_0": u64}), name="struct16", pack=True).with_arch(arch)
        ref = RustSimTypeReference(RustSimTypeResult(ok_ty, 0, 8, err_ty, 1, 8).with_arch(arch)).with_arch(arch)

        assert ref.with_arch(None) is ref
        assert ref.with_arch(arch) is ref

        prototype = RustSimTypeFunction([ref, u64], None, is_arg0_retbuf=True)
        assert prototype._arch is None
        assert prototype.copy().args[0]._arch == arch

        # every type entering the type solver has to carry an arch
        RustTypeTranslator(arch).simtype2tc(prototype.copy().args[0])

    def test_rust_retbuf_function_normalization(self):
        arch = archinfo.ArchAMD64()
        field_ty = RustSimTypeInt(64, signed=False).with_arch(arch)
        ret_ty = RustSimStruct(OrderedDict({"field_0": field_ty}), name="Ret", pack=True).with_arch(arch)
        prototype = RustSimTypeFunction(
            [RustSimTypeReference(ret_ty).with_arch(arch), field_ty],
            None,
            is_arg0_retbuf=True,
        ).with_arch(arch)

        normalized = prototype.normalize()

        assert is_composite_type(ret_ty)
        assert normalized.returnty == ret_ty
        assert tuple(normalized.args) == (field_ty,)
        assert normalized.is_arg0_retbuf is False
        assert prototype.normalize() is not prototype

    def test_narrow_type_constants_reach_rust_types(self):
        # RustTypeConstHandlers dispatches on the exact type-constant class, so every class the type solver can
        # produce needs an entry; a missing one silently degrades to a bottom type in the generated Rust
        arch = archinfo.ArchPcode("z80:LE:16:default")
        tx = RustTypeTranslator(arch)

        for tc in (typeconsts.Pointer16(typeconsts.Int8()), typeconsts.Pointer24(typeconsts.Int8())):
            restored, _ = tx.tc2simtype(tc)
            assert isinstance(restored, RustSimTypeReference)
            assert isinstance(restored.pts_to, RustSimTypeInt)

        # int_type/signed_int_type/unsigned_int_type all answer 24-bit accesses now, on every architecture
        for tc, signed in ((typeconsts.Int24(), False), (typeconsts.SInt24(), True), (typeconsts.UInt24(), False)):
            restored, _ = tx.tc2simtype(tc)
            assert isinstance(restored, RustSimTypeInt)
            assert restored.size == 24
            assert restored.signed is signed

    def test_rust_scalar_reference_and_array_repr_json_roundtrip(self):
        arch = archinfo.ArchAMD64()
        u32 = RustSimTypeInt(32, signed=False, label="len").with_arch(arch)

        assert repr(u32) == "u32"
        assert u32.repr("n") == "n: u32"
        assert RustSimTypeInt.from_json(u32.to_json()).label == "len"

        usize = RustSimTypeSize(signed=False).with_arch(arch)
        assert usize.size == 64
        assert repr(usize) == "usize"
        assert RustSimTypeSize.from_json(usize.to_json()).signed is False
        assert usize.copy().size == 64

        bottom_ref = RustSimTypeReference(RustSimTypeBottom())
        assert bottom_ref.repr("ptr") == "*u8 ptr"

        ref = RustSimTypeReference(u32, label="r", offset=4).with_arch(arch)
        assert ref.size == 64
        assert ref.repr("arg") == "arg: &u32"
        assert ref.copy().offset == 4

        array = RustSimTypeArray(u32, length=3, label="arr").with_arch(arch)
        assert repr(array) == "[u32; 3]"
        assert array.repr("items") == "items: [u32; 3]"
        assert array.copy().length == 3

        fn = RustSimTypeFunction([ref, u32], u32, arg_names=["self", "n"], variadic=True).with_arch(arch)
        assert "..." in repr(fn)
        assert "..." in fn._repr("callee", full=1)
        assert '"self"' in fn._arg_names_str()
        assert fn.to_json()["variadic"] is True

    def test_rust_int_equality_includes_size(self):
        # regression test for angr/angr#6625: ints of different sizes compared equal (and hashed equal), which made
        # the declared type of unified variables depend on nondeterministic set iteration order
        u8 = RustSimTypeInt(8, signed=False)
        u32 = RustSimTypeInt(32, signed=False)
        u64 = RustSimTypeInt(64, signed=False)

        assert u32 != u64
        assert u8 != u32
        assert hash(u32) != hash(u64)
        assert u32 == RustSimTypeInt(32, signed=False)
        assert hash(u32) == hash(RustSimTypeInt(32, signed=False))
        assert u32 != RustSimTypeInt(32, signed=True)

        # copy() must preserve the explicit size
        assert u64.copy().size == 64
        assert u64.copy() == u64

    def test_rust_struct_nested_field_lookup_and_json_roundtrip(self):
        arch = archinfo.ArchAMD64()
        inner = RustSimStruct(
            OrderedDict({"value": RustSimTypeInt(16, signed=False)}), name="Inner", pack=True
        ).with_arch(arch)
        outer = RustSimStruct(
            OrderedDict({"inner": inner, "tail": RustSimTypeInt(32, signed=False)}), name="Outer", pack=True
        ).with_arch(arch)

        inner_value_ty = outer.get_field_ty("inner.value")
        assert inner_value_ty is not None
        assert inner_value_ty.size == 16
        assert outer.get_field_offset("inner.value") == 0
        assert outer.get_field_offset("missing", default=-1) == -1
        assert "struct Outer" in outer.repr(full=2)

        data = outer.to_json()
        data["_size"] = outer.size
        restored = RustSimStruct.from_json(data)
        assert restored.name == "Outer"
        assert restored._size == outer.size

    def test_rust_enum_result_option_discriminants_and_json_roundtrip(self):
        arch = archinfo.ArchAMD64()
        ok_ty = RustSimTypeInt(64, signed=False)
        err_ty = RustSimTypeInt(16, signed=False)

        result_ty = RustSimTypeResult(ok_ty, 0, 0, err_ty, -(1 << 15), 2).with_arch(arch)
        err_variant = result_ty.get_variant(1 << 15)
        assert err_variant is not None
        assert err_variant.name == "Err"
        assert RustSimTypeResult.from_json(result_ty.to_json()).name.startswith("Result<")

        option_ty = RustSimTypeOption(0, 1, ok_ty, 1, 1).with_arch(arch)
        none_variant = option_ty.get_variant(0)
        assert none_variant is not None
        assert none_variant.name == "None"
        assert RustSimTypeOption.from_json(option_ty.to_json()).name.startswith("Option<")

        none = EnumVariant.from_no_data("None", 0, 1)
        some = EnumVariant.from_single_field_ty("Some", ok_ty, 1, 1)
        enum_ty = RustSimEnum("OptionLike", [none, some]).with_arch(arch)
        some_variant = enum_ty.get_variant_by_name("Some")
        assert some_variant is not None
        assert some_variant.name == "Some"
        assert enum_ty.num_variants() == 2
        assert RustSimEnum.from_json(enum_ty.to_json()).name == "OptionLike"

        some_with_arch = some.with_arch(arch)
        assert some_with_arch.has_fields()
        assert some_with_arch.first_field_offset >= 1
        assert some_with_arch.size == some_with_arch.bits // 8
        assert some_with_arch.as_struct_ty().fields["discriminant"].size == 8
        assert EnumVariant.from_json(some_with_arch.to_json()) == some

    def test_rust_recursive_types_json_roundtrip(self):
        # Regression test for angr/angr#7137: to_json must break reference cycles through the memo like SimStruct does.
        node = RustSimStruct(OrderedDict(), name="struct_0")
        node.fields["next"] = SimTypePointer(TypeRef("struct_0", node))
        node.fields["val"] = RustSimTypeInt(64, signed=True)
        d = json.loads(json.dumps(node.to_json()))
        assert d["fields"]["next"]["pts_to"]["ty"] == {"_t": "_ref", "name": "struct_0", "ot": "rust_struct"}
        back = SimType.from_json(d)
        assert isinstance(back, RustSimStruct) and back.name == "struct_0"
        assert back.fields["next"].pts_to.type is back

        a = RustSimStruct(OrderedDict(), name="A")
        b = RustSimStruct(OrderedDict(), name="B")
        a.fields["b"] = SimTypePointer(TypeRef("B", b))
        b.fields["a"] = SimTypePointer(TypeRef("A", a))
        assert SimType.from_json(json.loads(json.dumps(a.to_json()))).name == "A"

        lst = RustSimEnum("List", [EnumVariant.from_no_data("Nil", 0, 8)])
        lst.variants.append(EnumVariant.from_single_field_ty("Cons", SimTypePointer(TypeRef("List", lst)), 1, 8))
        assert RustSimEnum.from_json(json.loads(json.dumps(lst.to_json()))).name == "List"

        holder = RustSimStruct(OrderedDict(), name="Node")
        holder.fields["next"] = RustSimTypeOption(0, 8, SimTypePointer(TypeRef("Node", holder)), 1, 8)
        assert SimType.from_json(json.loads(json.dumps(holder.to_json()))).name == "Node"
        ok = RustSimStruct(OrderedDict(), name="Tree")
        ok.fields["child"] = RustSimTypeResult(SimTypePointer(TypeRef("Tree", ok)), 0, 8, RustSimTypeInt(32), 1, 8)
        assert SimType.from_json(json.loads(json.dumps(ok.to_json()))).name == "Tree"

    def test_rust_repeated_types_json_roundtrip(self):
        # to_json() emits a SimTypeRef for every repeated named struct/enum; from_json() must resolve them, or a
        # Function prototype reloaded from LMDB ends up with size-less struct fields
        arch = archinfo.ArchAMD64()
        nanos = RustSimStruct(OrderedDict(v=RustSimTypeInt(32, signed=False)), name="Nanoseconds")
        duration = RustSimStruct(OrderedDict(secs=RustSimTypeInt(64, signed=False), nanos=nanos), name="Duration")
        timespec = RustSimStruct(OrderedDict(tv_sec=RustSimTypeInt(64), tv_nsec=nanos), name="Timespec")
        kind = RustSimEnum("Kind", [EnumVariant.from_no_data("A", 0, 8), EnumVariant.from_no_data("B", 1, 8)])
        holder = RustSimStruct(OrderedDict(k0=kind, k1=kind), name="Holder")
        proto = RustSimTypeFunction(
            [RustSimTypeReference(timespec), RustSimTypeReference(timespec), RustSimTypeReference(holder)],
            RustSimTypeResult(duration, 0, 4, duration, 1, 4, name="Result<Duration, Duration>"),
        ).with_arch(arch)

        d = json.loads(json.dumps(proto.to_json()))
        assert d["args"][1]["pts_to"]["_t"] == "_ref"
        back = SimType.from_json(d).with_arch(arch)
        assert isinstance(back, RustSimTypeFunction)
        ts0, ts1, holder_back = (arg.pts_to for arg in back.args)
        assert isinstance(ts0, RustSimStruct) and isinstance(ts1, RustSimStruct)
        assert isinstance(ts0.fields["tv_nsec"], RustSimStruct)
        assert ts0.offsets == {"tv_sec": 0, "tv_nsec": 8}
        assert isinstance(back.returnty, RustSimTypeResult) and isinstance(back.returnty.err_type, RustSimStruct)
        assert isinstance(holder_back.fields["k1"], RustSimEnum)

    def test_rust_slice_layout_uses_two_machine_words(self):
        arch = archinfo.ArchAMD64()
        slice_ty = RustSimTypeSlice(RustSimTypeInt(8, signed=False)).with_arch(arch)

        assert slice_ty.size == 128
        assert list(slice_ty.fields) == ["data_ptr", "length"]
        assert slice_ty.repr("s") == "s: &[u8]"

        vec_ty = RustSimTypeVec(RustSimTypeInt(16, signed=False), order=("ptr", "len", "cap")).with_arch(arch)
        assert repr(vec_ty) == "Vec<u16>"
        assert list(vec_ty.fields) == ["ptr", "len", "cap"]
        assert RustSimTypeVec.from_json(vec_ty.to_json()).order == ("ptr", "len", "cap")

        unit_ty = RustSimTypeUnit().with_arch(arch)
        assert unit_ty.size == 0
        assert unit_ty.copy().name == "()"
        assert RustSimTypeUnit.from_json(unit_ty.to_json()).name == "()"

        strref_ty = RustSimTypeStrRef().with_arch(arch)
        assert repr(strref_ty) == "&str"
        assert strref_ty.copy().name == "&str"
        assert RustSimTypeStrRef.from_json(strref_ty.to_json()).name == "&str"

    def test_rust_type_translator_handles_rust_simtypes_and_type_constants(self):
        arch = archinfo.ArchAMD64()
        translator = RustTypeTranslator(arch)

        struct_tc = typeconsts.Struct(
            fields={0: typeconsts.Int16(), 4: typeconsts.Pointer64(typeconsts.Int8())},
            field_names={0: "tag", 4: "ptr"},
            name="Pair",
        )
        struct_ty, has_nonexistent_ref = translator.tc2simtype(struct_tc)
        assert has_nonexistent_ref is False
        assert isinstance(struct_ty, RustSimStruct)
        assert struct_ty.name == "Pair"
        assert list(struct_ty.fields) == ["tag", "ptr"]
        assert isinstance(struct_ty.fields["tag"], RustSimTypeInt)
        assert struct_ty.fields["tag"].size == 16
        assert isinstance(struct_ty.fields["ptr"], RustSimTypeReference)

        array_ty, has_nonexistent_ref = translator.tc2simtype(typeconsts.Array(typeconsts.Int32(), 2))
        assert has_nonexistent_ref is False
        assert isinstance(array_ty, RustSimTypeArray)
        assert array_ty.length == 2
        assert isinstance(array_ty.elem_type, RustSimTypeInt)
        assert array_ty.elem_type.size == 32

        result_tc = typeconsts.RustEnum(
            "core::result::Result<u64, u16>",
            [
                typeconsts.EnumVariant("Ok", [(typeconsts.Int64(), "__0")], 0, 1, 8),
                typeconsts.EnumVariant("Err", [(typeconsts.Int16(), "__0")], 1, 1, 2),
            ],
        )
        result_ty, has_nonexistent_ref = translator.tc2simtype(result_tc)
        assert has_nonexistent_ref is False
        assert isinstance(result_ty, RustSimTypeResult)
        assert result_ty.get_variant(0) is not None

        option_tc = typeconsts.RustEnum(
            "core::option::Option<u32>",
            [
                typeconsts.EnumVariant("None", [], 0, 1, 0),
                typeconsts.EnumVariant("Some", [(typeconsts.Int32(), "__0")], 1, 1, 4),
            ],
        )
        option_ty, has_nonexistent_ref = translator.tc2simtype(option_tc)
        assert has_nonexistent_ref is False
        assert isinstance(option_ty, RustSimTypeOption)
        assert option_ty.get_variant_by_name("Some") is not None

        lifted_struct = translator.simtype2tc(
            RustSimStruct(OrderedDict({"value": RustSimTypeInt(32, signed=False)}), name="Lifted", pack=True).with_arch(
                arch
            )
        )
        assert isinstance(lifted_struct, typeconsts.Struct)
        assert lifted_struct.field_names == {0: "value"}

        lifted_enum = translator.simtype2tc(
            RustSimEnum(
                "EnumLike",
                [
                    EnumVariant.from_no_data("None", 0, 1),
                    EnumVariant.from_single_field_ty("Some", RustSimTypeInt(8), 1, 1),
                ],
            ).with_arch(arch)
        )
        assert isinstance(lifted_enum, typeconsts.RustEnum)
        assert lifted_enum.get_variant("Some") is not None

    def test_rust_type_translator_keeps_c_scalar_types(self):  # pylint: disable=no-self-use
        # RustCallingConvention runs the C return type through ctype2rust and stores the result as the Rust prototype;
        # a BOT there made every later decompilation drop the returned value
        arch = archinfo.ArchAMD64()
        translator = RustTypeTranslator(arch)
        for ctype, expected in (
            (SimTypeChar(signed=False), "u8"),
            (SimTypeShort(), "i16"),
            (SimTypeInt(signed=False), "u32"),
            (SimTypeLongLong(), "i64"),
        ):
            rust_ty = translator.ctype2rust(ctype.with_arch(arch))
            assert isinstance(rust_ty, RustSimTypeInt)
            assert repr(rust_ty) == expected
        assert isinstance(translator.ctype2rust(SimTypeFloat().with_arch(arch)), SimTypeFloat)
        assert isinstance(translator.ctype2rust(SimTypeDouble().with_arch(arch)), SimTypeDouble)

    def test_type_db_loader_parses_structs_slices_and_enums(self):
        loader = _blank_type_db_loader()

        bool_ty = loader._parse_type({"kind": "Primitive", "name": "bool", "size": 1})
        assert bool_ty is not None
        assert bool_ty.size == 8
        assert loader._parse_type({"kind": "Primitive", "name": "f32", "size": 4}) is None

        str_data = {
            "kind": "Struct",
            "name": "&str",
            "fields": {
                "0": ["data_ptr", {"kind": "Pointer", "pts_to": {"kind": "Primitive", "name": "u8", "size": 1}}],
                "8": ["length", {"kind": "Primitive", "name": "usize", "size": 8}],
            },
        }
        str_ty = loader._parse_type(str_data)
        assert isinstance(str_ty, RustSimTypeStrRef)

        vec_data = {
            "kind": "Struct",
            "name": "Vec2",
            "fields": {
                "0": [
                    "items",
                    {"kind": "Array", "ele_type": {"kind": "Primitive", "name": "u16", "size": 2}, "length": 2},
                ]
            },
        }
        vec_ty = loader._parse_type(vec_data)
        assert isinstance(vec_ty, RustSimStruct)
        assert isinstance(vec_ty.fields["items"], RustSimTypeArray)

        option_ty = loader._parse_type(
            {
                "kind": "Enumeration",
                "name": "core::option::Option<u32>",
                "discriminant_size": 1,
                "variants": {
                    "None": [0, []],
                    "Some": [1, [["__0", {"kind": "Primitive", "name": "u32", "size": 4}]]],
                },
            }
        )
        assert isinstance(option_ty, RustSimTypeOption)

        result_ty = loader._parse_type(
            {
                "kind": "Enumeration",
                "name": "core::result::Result<u64, u16>",
                "discriminant_size": 1,
                "variants": {
                    "Ok": [0, [["__0", {"kind": "Primitive", "name": "u64", "size": 8}]]],
                    "Err": [1, [["__0", {"kind": "Primitive", "name": "u16", "size": 2}]]],
                },
            }
        )
        assert isinstance(result_ty, RustSimTypeResult)

    def test_type_db_loader_fits_and_negotiates_large_abi_types(self):
        loader = _blank_type_db_loader()
        large_struct = RustSimStruct(
            OrderedDict(
                {
                    "a": RustSimTypeInt(64, signed=False),
                    "b": RustSimTypeInt(64, signed=False),
                    "c": RustSimTypeInt(64, signed=False),
                }
            ),
            name="Large",
            pack=True,
        ).with_arch(loader.project.arch)

        direct_arg = loader._fit_abi(RustSimTypeFunction([large_struct], RustSimTypeInt(32, signed=False))).with_arch(
            loader.project.arch
        )
        assert isinstance(direct_arg.args[0], RustSimTypeReference)
        assert direct_arg.returnty is not None

        retbuf = loader._fit_abi(RustSimTypeFunction([], large_struct)).with_arch(loader.project.arch)
        assert retbuf.returnty is None
        assert retbuf.is_arg0_retbuf is True
        assert isinstance(retbuf.args[0], RustSimTypeReference)

        two_word_struct = RustSimStruct(
            OrderedDict({"a": RustSimTypeInt(64, signed=False), "b": RustSimTypeInt(64, signed=False)}),
            name="Pair",
            pack=True,
        ).with_arch(loader.project.arch)
        rust_proto = RustSimTypeFunction([], two_word_struct).with_arch(loader.project.arch)
        old_direct = SimTypeFunction([], SimTypeArray(SimTypeLongLong(signed=False), 2)).with_arch(loader.project.arch)
        assert loader._negotiate_prototype(rust_proto, old_direct) is rust_proto


if __name__ == "__main__":
    unittest.main()
