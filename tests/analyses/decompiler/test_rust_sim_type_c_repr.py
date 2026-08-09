#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import archinfo

from angr.analyses.decompiler.structured_codegen.c import type_to_c_repr_chunks
from angr.rust import sim_type as rust_sim_type
from angr.rust.sim_type import (
    EnumVariant,
    RustSimEnum,
    RustSimStruct,
    RustSimTypeArray,
    RustSimTypeBottom,
    RustSimTypeFunction,
    RustSimTypeInt,
    RustSimTypeNumOffset,
    RustSimTypeOption,
    RustSimTypeReference,
    RustSimTypeResult,
    RustSimTypeSize,
    RustSimTypeSlice,
    RustSimTypeStrRef,
    RustSimTypeUnit,
    RustSimTypeVec,
)
from tests.common import bin_location, load_project_with_scoped_cfg

ARCH = archinfo.arch_from_id("amd64")
test_location = os.path.join(bin_location, "tests")


def _instances() -> dict[type, rust_sim_type.RustSimType]:
    u8 = RustSimTypeInt(8, signed=False)
    return {
        RustSimTypeInt: RustSimTypeInt(64, signed=False),
        RustSimTypeSize: RustSimTypeSize(),
        RustSimTypeFunction: RustSimTypeFunction([u8], u8),
        RustSimTypeReference: RustSimTypeReference(u8),
        RustSimTypeArray: RustSimTypeArray(u8, 3),
        RustSimStruct: RustSimStruct({"f0": u8}, name="MyStruct"),
        RustSimTypeNumOffset: RustSimTypeNumOffset(8, signed=False),
        RustSimTypeSlice: RustSimTypeSlice(u8),
        RustSimTypeVec: RustSimTypeVec(u8),
        RustSimTypeBottom: RustSimTypeBottom(),
        RustSimEnum: RustSimEnum("MyEnum", [EnumVariant.from_no_data("A", 0, 1)]),
        RustSimTypeOption: RustSimTypeOption(0, 1, u8, 1, 1),
        RustSimTypeResult: RustSimTypeResult(RustSimTypeUnit(), 0, 1, RustSimTypeStrRef(), 1, 1),
        RustSimTypeUnit: RustSimTypeUnit(),
        RustSimTypeStrRef: RustSimTypeStrRef(),
    }


class TestRustSimTypeCRepr(unittest.TestCase):
    """
    Rust-flavored decompilation leaves Rust SimTypes in the shared knowledge base, so the C backend
    ends up rendering them when the same function is decompiled again as pseudocode. The C backend
    requires ``c_repr(name=...)`` to embed the name (``type_to_c_repr_chunks`` asserts on it).
    """

    def test_every_registered_rust_simtype_is_covered(self):
        # a new Rust type that drops the name would otherwise crash the C backend unnoticed
        assert set(rust_sim_type._RUST_SIMTYPE_CLASSES) == set(_instances())

    def test_c_repr_embeds_the_name(self):
        for cls, ty in _instances().items():
            with self.subTest(cls.__name__):
                assert "v0" in ty.with_arch(ARCH).c_repr(name="v0")

    def test_type_to_c_repr_chunks_renders_the_name(self):
        for cls, ty in _instances().items():
            with self.subTest(cls.__name__):
                chunks = type_to_c_repr_chunks(ty.with_arch(ARCH), name="v0", name_type=object())
                assert "v0" in "".join(chunk for chunk, _ in chunks)

    def test_unnamed_c_repr_is_the_bare_type_name(self):
        # the Rust backend renders return types with name=None/"" and must not gain a stray "name: " prefix
        for cls in (RustSimEnum, RustSimTypeOption, RustSimTypeResult, RustSimTypeBottom):
            ty = _instances()[cls].with_arch(ARCH)
            with self.subTest(cls.__name__):
                assert ty.c_repr(name=None) == repr(ty)
                assert ty.c_repr(name="") == repr(ty)

    def test_pseudocode_after_rust_flavor(self):
        # the Rust run leaves Rust types (here a RustSimTypeResult) in kb.dec_variables, which the C backend
        # then has to render
        bin_path = os.path.join(test_location, "x86_64", "bbbq")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x43EF3B, call_tree_depth=1)
        proj.analyses.RustSymbolRecovery()
        proj.analyses.TypeDBLoader()

        rust_dec = proj.analyses.Decompiler(0x43EF3B, cfg=cfg.model, flavor="rust", fail_fast=True)
        assert rust_dec.codegen is not None and rust_dec.codegen.text

        c_dec = proj.analyses.Decompiler(0x43EF3B, cfg=cfg.model, flavor="pseudocode", fail_fast=True)
        assert c_dec.codegen is not None and c_dec.codegen.text


if __name__ == "__main__":
    unittest.main()
