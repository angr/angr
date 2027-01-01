# Tests for cross-function type inference of struct pointer arguments in the decompiler.
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from angr.sim_type import SimStruct, SimTypePointer, TypeRef
from tests.common import WORKER, bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


def _pointee_struct(ty):
    if not isinstance(ty, SimTypePointer):
        return None
    pts = ty.pts_to
    while isinstance(pts, TypeRef):
        pts = pts.ty
    return pts if isinstance(pts, SimStruct) else None


def _real_offsets(struct: SimStruct) -> set[int]:
    return {off for name, off in struct.offsets.items() if not name.startswith("padding_")}


class TestCrossFunctionArgTypes(unittest.TestCase):
    def _project(self, binary="cross_function_struct"):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", binary)
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(show_progressbar=not WORKER, normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions()
        return proj, cfg

    def test_caller_unions_partial_callee_structs(self):
        proj, cfg = self._project()

        # we decompile the three callees first to recover the partial struct layouts of their arguments
        for fn in ("func_a", "func_b", "func_c"):
            proj.analyses.Decompiler(cfg.functions[fn], cfg=cfg.model)

        dec = proj.analyses.Decompiler(cfg.functions["caller"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # the pointer that the caller passes to the three callees must be a pointer to the union struct
        varman = proj.kb.dec_variables["caller"]
        struct_ptrs = [
            struct for v in varman._variables if (struct := _pointee_struct(varman.get_variable_type(v))) is not None
        ]
        assert struct_ptrs, "no struct pointer recovered in the caller"
        union = max(struct_ptrs, key=lambda s: len(s.offsets))
        # the union struct must have all four fields of struct A { int x@0; int y@4; long z@8; int w@16; }
        offsets = sorted(union.offsets.values())
        assert offsets == [0, 4, 8, 16], (offsets, union.fields)
        assert union.size == 24 * 8

    def test_union_propagated_back_to_callees(self):
        proj, cfg = self._project()

        for fn in ("func_a", "func_b", "func_c"):
            proj.analyses.Decompiler(cfg.functions[fn], cfg=cfg.model)
        proj.analyses.Decompiler(cfg.functions["caller"], cfg=cfg.model)

        # after we decompile the caller, the first argument of every callee must be a pointer to the union struct
        for fn in ("func_a", "func_b", "func_c"):
            proto = cfg.functions[fn].prototype
            assert proto is not None and proto.args
            struct = _pointee_struct(proto.args[0])
            assert struct is not None, (fn, proto.args[0])
            assert sorted(struct.offsets.values()) == [0, 4, 8, 16], (fn, struct.fields)

        # when we decompile a callee again, its decompilation text uses the union struct
        dec = proj.analyses.Decompiler(cfg.functions["func_c"], cfg=cfg.model, regen_clinic=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        # func_c reads z at offset 8 and w at offset 16
        assert "->field_8" in dec.codegen.text and "->field_10" in dec.codegen.text, dec.codegen.text

    def _decompile_struct2(self):
        proj, cfg = self._project("cross_function_struct2")
        callees = ("starts_with_dashes", "name_matches", "node_weight", "node_flags", "wide_sum")
        for fn in callees:
            proj.analyses.Decompiler(cfg.functions[fn], cfg=cfg.model)
        for fn in ("wide_head", "walk", "main"):
            proj.analyses.Decompiler(cfg.functions[fn], cfg=cfg.model)
        # we decompile the functions for a second time, as a user who opens the functions again would do
        decs = {}
        for fn in (*callees, "wide_head", "walk"):
            decs[fn] = proj.analyses.Decompiler(cfg.functions[fn], cfg=cfg.model, regen_clinic=True)
            assert decs[fn].codegen is not None and decs[fn].codegen.text is not None
        return proj, cfg, decs

    def test_library_prototypes_and_strings_stay_scalar(self):
        _, cfg, decs = self._decompile_struct2()

        # strcmp is a library function, so we must never update its prototype
        strcmp = cfg.functions["strcmp"]
        assert strcmp.prototype is not None
        assert _pointee_struct(strcmp.prototype.args[0]) is None, strcmp.prototype
        assert _pointee_struct(strcmp.prototype.args[1]) is None, strcmp.prototype

        # the second argument of name_matches is a string that is passed to strcmp, and it must not become a struct
        # pointer
        proto = cfg.functions["name_matches"].prototype
        assert proto is not None and len(proto.args) >= 2
        assert _pointee_struct(proto.args[1]) is None, proto
        # the first argument of name_matches is a node pointer, and it must have the fields that the other callees
        # access
        node = _pointee_struct(proto.args[0])
        assert node is not None, proto
        assert {16, 24, 32} <= _real_offsets(node), node.fields
        assert node.size == 40 * 8

        # starts_with_dashes reads s[0] and s[1], which is a string and not a struct of two chars
        proto = cfg.functions["starts_with_dashes"].prototype
        assert proto is not None and proto.args
        assert _pointee_struct(proto.args[0]) is None, proto
        print_decompilation_result(decs["starts_with_dashes"])
        text = decs["starts_with_dashes"].codegen.text
        assert "ustruct" not in text and "field_1" not in text, text

        # the strings that walk passes to its callees must not become struct pointers in walk
        walk_proto = cfg.functions["walk"].prototype
        assert walk_proto is not None and len(walk_proto.args) >= 3
        assert _pointee_struct(walk_proto.args[1]) is None, walk_proto
        assert _pointee_struct(walk_proto.args[2]) is None, walk_proto

    def test_union_never_takes_fields_away_from_a_callee(self):
        _, cfg, decs = self._decompile_struct2()

        # wide_sum accesses all four fields, and wide_head only accesses the first field. After we decompile wide_head,
        # the argument of wide_sum must still have every field, and the decompilation text of wide_sum must still use
        # every field.
        proto = cfg.functions["wide_sum"].prototype
        assert proto is not None and proto.args
        wide = _pointee_struct(proto.args[0])
        assert wide is not None, proto
        assert {0, 8, 12, 16} <= _real_offsets(wide), wide.fields
        print_decompilation_result(decs["wide_sum"])
        text = decs["wide_sum"].codegen.text
        for field in ("field_8", "field_c", "field_10"):
            assert f"->{field}" in text, (field, text)

        # the decompilation text must declare every union struct that it uses
        for fn, dec in decs.items():
            text = dec.codegen.text
            for name in {*_union_struct_names(text)}:
                assert f"typedef struct {name} " in text, (fn, name, text)


def _union_struct_names(text: str) -> set[str]:
    return set(re.findall(r"\b(ustruct_\d+)\b", text))


if __name__ == "__main__":
    unittest.main()
