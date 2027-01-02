# Tests for the pointer members of the union structs that cross-function type inference creates.
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses.decompiler.cross_function_type_inference import CrossFunctionTypeInference
from angr.analyses.decompiler.struct_union import pointer_to_layout
from angr.enums import Flavors
from angr.sim_type import SimStruct, SimTypeFunction, SimTypeInt, SimTypePointer
from angr.utils.types import dereference_simtype
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


def _real_offsets(struct: SimStruct) -> set[int]:
    return {off for name, off in struct.offsets.items() if not name.startswith("padding_")}


class TestUnionStructPointerMembers(unittest.TestCase):
    def _inference(self):
        project = angr.load_shellcode(b"\xc3", arch="amd64")
        function = project.kb.functions.function(addr=0, create=True)
        assert function is not None
        return project.arch, CrossFunctionTypeInference(project, project.kb, function, Flavors.DEFAULT_FLAVOR)

    def test_union_preserves_named_argument(self):
        arch, inference = self._inference()
        angr.procedures.definitions.load_win32_type_collections()
        win32 = angr.SIM_TYPE_COLLECTIONS["win32"]
        driver = dereference_simtype(win32.get("DRIVER_OBJECT"), [win32])
        ptr = SimTypePointer(driver).with_arch(arch)
        callee = inference.function
        callee.set_prototype(inference.flavor, SimTypeFunction([ptr], SimTypeInt()).with_arch(arch))
        key = (callee.addr, 0)
        inference._state.arg_accessed_fields[key] = {0x60: 64}
        union = inference._union_of_evidence([ptr, *inference._contributor_evidence(*key, ptr)])
        assert union is not None
        inference._propagate_arg_struct_to_callees([key], SimTypePointer(union[0]).with_arch(arch))

        assert callee.get_prototype(inference.flavor).args[0] == ptr
        assert inference.pushed_union_for_argument(0) is None

    def test_member_points_to_the_union_of_the_member_structs(self):
        arch, inference = self._inference()
        int_ty = SimTypeInt().with_arch(arch)
        # two functions see different members of the object, and different members of the object that it points to
        first_member = pointer_to_layout({0: int_ty, 4: int_ty}, arch)
        second_member = pointer_to_layout({8: int_ty}, arch)
        first_member.pts_to._name = "st_401000_1"
        second_member.pts_to._name = "st_402000_1"
        first = pointer_to_layout({0: int_ty, 8: first_member}, arch)
        second = pointer_to_layout({4: int_ty, 8: second_member}, arch)

        union = inference._union_of_evidence([first, second])
        assert union is not None
        union_struct = union[0].ty
        assert _real_offsets(union_struct) == {0, 4, 8}
        member = union_struct.fields["field_8"]
        assert isinstance(member, SimTypePointer) and isinstance(member.pts_to, SimStruct), member
        assert _real_offsets(member.pts_to) == {0, 4, 8}
        # the member struct is a union struct, and the structs of the two functions are unchanged
        assert inference._is_minted_union_type(member)
        assert member.pts_to.name in inference.kb.types
        assert first_member.pts_to.name == "st_401000_1" and _real_offsets(first_member.pts_to) == {0, 4}
        assert second_member.pts_to.name == "st_402000_1" and _real_offsets(second_member.pts_to) == {8}

    def test_member_that_points_back_is_merged_once(self):
        arch, inference = self._inference()
        int_ty = SimTypeInt().with_arch(arch)
        # struct node { int value; struct node *next; }
        node = pointer_to_layout({0: int_ty, 8: SimTypePointer(int_ty).with_arch(arch)}, arch)
        node.pts_to.fields["field_8"] = node
        other = pointer_to_layout({4: int_ty}, arch)

        names = set()
        for _ in range(2):
            union = inference._union_of_evidence([node, other])
            assert union is not None
            union_struct = union[0].ty
            assert _real_offsets(union_struct) == {0, 4, 8}
            member = union_struct.fields["field_8"].pts_to
            assert isinstance(member, SimStruct) and _real_offsets(member) == {0, 8}
            assert member.fields["field_8"].pts_to is member
            names.add((union_struct.name, member.name))
        # the same layouts get the same union structs
        assert len(names) == 1, names

    def test_field_of_pointer_member_is_accessed_by_name(self):
        bin_path = os.path.join(test_location, "i386", "controlled_printf")
        proj = angr.Project(bin_path, auto_load_libs=False)
        addrs = [0x8048AF0, 0x8048A60, 0x8048B90]
        cfg = proj.analyses.CFGFast(
            normalize=True, function_starts=addrs, start_at_entry=False, symbols=False, function_prologues=False
        )
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        # the two callees get partial layouts of the object, and their members point to structs of their own
        text = ""
        for addr in addrs:
            dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None
            text = dec.codegen.text
        assert "ustruct_" in text, text
        assert "a0->field_14->field_4" in text, text
        assert "a0->field_10->field_0" in text, text
        assert "void* field_1" not in text, text
        assert "field_14[" not in text, text


if __name__ == "__main__":
    unittest.main()
