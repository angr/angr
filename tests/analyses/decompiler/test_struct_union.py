from __future__ import annotations

import unittest

from archinfo import ArchAMD64

from angr.analyses.decompiler.struct_union import pointer_to_layout, union_pointer_struct_types
from angr.sim_type import SimStruct, SimTypeChar, SimTypeInt, SimTypeNum, SimTypePointer


class TestStructUnion(unittest.TestCase):
    def test_field_alignment_uses_layout_arch(self):
        arch = ArchAMD64()
        word = SimTypeNum(32)
        unaligned = pointer_to_layout({1: word}, arch).pts_to
        assert isinstance(unaligned, SimStruct)
        assert unaligned.offsets["field_1"] == 1

        tail = pointer_to_layout({8: SimTypeChar()}, arch)
        union = union_pointer_struct_types([SimTypePointer(word), tail], arch)
        assert union is not None
        aligned = union.pts_to
        assert isinstance(aligned, SimStruct)
        assert aligned.offsets["field_8"] == 8
        assert aligned.size == 12 * 8

    def test_unaligned_offsets_survive_layout_construction_and_union(self):
        arch = ArchAMD64()
        int_ty = SimTypeInt().with_arch(arch)
        layouts = [pointer_to_layout({off: int_ty}, arch) for off in (1, 6)]
        for off, layout in zip((1, 6), layouts):
            struct = layout.pts_to
            assert isinstance(struct, SimStruct)
            assert struct.offsets[f"field_{off:x}"] == off

        union = union_pointer_struct_types(layouts, arch)
        assert union is not None
        union_struct = union.pts_to
        assert isinstance(union_struct, SimStruct)
        assert {name: off for name, off in union_struct.offsets.items() if not name.startswith("padding_")} == {
            "field_1": 1,
            "field_6": 6,
        }
        assert union_struct.size == 80


if __name__ == "__main__":
    unittest.main()
