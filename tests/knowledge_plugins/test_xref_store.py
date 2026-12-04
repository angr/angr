# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins"  # pylint:disable=redefined-builtin

import copy
import pickle
import unittest

from sortedcontainers import SortedDict

from angr.knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataDict, MemoryDataSort
from angr.knowledge_plugins.xrefs import XRefType
from angr.rustylib.xrefs import XRef, XRefStore


def _fields(x: XRef) -> tuple:
    return x.ins_addr, x.block_addr, x.stmt_idx, x.insn_op_idx, x.dst, x.type


class TestRustXRef(unittest.TestCase):
    def test_fields_and_immutability(self):
        x = XRef(ins_addr=0x10, block_addr=0x8, stmt_idx=-2, insn_op_idx=1, dst=0x100, xref_type=XRefType.Read)
        assert _fields(x) == (0x10, 0x8, -2, 1, 0x100, XRefType.Read)
        assert x.type_string == "read" and repr(x) == "<XRef read: 0x10->0x100>"
        assert _fields(XRef()) == (None,) * 6
        for name in ("ins_addr", "block_addr", "stmt_idx", "insn_op_idx", "dst", "type", "memory_data"):
            with self.assertRaises(AttributeError):
                setattr(x, name, 1)
        with self.assertRaises(TypeError):
            XRef(dst="rsp")

    def test_eq_and_hash(self):
        a = XRef(ins_addr=0x10, block_addr=0x8, stmt_idx=3, dst=0x100, xref_type=XRefType.Offset)
        b = XRef(ins_addr=0x10, block_addr=0x9, stmt_idx=4, dst=0x100, xref_type=XRefType.Offset)
        assert a == b and hash(a) == hash(b) == hash((XRefType.Offset, 0x10, 0x100))
        assert a != XRef(ins_addr=0x10, dst=0x100, xref_type=XRefType.Read)
        assert a != (XRefType.Offset, 0x10, 0x100)
        for x in (XRef(), XRef(ins_addr=2**64 - 1, dst=2**61 - 1, xref_type=-1), XRef(dst=0, xref_type=7)):
            assert hash(x) == hash((x.type, x.ins_addr, x.dst))

    def test_replace_and_copy(self):
        md = MemoryData(0x100, 4, MemoryDataSort.Integer)
        a = XRef(ins_addr=0x10, block_addr=0x8, stmt_idx=3, memory_data=md, xref_type=XRefType.Offset)
        assert a.dst == 0x100 and a.memory_data is md and a.copy().memory_data is md
        b = a.replace(dst=0x200, xref_type=XRefType.Write, memory_data=None)
        assert _fields(b) == (0x10, 0x8, 3, None, 0x200, XRefType.Write) and b.memory_data is None
        assert _fields(a) == (0x10, 0x8, 3, None, 0x100, XRefType.Offset)
        with self.assertRaises(TypeError):
            a.replace(address=1)

    def test_pickle_and_deepcopy(self):
        md = MemoryData(0x100, 4, MemoryDataSort.Integer)
        a = XRef(ins_addr=0x10, block_addr=0x8, stmt_idx=3, insn_op_idx=0, memory_data=md, xref_type=1)
        for b in (pickle.loads(pickle.dumps(a)), copy.deepcopy(a)):
            assert _fields(b) == _fields(a) and b.memory_data == md and b.memory_data is not md


class TestXRefStore(unittest.TestCase):
    @staticmethod
    def _store() -> XRefStore:
        store = XRefStore()
        for ins_addr, dst in ((0x10, 0x100), (0x14, 0x100), (0x14, 0x200), (0x20, 0x300), (0x30, 0x400)):
            assert store.add(XRef(ins_addr=ins_addr, block_addr=0x10, stmt_idx=1, dst=dst, xref_type=XRefType.Offset))
        return store

    def test_add_and_lookup(self):
        store = self._store()
        assert len(store) == 5 and store.num_keys(False) == 4 and store.num_keys(True) == 4
        assert not store.add(XRef(ins_addr=0x10, block_addr=0x99, dst=0x100, xref_type=XRefType.Offset))
        assert {_fields(x) for x in store.get(False, 0x10)} == {(0x10, 0x10, 1, None, 0x100, 0)}
        assert {x.ins_addr for x in store.get(True, 0x100)} == {0x10, 0x14}
        assert store.get(True, 0x101) == set() and not store.contains(True, 0x101) and store.contains(False, 0x14)
        assert store.keys(False) == [0x10, 0x14, 0x20, 0x30]
        assert [{x.dst for x in xs} for xs in store.values(False)] == [{0x100}, {0x100, 0x200}, {0x300}, {0x400}]
        with self.assertRaises(TypeError):
            store.add(XRef(dst=0x100))

    def test_offset_overwrite(self):
        store = self._store()
        store.add(XRef(ins_addr=0x14, dst=0x200, xref_type=XRefType.Read))
        assert {x.type for x in store.get(True, 0x200)} == {XRefType.Read}
        store.add(XRef(ins_addr=0x14, dst=0x200, xref_type=XRefType.Offset))
        assert {x.type for x in store.get(True, 0x200)} == {XRefType.Read, XRefType.Offset}
        assert len(store) == 6

    def test_ranges_match_sorted_dict(self):
        store = self._store()
        ref = SortedDict({k: None for k in store.keys(True)})
        for lo in (None, 0, 0x100, 0x101, 0x400, 0x401):
            for hi in (None, 0, 0x100, 0x300, 0x3FF, 0x500):
                for inclusive in ((True, True), (False, True), (True, False), (False, False)):
                    for reverse in (False, True):
                        assert store.irange(True, lo, hi, inclusive, reverse) == list(
                            ref.irange(lo, hi, inclusive, reverse)
                        )
        assert store.next_key(True, 0x101) == 0x200 and store.next_key(True, 0x401) is None
        assert {x.dst for x in store.in_range(True, 0x100, 0x300)} == {0x100, 0x200, 0x300}
        assert {x.ins_addr for x in store.in_range(False, 0x11, 0x2F)} == {0x14, 0x20}
        assert store.in_range(False, 0x30, 0x10) == set()

    def test_memory_data_source(self):
        store = self._store()
        mds = MemoryDataDict({0x100: MemoryData(0x100, 4, MemoryDataSort.Integer)})
        (bound,) = store.get(False, 0x10, mds)
        assert bound.memory_data is mds[0x100]
        assert next(iter(store.get(False, 0x20, mds))).memory_data is None
        assert next(iter(store.get(False, 0x10))).memory_data is None

    def test_copy_clear_pickle(self):
        store = self._store()
        clone = store.copy()
        clone.add(XRef(ins_addr=0x40, dst=0x500, xref_type=XRefType.Write))
        assert len(store) == 5 and len(clone) == 6
        loaded = pickle.loads(pickle.dumps(clone))
        assert loaded.keys(True) == clone.keys(True)
        assert [{_fields(x) for x in xs} for xs in loaded.values(False)] == [
            {_fields(x) for x in xs} for xs in clone.values(False)
        ]
        clone.clear()
        assert len(clone) == 0 and clone.keys(False) == []


if __name__ == "__main__":
    unittest.main()
