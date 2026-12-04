# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins"  # pylint:disable=redefined-builtin

import os
import pickle
import subprocess
import sys
import unittest
from types import SimpleNamespace

from sortedcontainers import SortedDict

import angr
from angr.knowledge_plugins.cfg import CFGModel
from angr.knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataSort
from angr.knowledge_plugins.xrefs import XRef, XRefManager, XRefType
from angr.rustylib import SegmentList
from tests.common import bin_location

_HASH_SNIPPET = (
    "from angr.knowledge_plugins.xrefs import XRef, XRefType;"
    "print(hash(XRef(ins_addr=0x4015a8, block_addr=0x4015a8, stmt_idx=3, dst=0x606fe0, xref_type=XRefType.Offset)))"
)


class _ListOrderedXRefManager(XRefManager):
    """Returns xrefs in a fixed order so the test does not depend on set iteration order."""

    def get_xrefs_by_dst(self, dst):
        return sorted(super().get_xrefs_by_dst(dst), key=lambda r: -r.ins_addr)


class TestXRefs(unittest.TestCase):
    def test_hash_is_value_only(self):
        ref = XRef(ins_addr=0x4015A8, block_addr=0x4015A8, stmt_idx=3, dst=0x606FE0, xref_type=XRefType.Offset)
        assert hash(ref) == hash((XRefType.Offset, 0x4015A8, 0x606FE0))
        assert hash(ref) == hash(ref.copy())

    def test_hash_stable_across_processes(self):
        env = dict(os.environ, PYTHONHASHSEED="12345")
        out = subprocess.check_output([sys.executable, "-c", _HASH_SNIPPET], env=env, stderr=subprocess.DEVNULL)
        assert int(out) == hash((XRefType.Offset, 0x4015A8, 0x606FE0))

    def test_guess_data_type_got_plt_entry_any_xref_order(self):
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "true"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        plt_stub = 0x4015A8  # __cxa_finalize@plt reads the .got slot at 0x606fe0
        assert plt_stub in proj.loader.main_object.reverse_plt
        xrefs = _ListOrderedXRefManager(proj.kb)
        # the non-PLT reader comes first; the PLT reader must still win
        xrefs.add_xref(
            XRef(ins_addr=0x401739, block_addr=0x401739, stmt_idx=1, dst=0x606FE0, xref_type=XRefType.Offset)
        )
        xrefs.add_xref(
            XRef(ins_addr=plt_stub, block_addr=plt_stub, stmt_idx=1, dst=0x606FE0, xref_type=XRefType.Offset)
        )
        sort, size = cfg.model._guess_data_type(0x606FE0, 8, xrefs=xrefs, seg_list=SegmentList())
        assert sort == MemoryDataSort.GOTPLTEntry
        assert size == 8
        assert cfg.model.memory_data[0x606FE0].sort == MemoryDataSort.GOTPLTEntry


class TestXRefManager(unittest.TestCase):
    @staticmethod
    def _manager() -> tuple[XRefManager, CFGModel]:
        model = CFGModel("CFGFast")
        model.memory_data[0x100] = MemoryData(0x100, 8, MemoryDataSort.CodeReference)
        xrefs = XRefManager(None)
        xrefs.bind_cfg_model(model)
        for ins_addr, dst in ((0x10, 0x100), (0x14, 0x100), (0x14, 0x200), (0x20, 0x300), (0x30, 0x400)):
            xrefs.add_xref(XRef(ins_addr=ins_addr, block_addr=0x10, stmt_idx=2, dst=dst, xref_type=XRefType.Offset))
        return xrefs, model

    def test_views_are_read_only(self):
        xrefs, model = self._manager()
        by_dst = xrefs.xrefs_by_dst
        assert len(by_dst) == 4 and list(by_dst) == [0x100, 0x200, 0x300, 0x400] and 0x100 in by_dst
        assert {x.ins_addr for x in by_dst[0x100]} == {0x10, 0x14}
        assert all(x.memory_data is model.memory_data[0x100] for x in by_dst[0x100])
        # reading a missing key gives an empty set and does not create the key
        assert by_dst[0x250] == set() and by_dst.get(0x250) is None and 0x250 not in by_dst
        assert xrefs.get_next_xref_addr_by_dst(0x201) == 0x300
        assert [k for k, _ in xrefs.xrefs_by_ins_addr.items()] == [0x10, 0x14, 0x20, 0x30]
        with self.assertRaises(TypeError):
            by_dst[0x250] = set()
        # the returned sets are copies
        by_dst[0x100].clear()
        assert len(xrefs.get_xrefs_by_dst(0x100)) == 2

    def test_region_queries(self):
        xrefs, _ = self._manager()
        ref = SortedDict({**xrefs.xrefs_by_dst})
        for start in (0, 0x100, 0x101, 0x300, 0x400, 0x401):
            for end in (-1, 0, 0x100, 0x250, 0x300, 0x400, 0x500):
                expected = set()
                for k in ref.irange(start, end, inclusive=(True, False)):
                    expected |= ref[k]
                assert xrefs.get_xrefs_by_dst_region(start, end) == expected, (start, end)
        # the end and the first address with an xref after it are not part of the result
        assert {x.ins_addr for x in xrefs.get_xrefs_by_ins_addr_region(0x10, 0x14)} == {0x10}
        assert {x.ins_addr for x in xrefs.get_xrefs_by_ins_addr_region(0x11, 0x15)} == {0x14}
        assert {x.ins_addr for x in xrefs.get_xrefs_by_ins_addr_region(0x11, 0x21)} == {0x14, 0x20}
        assert xrefs.get_xrefs_by_ins_addr_region(0x15, 0x20) == set()
        assert xrefs.get_xrefs_by_ins_addr_region(0x14, 0x14) == set()

    def test_copy_and_clear(self):
        xrefs, model = self._manager()
        clone = xrefs.copy()
        clone.add_xref(XRef(ins_addr=0x40, dst=0x100, xref_type=XRefType.Read))
        assert len(xrefs.get_xrefs_by_dst(0x100)) == 2 and len(clone.get_xrefs_by_dst(0x100)) == 3
        assert next(iter(clone.get_xrefs_by_dst(0x100))).memory_data is model.memory_data[0x100]
        clone.clear()
        assert len(clone.xrefs_by_ins_addr) == 0 and len(xrefs.xrefs_by_ins_addr) == 4

    def test_protobuf_and_pickle_round_trips(self):
        xrefs, model = self._manager()
        xrefs.add_xref(XRef(ins_addr=0x40, block_addr=0x40, stmt_idx=5, insn_op_idx=1, dst=0x500, xref_type=1))
        cmsg = xrefs.serialize_to_cmessage()
        assert [(x.ea, x.data_ea, x.operand_idx) for x in cmsg.xrefs][-1] == (0x40, 0x500, 1)
        # pylint:disable=no-member
        assert cmsg.xrefs[0].target_type == cmsg.xrefs[0].CodeTarget and cmsg.xrefs[0].location == 0
        kb = SimpleNamespace(_project=SimpleNamespace(arch=SimpleNamespace(bits=64)))
        loaded = XRefManager.parse(xrefs.serialize(), cfg_model=model, kb=kb)
        unpickled = pickle.loads(pickle.dumps(xrefs))

        def fields(manager: XRefManager) -> list[tuple]:
            return [
                sorted((x.ins_addr, x.block_addr, x.stmt_idx, x.insn_op_idx, x.dst, x.type) for x in xs)
                for xs in manager.xrefs_by_ins_addr.values()
            ]

        assert fields(loaded) == fields(unpickled) == fields(xrefs)
        assert next(iter(loaded.get_xrefs_by_dst(0x100))).memory_data is model.memory_data[0x100]
        md = next(iter(unpickled.get_xrefs_by_dst(0x100))).memory_data
        assert md is not None and md.sort == MemoryDataSort.CodeReference


if __name__ == "__main__":
    unittest.main()
