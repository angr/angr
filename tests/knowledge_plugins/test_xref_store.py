# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins"  # pylint:disable=redefined-builtin

import copy
import pickle
import unittest
from typing import Any

from angr.knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataSort
from angr.knowledge_plugins.xrefs import XRefType
from angr.rustylib.xrefs import XRef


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
        register: Any = "rsp"
        with self.assertRaises(TypeError):
            XRef(dst=register)

    def test_pickle_and_deepcopy(self):
        md = MemoryData(0x100, 4, MemoryDataSort.Integer)
        a = XRef(ins_addr=0x10, block_addr=0x8, stmt_idx=3, insn_op_idx=0, memory_data=md, xref_type=1)
        for b in (pickle.loads(pickle.dumps(a)), copy.deepcopy(a)):
            assert _fields(b) == _fields(a) and b.memory_data == md and b.memory_data is not md


if __name__ == "__main__":
    unittest.main()
