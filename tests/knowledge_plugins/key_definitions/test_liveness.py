# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import inspect
from unittest import TestCase, main

import archinfo

from angr.code_location import CodeLocation
from angr.knowledge_plugins.key_definitions.atoms import Atom
from angr.knowledge_plugins.key_definitions.constants import OP_AFTER, OP_BEFORE
from angr.knowledge_plugins.key_definitions.definition import Definition
from angr.knowledge_plugins.key_definitions.liveness import Liveness


def _liveness(block_id=None) -> tuple[Liveness, list[Definition]]:
    arch = archinfo.ArchAMD64()
    liveness = Liveness()
    defs = []
    for stmt_idx, reg in enumerate(("rax", "rbx", "rcx")):
        codeloc = CodeLocation(0x1000, stmt_idx, block_id=block_id)
        liveness.at_new_stmt(codeloc)
        d = Definition(Atom.reg(reg, arch=arch), codeloc)
        liveness.add_def(d)
        defs.append(d)
    return liveness, defs


class TestLiveness(TestCase):
    def test_find_defs_at_raw_positional_stmt_idx(self):
        liveness, defs = _liveness()
        assert liveness.find_defs_at_raw(0x1000, None, 2) == set(defs[:2])
        assert liveness.find_defs_at_raw(0x1000, None, 2) == liveness.find_defs_at_raw(0x1000, None, stmt_idx=2)
        assert liveness.find_defs_at_raw(0x1000, None, 2, OP_AFTER) == set(defs)
        assert liveness.find_defs_at(CodeLocation(0x1000, 1), op=OP_BEFORE) == set(defs[:1])

    def test_find_defs_at_raw_block_id_is_keyword_only(self):
        params = inspect.signature(Liveness.find_defs_at_raw).parameters
        assert list(params) == ["self", "block_addr", "block_idx", "stmt_idx", "op", "block_id"]
        assert params["block_id"].kind is inspect.Parameter.KEYWORD_ONLY
        assert params["block_id"].default is None

        liveness, defs = _liveness(block_id="a")
        with self.assertRaises(TypeError):
            liveness.find_defs_at_raw(0x1000, None, 2, OP_BEFORE, "a")  # pylint:disable=too-many-function-args
        assert liveness.find_defs_at_raw(0x1000, None, 2, block_id="a") == set(defs[:2])
        assert liveness.find_defs_at_raw(0x1000, None, 2) == set()
        assert liveness.find_defs_at(CodeLocation(0x1000, 2, block_id="a")) == set(defs[:2])

    def test_keys_without_block_id_are_upstream_keys(self):
        liveness, _ = _liveness()
        liveness.at_new_block(CodeLocation(0x2000, 0), [CodeLocation(0x1000, 2)])
        assert liveness.curr_loc == (0x2000, None, 0)
        assert liveness.curr_block == (0x1000, None)
        for keys in (
            liveness.blockstart_to_defs,
            liveness.blockend_to_defs,
            liveness.loc_to_added_defs,
            liveness._node_max_stmt_id,
        ):
            assert set(keys) <= {(0x1000, None), (0x2000, None)}

    def test_keys_with_block_id(self):
        liveness, defs = _liveness(block_id="a")
        assert liveness.curr_loc == (0x1000, None, 2, "a")
        assert list(liveness.loc_to_added_defs) == [(0x1000, None, "a")]
        liveness.at_new_block(CodeLocation(0x2000, 0, block_id="b"), [CodeLocation(0x1000, 2, block_id="a")])
        assert liveness.blockstart_to_defs[(0x2000, None, "b")] == set(defs)


if __name__ == "__main__":
    main()
