# pylint:disable=missing-class-docstring,no-self-use
"""AIL statements are immutable from Python: a statement with different tags is a copy made by with_tags()."""

from __future__ import annotations

import unittest

import pytest

from angr.ailment.expression import Const, Tmp
from angr.ailment.statement import Assignment


class TestStatementImmutable(unittest.TestCase):
    def test_fields_and_tags_are_read_only(self):
        stmt = Assignment(1, Tmp(2, 0, 64), Const(3, 1, 64), ins_addr=0x1000)
        with pytest.raises(AttributeError):
            stmt.src = Const(4, 2, 64)
        with pytest.raises(AttributeError):
            stmt.tags = {}
        for mutate in (
            lambda tags: tags.__setitem__("ins_addr", 0x2000),
            lambda tags: tags.__delitem__("ins_addr"),
            lambda tags: tags.update({"ins_addr": 0x2000}),
            lambda tags: tags.pop("ins_addr"),
            lambda tags: tags.setdefault("x", 1),
        ):
            with pytest.raises(TypeError):
                mutate(stmt.tags)
        assert stmt.tags == {"ins_addr": 0x1000}
        # a copy of the tags is an ordinary writable mapping
        tags = stmt.tags.copy()
        tags["x"] = 1
        assert stmt.tags == {"ins_addr": 0x1000}

    def test_with_tags(self):
        stmt = Assignment(1, Tmp(2, 0, 64), Const(3, 1, 64), ins_addr=0x1000)
        new_stmt = stmt.with_tags({**stmt.tags, "ins_addr": 0x2000, "x": 1})
        assert new_stmt is not stmt
        assert new_stmt.idx == stmt.idx
        assert new_stmt.likes(stmt)
        assert new_stmt.tags == {"ins_addr": 0x2000, "x": 1}
        assert stmt.tags == {"ins_addr": 0x1000}
        # the tags are replaced, not merged
        assert new_stmt.with_tags({}).tags == {}

        expr = Const(3, 1, 64, ins_addr=0x1000)
        new_expr = expr.with_tags({"ins_addr": 0x2000})
        assert (new_expr.idx, new_expr.value, new_expr.bits) == (3, 1, 64)
        assert new_expr.tags == {"ins_addr": 0x2000}
        assert expr.tags == {"ins_addr": 0x1000}


if __name__ == "__main__":
    unittest.main()
