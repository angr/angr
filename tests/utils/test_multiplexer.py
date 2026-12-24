# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import copy
import operator
import pickle
import unittest

from angr.utils.multiplexer import MP


class Number:
    def __init__(self, i: int):
        self.i = i
        self.cells = [i, i + 1]

    def add(self, j: Number | int) -> Number:
        return Number(self.i + (j.i if isinstance(j, Number) else j))

    def scale(self, factor: int = 1) -> Number:
        return Number(self.i * factor)

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Number) and self.i == o.i

    def __hash__(self) -> int:
        return hash(self.i)


class TestMultiplexer(unittest.TestCase):
    def test_getattr(self):
        mp = MP([Number(10), Number(20), Number(30)])
        assert mp.i.mp_items == [10, 20, 30]
        assert repr(mp.i) == "MP([10, 20, 30])"

    def test_setattr(self):
        mp = MP([Number(10), Number(20), Number(30)])
        mp.i = 5
        assert mp.i.mp_items == [5, 5, 5]
        mp.i = MP([1, 2, 3])
        assert mp.i.mp_items == [1, 2, 3]

    def test_call(self):
        mp = MP([Number(10), Number(20), Number(30)])
        assert mp.add(5).mp_items == [Number(15), Number(25), Number(35)]
        assert mp.add(mp).mp_items == [Number(20), Number(40), Number(60)]
        assert mp.scale(factor=MP([1, 2, 3])).i.mp_items == [10, 40, 90]

    def test_items(self):
        mp = MP([Number(10), Number(20), Number(30)])
        assert mp.cells[0].mp_items == [10, 20, 30]
        assert mp.cells[MP([0, 1, 0])].mp_items == [10, 21, 30]
        mp.cells[1] = MP([7, 8, 9])
        assert mp.cells.mp_items == [[10, 7], [20, 8], [30, 9]]

    def test_list_operations(self):
        mp = MP([Number(30), Number(10), Number(20)])
        assert mp.i.mp_first == 30
        assert mp.i.mp_last == 20
        assert mp.cells.mp_len() == [2, 2, 2]
        assert mp.i.mp_map(str).mp_items == ["30", "10", "20"]
        assert mp.i.mp_filter(lambda i: i > 10).mp_items == [30, 20]
        assert mp.i.mp_sorted(reverse=True).mp_items == [30, 20, 10]
        assert mp.i.mp_reduce(operator.add) == 60
        assert mp.i.mp_reduce(operator.add, initial=10) == 70
        assert mp.cells.mp_flatten().mp_items == [30, 31, 10, 11, 20, 21]
        assert sorted(MP([[1, 2], [2, 3]]).mp_union().mp_items) == [1, 2, 3]

    def test_dir(self):
        names = dir(MP([Number(1), "text"]))
        assert "mp_items" in names
        assert "mp_map" in names
        assert "__eq__" in names
        assert "add" not in names
        assert "mp_items" in dir(MP([]))

    def test_copy_and_pickle(self):
        mp = MP([1, 2, 3])
        assert copy.copy(mp).mp_items == [1, 2, 3]
        assert pickle.loads(pickle.dumps(mp)).mp_items == [1, 2, 3]


if __name__ == "__main__":
    unittest.main()
