from __future__ import annotations

import pytest

from angr import claripy


@pytest.mark.parametrize("make", [claripy.Solver, claripy.SolverComposite])
@pytest.mark.parametrize("width", [4, 8, 31, 32, 64])
def test_linear_wraparound_and_extra_rows(make, width):
    x, y = (claripy.BVS(name, width) for name in ("x", "y"))
    # The determinant is odd. The solution is unique even after wraparound.
    s = make()
    s.add([3 * x - 2 * y == -17, (x << 1) + 5 * y == 14, x + y == 1])
    mask = (1 << width) - 1
    assert s.batch_eval([x, y], 1) == [((-3) & mask, 4)]
    assert s.satisfiable()
    assert not s.satisfiable(extra_constraints=[x == 0])
    branch = s.branch()
    branch.add(y != 4)
    assert not branch.satisfiable()
    assert s.eval(y, 2) == [4]


def test_linear_extended_fields_across_word_boundary():
    raw = claripy.BVS("record", 104)
    x, y = raw[67:60].sign_extend(24), raw[103:96].zero_extend(24)
    s = claripy.Solver()
    s.add([3 * x + y == 230, x + 2 * y == 475, raw[67:60] > 0x80])
    assert s.satisfiable()
    ((word, a, b),) = s.batch_eval([raw, x, y], 1)
    assert (a, b) == (0xFFFFFFFD, 239)
    assert (word >> 60) & 0xFF == 0xFD
    assert word >> 96 == 239
    s.add(raw[63:60] != 13)
    assert not s.satisfiable()


def test_linear_even_pivot_and_underdetermined_models():
    x, y = (claripy.BVS(name, 4) for name in ("x", "y"))
    s = claripy.Solver()
    s.add([2 * x + y == 11, 4 * x + y == 1, y != 0])
    assert s.satisfiable()
    assert set(s.batch_eval([x, y], 4)) == {(3, 5), (11, 5)}
    s.add(x > 7)
    assert s.eval(x, 1) == [11]
    s.add(x < 8)
    assert not s.satisfiable()
    free = claripy.Solver()
    free.add([x + y == 7, 3 * x + 3 * y == 5])
    assert set(free.batch_eval([x, y], 17)) == {(i, (7 - i) % 16) for i in range(16)}


def test_product_bytes_and_nonlinear_side_condition():
    x = claripy.BVS("word", 32)
    product = x * 37
    hi = product.reversed[7:0]
    possible = {0x10, 0x11, 0x12, 0xFF}
    words = {((b << 24 | 0x123456) * pow(37, -1, 1 << 32)) % (1 << 32) for b in possible}
    s = claripy.Solver()
    s.add([product[23:0].reversed == 0x563412, claripy.Or(claripy.And(hi >= 16, hi <= 18), hi == 255)])
    square = x * x
    expected = {w for w in words if (w * w) & 0xFFFFFFFF < 0x80000000}
    assert 0 < len(expected) < len(words)
    s.add(square < 0x80000000)
    assert s.eval(x, 1)[0] in expected
    assert set(s.eval(x, 5)) == expected
    for w in expected:
        s.add(x != w)
    assert not s.satisfiable()
