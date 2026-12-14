from __future__ import annotations

import random
from unittest.mock import patch

from angr.analyses.bindiff import BinDiff, _euclidean_dist, _get_closest_matches


def test_ties_and_filters():
    # Equal distances on opposite sides of the pivot. Duplicate targets still rule out a unique match.
    a = {0: (2, 1, 0)}
    b = {1: (1, 1, 0), 2: (3, 1, 0), 3: (3, 1, 0)}
    assert BinDiff._get_function_matches(a, b) == []
    assert BinDiff._get_function_matches(a, b, filter_set_b={1, 2}) == []
    assert BinDiff._get_function_matches(a, b, filter_set_b={2, 3}) == []
    assert BinDiff._get_function_matches(a, b, filter_set_b={2}) == [(0, 2)]
    assert BinDiff._get_function_matches(b, a, filter_set_a={1}) == [(1, 0)]


def test_repeated_attributes():
    a = {i: (1, 0, 0) for i in range(50)}
    b = {i: (1, 0, 0) for i in range(50)}
    a[50] = (7, 8, 4)
    b[51] = (7, 8, 3)
    # Bound the work independently of how many functions have the same attributes.
    with patch("angr.analyses.bindiff._euclidean_dist", wraps=_euclidean_dist) as distance:
        assert BinDiff._get_function_matches(a, b) == [(50, 51)]
        assert distance.call_count <= 4


def test_function_matches_against_exhaustive_search():
    rng = random.Random(1843)
    for _ in range(60):
        a, b = (
            {i: (rng.randrange(5), rng.randrange(5), rng.randrange(2)) for i in range(rng.randrange(25))}
            for _ in range(2)
        )
        forward = _get_closest_matches(a, b)
        backward = _get_closest_matches(b, a)
        expected = [(x, ys[0]) for x, ys in forward.items() if len(ys) == 1 and backward[ys[0]] == [x]]
        assert BinDiff._get_function_matches(a, b) == expected
