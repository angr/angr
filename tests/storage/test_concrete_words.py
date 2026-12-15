from __future__ import annotations

import pytest

import angr
from angr import claripy
from tests.common import minimal_project


def test_concrete_words_endness_conditions_and_permissions():
    state = minimal_project().factory.blank_state()
    state.memory.store(0x1000, bytes(range(32)))
    for start, length in ((0, 8), (1, 4), (7, 2), (7, 17), (16, 16)):
        raw = bytes(range(start, start + length))
        for endness in ("Iend_LE", "Iend_BE"):
            value = state.memory.load(0x1000 + start, length, endness=endness)
            assert value.concrete_value == int.from_bytes(raw, "little" if endness == "Iend_LE" else "big")
            assert len(value) == 8 * length
    cond = claripy.BoolS("cond")
    read = state.memory.load(0x1002, 1, condition=cond, fallback=claripy.BVV(0, 8))
    assert set(state.solver.eval_upto(read, 3)) == {0, 2}
    state.memory.permissions(0x1000, 2)
    state.options.add(angr.options.STRICT_PAGE_ACCESS)
    with pytest.raises(angr.errors.SimSegfaultException):
        state.memory.load(0x1000, 8)
