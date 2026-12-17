from __future__ import annotations

import pickle

import angr
from angr import claripy
from tests.common import minimal_project


def test_page_ownership_across_nested_forks():
    parent = minimal_project().factory.blank_state()
    base = 0x10000
    size = parent.memory.page_size
    parent.memory.store(base, bytes(range(256)) * (size // 256 * 3))
    left, right = parent.copy(), parent.copy()
    left.memory.store(base, 1, size=1)
    grandchild = left.copy()
    left.memory.store(base, 2, size=1)
    parent.memory.permissions(base, 1)
    right.memory.unmap_region(base, size)
    right.memory.map_region(base, size, 3, init_zero=True)
    view = right.memory.concrete_load(base, 1, writing=True)
    view[0] = 3

    for state, value in ((parent, 0), (left, 2), (grandchild, 1), (right, 3)):
        assert state.memory.load(base, 1).concrete_value == value
        assert state.memory.permissions(base).concrete_value == (1 if state is parent else 3)
        assert state.memory._pages[base // size + 1] is parent.memory._pages[base // size + 1]

    # A single write crossing a page boundary must privatize both pages.
    grandchild.memory.store(base + size - 1, b"ab")
    assert grandchild.memory.load(base + size - 1, 2).concrete_value == 0x6162
    assert left.memory.load(base + size - 1, 2).concrete_value == 0xFF00
    assert parent.memory.load(base + size - 1, 2).concrete_value == 0xFF00


def test_pickled_forks_keep_independent_page_ownership():
    initial = minimal_project().factory.blank_state()
    initial.memory.store(0x4000, b"AB")
    left, right = pickle.loads(pickle.dumps((initial, initial.copy())))
    left.memory.store(0x4000, b"C")
    right.memory.store(0x4001, b"D")
    assert left.memory.load(0x4000, 2).concrete_value == 0x4342
    assert right.memory.load(0x4000, 2).concrete_value == 0x4144


def test_concrete_store_shares_index_until_symbolic_writes():
    state = minimal_project().factory.blank_state()
    x, y, z = (claripy.BVS(name, 32) for name in ("x", "y", "z"))
    state.memory.store(0x1000, x)
    state.memory.store(0x1008, 0, size=4)
    left, right = state.copy(), state.copy()
    left.memory.store(0x1008, 1, size=4)
    right.memory.store(0x1008, 2, size=4)
    assert left.memory._pages[1] is not right.memory._pages[1]
    assert left.memory._pages[1].symbolic_data is right.memory._pages[1].symbolic_data
    assert set(left.memory.changed_bytes(right.memory)) == {0x100B}

    # The original page also needs to detach when it is written first.
    state.memory.store(0x1000, y)
    left.memory.store(0x1000, z)
    for s, symbol, n in ((state, y, 0), (left, z, 1), (right, x, 2)):
        assert s.memory.load(0x1000, 4) is symbol
        assert s.memory.load(0x1008, 4).concrete_value == n


def test_symbolic_index_detaches_on_fill_and_replace():
    state = minimal_project().factory.blank_state(add_options={angr.options.REVERSE_MEMORY_NAME_MAP})
    x, y = claripy.BVS("x", 32), claripy.BVS("y", 32)
    state.memory.store(0x2000, x)
    child = state.copy()
    child.memory.store(0x2008, 1, size=4)
    child.memory.replace_all(x, y)
    assert child.memory.load(0x2000, 4) is y
    assert state.memory.load(0x2000, 4) is x
    other = state.copy()
    other.memory.store(0x2008, 2, size=4)
    other.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
    assert other.memory.load(0x2020, 8).concrete_value == 0
    assert state.memory.load(0x2020, 8).symbolic
