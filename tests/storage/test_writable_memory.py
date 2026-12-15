from __future__ import annotations

import angr


def test_writable_view_stops_before_a_nonadjacent_page():
    parent = angr.load_shellcode(b"original", arch="AMD64").factory.blank_state()
    start = 2 * parent.memory.page_size - 2
    parent.memory.store(start, b"abcd")
    child = parent.copy()

    view = child.memory.concrete_load(start, 4, writing=True)
    assert isinstance(view, memoryview) and bytes(view) == b"ab"
    view[:] = b"12"
    tail = child.memory.concrete_load(start + len(view), 4 - len(view), writing=True)
    assert isinstance(tail, memoryview) and bytes(tail) == b"cd"
    tail[:] = b"34"

    assert child.memory.concrete_load(start, 4) == b"1234"
    assert parent.memory.concrete_load(start, 4) == b"abcd"
