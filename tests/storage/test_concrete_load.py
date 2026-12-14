from __future__ import annotations

import angr
from angr import claripy


def test_concrete_load_across_private_and_shared_pages():
    raw = bytes(range(256)) * 96
    base = 0x100000
    state = angr.load_shellcode(raw, arch="AMD64", load_address=base).factory.blank_state()
    size = state.memory.page_size
    # Two loader pages, one private page, then more shared pages and a symbolic tail.
    state.memory.store(base + 2 * size, b"edit")
    end = 5 * size + 21
    state.memory.store(base + end, claripy.BVS("tail", 8))
    result = state.memory.concrete_load(base + 7, len(raw) - 7)
    assert isinstance(result, memoryview)
    assert result == raw[7 : 2 * size] + b"edit" + raw[2 * size + 4 : end]
    state.memory.store(base + 2 * size, b"more")
    assert result[2 * size - 7 : 2 * size - 3] == b"edit"


def test_concrete_load_writable_view():
    state = angr.load_shellcode(b"original", arch="AMD64").factory.blank_state()
    view = state.memory.concrete_load(0, 8, writing=True)
    view[:4] = b"test"
    assert state.memory.concrete_load(0, 8) == b"testinal"
