from __future__ import annotations

from unittest.mock import patch

import angr


def test_concrete_dump_rounds_to_rows_and_preserves_ascii_order():
    state = angr.load_shellcode(b"abc\x00\xff \t~X\n01", arch="AMD64").factory.blank_state()
    assert state.memory.hex_dump(0, 7, word_size=3, words_per_row=2) == (
        "0: 616263 00ff20 abc.. \n6: 097e58 0a3031 .~X.01\n"
    )
    assert (
        state.memory.hex_dump(
            0, 12, word_size=3, words_per_row=2, endianness="Iend_LE", unprintable_char="·", solve=True
        )
        == "0: 636261 20ff00 abc·· \n6: 587e09 31300a ·~X·01\n"
    )


def test_concrete_dump_observes_inspected_load():
    state = angr.load_shellcode(b"data", arch="AMD64").factory.blank_state()
    sizes = []

    def substitute(s):
        sizes.append(s.inspect.attrs.mem_read_length)
        s.inspect.attrs.mem_read_expr = angr.claripy.BVV(b"view")

    state.inspect.b("mem_read", when=angr.BP_AFTER, action=substitute)
    assert state.memory.hex_dump(0, 4, words_per_row=1, inspect=True) == "0: 76696577 view\n"
    assert sizes == [4]


def test_dump_spanning_concrete_and_symbolic_pages():
    state = angr.load_shellcode(b"abCD", arch="AMD64", load_address=0x1FFE).factory.blank_state()
    assert state.memory.hex_dump(0x1FFE, 3, words_per_row=1) == "1ffe: 61624344 abCD\n"
    c = angr.claripy.BVS("char", 8)
    state.memory.store(0x2000, c)
    assert state.memory.hex_dump(0x1FFE, 3, words_per_row=1) == "1ffe: 6162??44 ab?D\n"
    assert (
        state.memory.hex_dump(0x1FFE, 3, words_per_row=1, solve=True, extra_constraints=[c == 99])
        == "1ffe: 61626344 abcD\n"
    )


def test_dump_read_actions():
    state = angr.load_shellcode(b"data", arch="AMD64", load_address=0x1000).factory.blank_state()
    state.options.add(angr.options.AUTO_REFS)
    assert state.memory.hex_dump(0x1000, 4, words_per_row=1, disable_actions=False) == "1000: 64617461 data\n"
    reads = [a.actual_addrs for a in state.history.recent_actions if a.type == "mem" and a.action == "read"]
    assert reads == [[0x1000]]


def test_concrete_dump_avoids_per_byte_evaluation():
    data = bytes(range(256))
    state = angr.load_shellcode(data, arch="AMD64").factory.blank_state()
    with patch.object(state.solver, "eval_one", wraps=state.solver.eval_one) as evaluate:
        rows = state.memory.hex_dump(0, len(data)).splitlines()
        assert not evaluate.called
    assert len(rows) == 16
    assert rows[0] == "0: 00010203 04050607 08090a0b 0c0d0e0f ................"
    assert rows[4] == "40: 40414243 44454647 48494a4b 4c4d4e4f @ABCDEFGHIJKLMNO"
    assert rows[-1] == "f0: f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff ................"
