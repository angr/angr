from __future__ import annotations

import pytest

import angr
from angr import claripy
from tests.common import minimal_project


@pytest.mark.parametrize("arch", ["AMD64", "MIPS32"])
def test_silent_ip_tracks_the_register_file(arch):
    state = minimal_project(arch).factory.blank_state()
    state.addr = 0x10203040
    assert state.addr == 0x10203040
    clone = state.copy()
    offset, size = clone.arch.registers["ip"]
    last = offset if clone.registers.endness == "Iend_LE" else offset + size - 1
    clone.registers.store(last, claripy.BVV(0x56, 8))
    assert clone.addr == 0x10203056
    assert state.addr == 0x10203040

    byte = claripy.BVS("last_byte", 8)
    clone.registers.store(last, byte)
    assert clone._ip.symbolic
    with pytest.raises(angr.errors.SimValueError):
        _ = clone.addr
    clone.add_constraints(byte == 0x78)
    assert clone.addr == 0x10203078
    clone.addr = 0
    assert clone.addr == 0
    assert state.addr == 0x10203040


def test_silent_ip_preserves_annotations_and_observable_reads():
    state = minimal_project().factory.blank_state()
    state.addr = 0x8000
    reads = []

    def override(s):
        reads.append(s.inspect.attrs.reg_read_offset)
        s.inspect.attrs.reg_read_expr = claripy.BVV(0x1234, s.arch.bits)

    state.inspect.b("reg_read", when=angr.BP_BEFORE, action=override)
    state.options.add(angr.options.AUTO_REFS)
    previous = len(state.history.recent_actions)
    assert state.addr == 0x8000
    assert state.regs._ip.concrete_value == 0x8000
    assert not reads
    assert len(state.history.recent_actions) == previous
    assert state.ip.concrete_value == 0x1234
    assert reads == [state.arch.ip_offset]
    annotated = claripy.BVV(0x9000, state.arch.bits).annotate(claripy.RegionAnnotation("code", 0))
    state._ip = annotated
    assert state._ip.annotations == annotated.annotations
    assert state.addr == 0x9000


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
