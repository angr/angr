from __future__ import annotations

from typing import Any
from unittest import TestCase
from unittest.mock import patch

import angr
from angr import claripy
from angr.sim_type import (
    SimTypeArray,
    SimTypeChar,
    SimTypeInt,
    SimTypeLong,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeReference,
    SimTypeShort,
)
from angr.state_plugins.inspect import EventType
from angr.state_plugins.sim_action import SimActionData
from tests.common import minimal_project


class TestConcreteArrays(TestCase):
    """Typed array reads respect scalar semantics and observable memory effects."""

    def test_unaligned_arrays_match_scalar_reads(self):
        for arch in ("AMD64", "X86", "MIPS32", "MIPS64"):
            with self.subTest(arch=arch):
                self._check_unaligned(arch)

    def _check_unaligned(self, arch):
        state = angr.SimState(project=minimal_project(arch))
        base = 0x1FFD
        data = bytes(range(0x70, 0x90)) + bytes(range(0xE0, 0x100))
        state.memory.store(base, data)
        types = [SimTypeChar(), SimTypePointer(SimTypeInt()), SimTypeReference(SimTypeInt())]
        for signed in (True, False):
            types.extend(SimTypeNum(bits, signed=signed) for bits in (8, 16, 32, 64))
            types.extend(ty(signed=signed) for ty in (SimTypeShort, SimTypeInt, SimTypeLong, SimTypeLongLong))
        for ty in types:
            elem = ty.with_arch(state.arch)
            width = elem.size // 8
            expected = [elem.extract(state, base + i, concrete=True) for i in range(0, len(data), width)]
            arr = SimTypeArray(elem, len(expected))
            self.assertEqual(arr.extract(state, base, concrete=True), expected)
            self.assertEqual(arr.extract(state, claripy.BVV(base, state.arch.bits), concrete=True), expected)

    def test_arrays_preserve_symbolic_values_and_addresses(self):
        state = angr.SimState(project=minimal_project("AMD64"))
        state.memory.store(0x2000, b"ABCD")
        value = claripy.BVS("byte", 8)
        state.memory.store(0x2001, value)
        state.add_constraints(value == 0xFF)
        view = state.mem[0x2000].int8_t.array(4)
        self.assertEqual(view.concrete, [65, -1, 67, 68])
        self.assertTrue(view.resolved[1].symbolic)
        ptr = claripy.BVS("address", 64)
        state.add_constraints(ptr == 0x2002)
        self.assertEqual(state.mem[ptr].uint8_t.array(2).concrete, [67, 68])
        self.assertEqual(state.mem[0x2000].uint8_t.array(0).concrete, [])

    def test_bulk_read_observes_changes_on_each_fork(self):
        state = angr.SimState(project=minimal_project("AMD64"))
        state.memory.store(0x1FFF, b"\0\x80\xff\x7f")
        child = state.copy()
        with patch.object(state.memory, "concrete_load", wraps=state.memory.concrete_load) as load:
            values = state.mem[0x1FFF].int16_t.array(2).concrete
            self.assertEqual(values, [-32768, 32767])
            load.assert_called_once_with(0x1FFF, 4)
        values[0] = 123
        child.memory.store(0x2000, b"\x01")
        self.assertEqual(child.mem[0x1FFF].int16_t.array(2).concrete, [256, 32767])
        self.assertEqual(state.mem[0x1FFF].int16_t.array(2).concrete, [-32768, 32767])

    def test_array_wrap_and_custom_type(self):
        state = angr.SimState(project=minimal_project("AMD64"))
        state.memory.store(0xFF, b"AB")
        state.memory.store(0, b"C")
        self.assertEqual(state.mem[claripy.BVV(0xFF, 8)].uint8_t.array(2).concrete, [65, 67])

        class CustomNumber(SimTypeNum):
            """A scalar type with its own concrete representation."""

            def extract(self, state, addr, concrete=False) -> Any:
                return -1

        self.assertEqual(SimTypeArray(CustomNumber(8), 2).extract(state, 0xFF, concrete=True), [-1, -1])

    def test_array_read_events_and_actions(self):
        state = angr.SimState(project=minimal_project("AMD64"))
        state.memory.store(0x1000, b"abcd")
        inspected = state.copy()
        reads = []
        inspected.inspect.b(
            EventType.MEM_READ, when=angr.BP_AFTER, action=lambda st: reads.append(st.inspect.attrs.mem_read_address)
        )
        self.assertEqual(inspected.mem[0x1000].uint16_t.array(2).concrete, [0x6261, 0x6463])
        self.assertEqual(reads, [0x1000, 0x1002])
        state.options.add(angr.options.AUTO_REFS)
        self.assertEqual(state.mem[0x1000].uint16_t.array(2).concrete, [0x6261, 0x6463])
        actions = [
            a.actual_addrs
            for a in state.history.recent_actions
            if isinstance(a, SimActionData) and a.type == "mem" and a.action == "read"
        ]
        self.assertEqual(actions, [[0x1000], [0x1002]])

    def test_array_page_access(self):
        state = angr.SimState(project=minimal_project("AMD64"))
        state.memory.store(0x1FFE, b"ab")
        state.options.add(angr.options.STRICT_PAGE_ACCESS)
        self.assertEqual(state.mem[0x1FFE].char.array(2).concrete, [b"a", b"b"])
        with self.assertRaises(angr.errors.SimSegfaultException):
            _ = state.mem[0x1FFE].char.array(3).concrete
