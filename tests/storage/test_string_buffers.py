from __future__ import annotations

from struct import pack
from unittest import TestCase
from unittest.mock import patch

import angr
from angr import claripy
from angr.calling_conventions import PointerWrapper
from angr.sim_type import SimTypeString, SimTypeWString
from angr.state_plugins.inspect import EventType
from tests.common import minimal_project


class TestStringViews(TestCase):
    def test_page_boundaries_and_forks(self):
        state = minimal_project().factory.blank_state()
        base = 0x1FFF
        data = bytes(range(1, 256)) * 20
        state.memory.store(base, data + b"\0")
        child = state.copy()
        child.memory.store(base + 1, b"\0")
        with patch.object(state.memory, "concrete_load", wraps=state.memory.concrete_load) as load:
            self.assertEqual(state.mem[claripy.BVV(base, 64)].string.concrete, data)
            self.assertEqual(load.call_count, 3)
        self.assertTrue(state.mem[base].string.resolved.identical(claripy.BVV(data)))
        self.assertEqual(child.mem[base].string.concrete, data[:1])
        self.assertEqual(child.mem[base + 1].string.concrete, b"")
        self.assertEqual(len(child.mem[base + 1].string.resolved), 0)
        self.assertEqual(SimTypeString(length=3).extract(child, base, True), b"\x01\0\x03")

    def test_wide_code_units(self):
        for arch, order in (("AMD64", "<"), ("MIPS32", ">")):
            state = minimal_project(arch).factory.blank_state()
            units = [0x41, 0x100, 0xD800, 0xDC00, 0xDFFF, 0x42]
            data = pack(f"{order}{len(units)}H", *units)
            for base in (0x1FFF, 0x2FFF - len(data)):
                state.memory.store(base, data + b"\0\0")
                self.assertEqual(state.mem[base].wstring.concrete, "".join(map(chr, units)))
                self.assertTrue(state.mem[base].wstring.resolved.identical(claripy.BVV(data)))
                self.assertEqual(state.mem[base + len(data)].wstring.concrete, "")

    def test_symbolic_and_wrapping_reads(self):
        state = minimal_project().factory.blank_state()
        state.memory.store(0x2000, b"AB")
        state.memory.store(0x2002, claripy.BVS("word", 16))
        for ty, expected in ((SimTypeString(), b"AB"), (SimTypeWString(), "\u4241")):
            self.assertEqual(ty.extract(state, 0x2000, True), expected)
            with self.assertRaisesRegex(ValueError, "symbolic string"):
                ty.extract(state, 0x2002, True)
        state.memory.store(0xFF, b"AX\0")
        state.memory.store(0, b"B\0")
        self.assertEqual(state.mem[claripy.BVV(0xFF, 8)].string.concrete, b"AB")

    def test_page_permissions(self):
        state = minimal_project().factory.blank_state()
        state.memory.store(0x1FFE, b"A\0")
        state.options.add(angr.options.STRICT_PAGE_ACCESS)
        self.assertEqual(state.mem[0x1FFE].string.concrete, b"A")
        self.assertNotIn(2, state.memory._pages)
        state.memory.store(0x1FFF, b"B")
        with self.assertRaises(angr.errors.SimSegfaultException):
            _ = state.mem[0x1FFE].string.concrete


class TestCallBuffers(TestCase):
    def test_layout(self):
        for arch in ("AMD64", "MIPS32"):
            project = minimal_project(arch)
            data = bytes(range(256)) * 17
            symbolic = claripy.BVS("buffer", len(data) * 8)
            base = 0x1FFF
            state = project.factory.call_state(
                0,
                "café",
                PointerWrapper(data, buffer=True),
                PointerWrapper(symbolic, buffer=True),
                b"A\0B",
                prototype="void f(char *, void *, void *, char *)",
                alloc_base=base,
                grow_like_stack=False,
            )
            self.assertEqual(bytes(state.memory.concrete_load(base, 6 + len(data))), b"caf\xc3\xa9\0" + data)
            ptr = base + 6 + len(data)
            self.assertTrue(state.memory.load(ptr, len(data)).identical(symbolic))
            self.assertTrue(state.memory.load(ptr + 3, 1).identical(symbolic.get_byte(3)))
            self.assertEqual(bytes(state.memory.concrete_load(ptr + len(data), 4)), b"A\0B\0")

    def test_one_store_per_buffer(self):
        project = minimal_project()
        state = project.factory.blank_state()
        data = b"A" * 1024
        buf = PointerWrapper(claripy.BVS("input", 8192), buffer=True)
        with patch.object(state.memory, "store", wraps=state.memory.store) as store:
            project.factory.cc().setup_callsite(
                state, 0, [data, buf], "void f(char *, void *)", alloc_base=0x2000, grow_like_stack=False
            )
        writes = [(state.solver.eval(c.args[0]), len(c.args[1])) for c in store.call_args_list]
        self.assertEqual(
            [(ptr, bits) for ptr, bits in writes if 0x2000 <= ptr < 0x2801], [(0x2000, 8200), (0x2401, 8192)]
        )

    def test_mixed_buffer_keeps_concrete_prefix(self):
        project = minimal_project()
        symbolic = claripy.BVS("byte", 8)
        data = claripy.Concat(claripy.BVV(b"AB"), symbolic, claripy.BVV(b"C"))
        state = project.factory.call_state(0, PointerWrapper(data, buffer=True), prototype="void f(void *)")
        addr = state.solver.eval(state.regs.rdi)
        self.assertEqual(bytes(state.memory.concrete_load(addr, 4)), b"AB")
        self.assertTrue(state.memory.load(addr + 2, 1).identical(symbolic))
        self.assertEqual(state.memory.load(addr + 3, 1).concrete_value, ord("C"))

    def test_action_tracking(self):
        project = minimal_project()
        state = project.factory.blank_state()
        state.options.add(angr.options.AUTO_REFS)
        project.factory.cc().setup_callsite(
            state, 0, [b"AB"], "void f(char *)", alloc_base=0x2000, grow_like_stack=False
        )
        self.assertEqual(state.mem[0x2000].string.concrete, b"AB")
        actions = [
            (a.action, a.actual_addrs)
            for a in state.history.recent_actions
            if a.type == "mem" and a.actual_addrs and 0x2000 <= a.actual_addrs[0] < 0x2003
        ]
        self.assertEqual(actions, [(kind, [addr]) for kind in ("write", "read") for addr in range(0x2000, 0x2003)])

    def test_inspection(self):
        project = minimal_project()
        base = project.factory.blank_state()
        reads, writes = [], []
        base.inspect.b(
            EventType.MEM_READ, when=angr.BP_AFTER, action=lambda s: reads.append(s.inspect.attrs.mem_read_address)
        )
        base.inspect.b(
            EventType.MEM_WRITE,
            when=angr.BP_AFTER,
            action=lambda s: writes.append(s.solver.eval(s.inspect.attrs.mem_write_address)),
        )
        state = project.factory.call_state(
            0, b"AB", prototype="void f(char *)", base_state=base, alloc_base=0x2000, grow_like_stack=False
        )
        self.assertEqual(writes[:3], [0x2000, 0x2001, 0x2002])
        reads.clear()
        self.assertEqual(state.mem[0x2000].string.concrete, b"AB")
        self.assertEqual(reads, [0x2000, 0x2001, 0x2002])
