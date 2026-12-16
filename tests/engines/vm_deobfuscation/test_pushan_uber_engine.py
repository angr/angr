#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.engines.vm_deobfuscation"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.engines import UberEngine
from angr.engines.vm_deobfuscation import PushanUberEngine

# cmp rdi, 5; jne +3; mov eax, 1; ret; xor eax, eax; ret
CODE = b"\x48\x83\xff\x05\x75\x06\xb8\x01\x00\x00\x00\xc3\x31\xc0\xc3"


class TestPushanUberEngine(unittest.TestCase):
    def test_same_successors_as_uber_engine(self):
        proj = angr.load_shellcode(CODE, "amd64", load_address=0x1000, selfmodifying_code=True)

        def step(engine_cls):
            state = proj.factory.blank_state(addr=0x1000)
            successors = engine_cls(proj).process(state)
            return sorted((s.addr, s.history.jumpkind) for s in successors.flat_successors)

        expected = [(0x1006, "Ijk_Boring"), (0x100C, "Ijk_Boring")]
        assert step(UberEngine) == expected
        assert step(PushanUberEngine) == expected

    def test_default_engine_of_a_project(self):
        proj = angr.load_shellcode(CODE, "amd64", load_address=0x1000, engine=PushanUberEngine, selfmodifying_code=True)
        assert type(proj.factory.default_engine) is PushanUberEngine
        simgr = proj.factory.simgr(proj.factory.blank_state(addr=0x1000))
        simgr.step()
        assert sorted(s.addr for s in simgr.active) == [0x1006, 0x100C]


if __name__ == "__main__":
    unittest.main()
