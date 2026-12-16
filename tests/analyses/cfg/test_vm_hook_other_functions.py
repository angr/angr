#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import tempfile
import types
import unittest

import angr
from angr.analyses.cfg.cfg_vm_deobfuscation import CFGVMDeobfuscation
from angr.utils.pushan_artifacts import ArtifactStore

# sub rsp, 0x28; ret
FRAME = b"\x48\x83\xec\x28\xc3"
START, OTHER, PLAIN = 0x1000, 0x1010, 0x1020


def _hook(starts, enabled=True):
    code = FRAME.ljust(0x10, b"\xcc") + FRAME.ljust(0x10, b"\xcc") + b"\x90\xc3"
    proj = angr.load_shellcode(code, arch="amd64", load_address=START, selfmodifying_code=True)
    state = proj.factory.blank_state()
    with tempfile.TemporaryDirectory() as tmp:
        fake = types.SimpleNamespace(
            project=proj, hook_other_functions=enabled, _starts=starts(state), artifacts=ArtifactStore(tmp)
        )
        fake._is_start_addr = types.MethodType(CFGVMDeobfuscation._is_start_addr, fake)
        for addr in (START, OTHER, PLAIN):
            CFGVMDeobfuscation._hook_other_function(fake, state, addr)
        logged = fake.artifacts.path("runtime_hooked_addrs")
        return proj, logged.read_text() if logged.exists() else ""


class TestHookOtherFunctions(unittest.TestCase):
    def test_start_block_is_not_hooked(self):
        starts = {
            "tuple": lambda _: [(START, None)],
            "int": lambda _: (START,),
            "state": lambda s: [s.copy()],
        }
        for name, make in starts.items():
            with self.subTest(name):
                proj, logged = _hook(lambda s, make=make: _at_start(make(s)))
                assert not proj.is_hooked(START)
                assert proj.is_hooked(OTHER)
                assert not proj.is_hooked(PLAIN)
                assert logged == f"{OTHER:#x}\n"

    def test_disabled(self):
        proj, logged = _hook(lambda _: [(START, None)], enabled=False)
        assert not proj.is_hooked(START)
        assert not proj.is_hooked(OTHER)
        assert logged == ""


def _at_start(starts):
    for start in starts:
        if isinstance(start, angr.SimState):
            start.regs.rip = START
    return starts


if __name__ == "__main__":
    unittest.main()
