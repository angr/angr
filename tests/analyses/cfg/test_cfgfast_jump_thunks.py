#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import unittest

import angr

BASE_ADDR = 0x400000


class TestCfgfastJumpThunks(unittest.TestCase):
    def test_key_function_info_is_copied_to_jump_thunks(self):
        functions = {
            "dispatcher": "ffe0",  # jmp rax
            "thunk": "e9ebffffff",  # jmp dispatcher
            "thunk_to_thunk": "e9ebffffff",  # jmp thunk
            "import_stub": "ff252a000000",  # jmp qword ptr [pointer]
            "caller": "e8bbffffffc3",  # call dispatcher; ret
            "tail_caller": "31c0e9a9ffffff",  # xor eax, eax; jmp dispatcher
        }
        code = b"".join(bytes.fromhex(body).ljust(0x10, b"\xcc") for body in functions.values())
        # The pointer of the import stub holds the address of the thunk
        code += (BASE_ADDR + 0x10).to_bytes(8, "little")
        addrs = {name: BASE_ADDR + i * 0x10 for i, name in enumerate(functions)}

        proj = angr.load_shellcode(code, arch="amd64", load_address=BASE_ADDR)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(BASE_ADDR, BASE_ADDR + 0x60)],
            function_starts=list(addrs.values()),
            start_at_entry=False,
            force_smart_scan=False,
        )
        marked = {name for name, addr in addrs.items() if cfg.kb.functions[addr].info.get("jmp_rax") is True}
        assert marked == {"dispatcher", "thunk", "thunk_to_thunk", "import_stub"}


if __name__ == "__main__":
    unittest.main()
