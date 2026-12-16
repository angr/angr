#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

from angr.sim_type import SimTypeBottom
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestGoStackCheckPreamble(unittest.TestCase):
    def test_main_main_body_survives(self):
        bin_path = os.path.join(test_location, "x86_64", "go", "go1.22.5", "basics")
        func_addr = 0x470720  # main.main
        proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, window=0x2000, expand_call_tree=False)
        func = proj.kb.functions[func_addr]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        assert dec.structuring_failures == []

        text = dec.codegen.text
        # the stack-growth preamble is a loop back to the entry, not a recursive call
        assert "while (" in text
        # the stub is outside the recovered regions, and its call still takes no arguments
        assert "runtime.morestack_noctxt.abi0();" in text
        assert "main.main(" not in text.split("\n{", 1)[1]
        # the body after the preamble is present
        for callee in ("main.parse(", "main.fib(", "main.manhattan(", "runtime.printunlock("):
            assert callee in text, f"{callee} missing from decompilation output"

    def test_morestack_takes_no_arguments(self):
        # the symbols of a stripped binary do not have the ".abi0" suffix
        bin_path = os.path.join(test_location, "x86_64", "go", "go1.22.5", "maps_stripped")
        # runtime.persistentalloc.func1 is a closure, so its preamble calls runtime.morestack
        func_addr = 0x40DF00
        # runtime.morestack, runtime.morestack_noctxt, runtime.morestackc and its ABI wrapper
        stubs = (0x466BC0, 0x466C40, 0x465AE0, 0x46B120)
        # we run CompleteCallingConventions without and with the stubs
        for extra in ((), stubs):
            with self.subTest(stubs_covered=bool(extra)):
                proj, cfg = load_project_with_scoped_cfg(
                    bin_path, func_addr, extra_func_addrs=extra, window=0x400, expand_call_tree=False
                )
                for addr in extra:
                    proto = proj.kb.functions[addr].prototype
                    assert proto is not None
                    assert len(proto.args) == 0
                    assert isinstance(proto.returnty, SimTypeBottom)

                dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model, update_cache=False)
                assert dec.codegen is not None
                text = dec.codegen.text
                assert "while (" in text
                assert "runtime.morestack();" in text

    def test_morestack_does_not_return_a_value(self):
        bin_path = os.path.join(test_location, "x86_64", "go", "go1.22.5", "builtins_stripped")
        # angr takes rax for live after the preamble of runtime.checkfds, and the preamble does not reload rax
        func_addr = 0x4099C0
        proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, window=0x400, expand_call_tree=False)
        dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert re.search(r"^\s*runtime\.morestack_noctxt\(\);$", text, re.MULTILINE)
        assert re.search(r"=[^;\n]*runtime\.morestack_noctxt\(\)", text) is None

    def test_read_of_the_return_register_after_morestack_survives(self):
        bin_path = os.path.join(test_location, "x86_64", "go", "go1.4.3", "basics")
        # type..hash.runtime.mcache stores eax to the address 0 when its argument is nil, and no instruction between
        # the preamble and the store writes eax
        func_addr = 0x4173F0
        proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, window=0x400, expand_call_tree=False)
        dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert re.search(r"^\s*runtime\.morestack_noctxt\(\);$", text, re.MULTILINE)
        assert re.search(r"=[^;\n]*runtime\.morestack_noctxt\(\)", text) is None
        # the store is still there, and it stores the register that the call clobbers
        assert "while (" in text
        store = re.search(r"g_0 = (\w+);", text)
        assert store is not None
        assert re.search(rf"\b{store.group(1)} = ", text) is None


if __name__ == "__main__":
    unittest.main()
