#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import io
import os
import struct
import unittest
from unittest import mock

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.analyses.cfg.indirect_jump_resolvers import JumpTableResolver
from tests.common import bin_location, python_indirect_jump_resolvers

test_location = os.path.join(bin_location, "tests")


def _cfg(name: str, python_jumptables: bool = False, **kwargs) -> CFGFast:
    proj = angr.Project(os.path.join(test_location, name), auto_load_libs=False)
    if python_jumptables:
        kwargs["indirect_jump_resolvers"] = python_indirect_jump_resolvers(proj, JumpTableResolver)
    return proj.analyses.CFGFast(normalize=True, **kwargs)


def _table_targets(arch: str, head: str) -> int:
    """
    Run CFGFast on `head` followed by a 16-entry jump table, its 16 case blocks and a default block, and return the
    number of resolved targets of the indirect jump at the end of `head`.
    """
    base, n = 0x10000, 16
    code = bytes.fromhex(head)
    if arch == "ARMEL":
        # The jump is `ldr pc, [pc, r0, lsl #2]`, and each case is `mov r0, #i; bx lr`
        cases = base + len(code) + 4 * n
        code += b"".join(struct.pack("<I", cases + 8 * i) for i in range(n))
        code += b"".join(struct.pack("<II", 0xE3A00000 | i, 0xE12FFF1E) for i in range(n + 1))
    else:
        # The entries are relative to the table, and each case is `mov x0, #i; ret`
        code += b"".join(struct.pack("<i", 4 * n + 8 * i) for i in range(n))
        code += b"".join(struct.pack("<II", 0xD2800000 | (i << 5), 0xD65F03C0) for i in range(n + 1))
    proj = angr.Project(
        io.BytesIO(code),
        main_opts={"backend": "blob", "arch": arch, "base_addr": base, "entry_point": base},
        auto_load_libs=False,
    )
    cfg = proj.analyses.CFGFast(
        normalize=True, function_starts=[base], force_complete_scan=False, symbols=False, function_prologues=False
    )
    (ij,) = cfg.indirect_jumps.values()
    return len(set(ij.resolved_targets))


class TestRustJumpTableResolver(unittest.TestCase):
    def test_i386_pic_table(self):
        # iconv: `call __x86.get_pc_thunk.bx; add ebx, imm` makes ebx the GOT, which bases the table and its targets
        name = "i386/libc.so.6"
        kwargs = {
            "regions": [(0x41A860, 0x41AA00), (0x52694B, 0x52694F)],
            "function_starts": [0x52694B, 0x41A860],
            "start_at_entry": False,
        }
        base = _cfg(name, python_jumptables=True, **kwargs)
        assert not base.indirect_jumps[0x41A8E7].jumptable
        cfg = _cfg(name, **kwargs)
        ij = cfg.indirect_jumps[0x41A8E7]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x549D00, 9)]
        assert sorted(set(ij.resolved_targets)) == [0x41A8F8, 0x41A920, 0x41A930, 0x41A958, 0x41A980, 0x41A9A8]

    def test_table_starts_at_index_zero(self):
        # avc_update_node has `cmp [rbp-4], 0; je` above `cmp [rbp-4], 0x20; ja`. The table starts at index 0
        name = "x86_64/decbench/libselinux_O0_stripped.so"
        cfg = _cfg(name, regions=[(0x40B48A, 0x40B88A)], function_starts=[0x40B48A], start_at_entry=False)
        ij = cfg.indirect_jumps[0x40B4CC]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x42C1CC, 33)]
        assert 0x40B57E in ij.resolved_targets

    def test_mips_table_base_from_writable_got(self):
        # The base of the jump table is loaded from the GOT, which is in a writable segment of a binary without
        # sections
        cfg = _cfg(
            "mipsel/darpa_ping", regions=[(0x402200, 0x402600)], function_starts=[0x40224C], start_at_entry=False
        )
        ij = cfg.indirect_jumps[0x40227C]
        assert [len(t.entries) for t in ij.jumptables] == [19]

    def test_call_through_pointers_in_data(self):
        # `call [[0x410550] + 0x28]`, where both loads read pointers in .data
        # The pointer at 0x410550 is initialized to `SCDispatch`, and main sets it to `UTF8Dispatch` in UTF-8 mode
        # The call reaches 0x40a874 or 0x40aceb, so we do not resolve it to the target in `SCDispatch` alone
        cfg = _cfg("x86_64/dwdiff")
        node = cfg.model.get_any_node(0x40AD98)
        assert node is not None
        assert [succ.name for succ in node.successors] == ["UnresolvableCallTarget"]
        assert not cfg.indirect_jumps[0x40AD98].resolved_targets

    def test_jump_through_unknown_pointer_skips_the_python_resolver(self):
        # __overflow jumps to `[[rdi + 0xd8] + 0x18]`, which is a function in the vtable of its FILE argument
        with mock.patch.object(JumpTableResolver, "resolve", side_effect=AssertionError) as resolve:
            cfg = _cfg(
                "x86_64/static", regions=[(0x414C60, 0x414C81)], function_starts=[0x414C60], start_at_entry=False
            )
        resolve.assert_not_called()
        assert not cfg.indirect_jumps[0x414C74].resolved_targets

    def test_arm_unsigned_condition_after_logic_op(self):
        # movs r1, r0, lsr #3; bhi default. C is bit 2 of r0, so HI does not mean r1 != 0 and r0 is not below 8
        assert _table_targets("ARMEL", "a011b0e13100008a00f19fe72f0000ea") == 16
        # movs r1, r0, lsr #3; bls table; b default
        assert _table_targets("ARMEL", "a011b0e10000009a310000ea00f19fe72f0000ea") == 16
        # movs r1, r0, lsr #3; bne default
        assert _table_targets("ARMEL", "a011b0e13100001a00f19fe72f0000ea") == 8
        # cmp r0, #7; bhi default
        assert _table_targets("ARMEL", "070050e33100008a00f19fe72f0000ea") == 8

    def test_aarch64_unsigned_condition_after_logic_op(self):
        tail = "81000010227860b821c0228b20001fd6"
        # lsr x1, x0, #3; tst x1, x1; b.hi default. C is 0 after tst, so b.hi is never taken and x0 is unbounded
        assert _table_targets("AARCH64", "01fc43d33f0001eaa8060054" + tail) == 0
        # lsr x1, x0, #3; tst x1, x1; b.ne default
        assert _table_targets("AARCH64", "01fc43d33f0001eaa1060054" + tail) == 8
        # lsr x1, x0, #3; cbnz x1, default
        assert _table_targets("AARCH64", "01fc43d3a10600b5" + tail) == 8
        # cmp x0, #7; b.hi default
        assert _table_targets("AARCH64", "1f1c00f1a8060054" + tail) == 8

    def test_table_base_in_register_set_far_from_the_jump(self):
        # r13 is the table base and is set once, far before `movsxd rax, [r13+rax*4]; add rax, r13; jmp rax`
        cfg = _cfg("x86_64/libc.so.6", regions=[(0x4837D0, 0x483C00)])
        ij = cfg.indirect_jumps[0x4839AF]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x578448, 10)]
        assert len(set(ij.resolved_targets)) == 6

    def test_table_base_in_register_on_two_paths(self):
        # vfprintf: `add rax, r12; jmp rax`, where rax is a table entry on one path and 0 on the other, and r12 is
        # set by one of several `lea r12, [rip+X]` with the same X
        cfg = _cfg("x86_64/libc.so.6", regions=[(0x449CF0, 0x44F000)])
        ij = cfg.indirect_jumps[0x44BB64]
        assert [(t.addr, len(t.entries)) for t in ij.jumptables] == [(0x577300, 91), (0x577280, 30)]
        node = cfg.model.get_any_node(0x44BB64)
        assert node is not None
        successors = {succ.addr for succ in cfg.model.get_successors(node)}
        assert successors == set(ij.resolved_targets)
        assert len(successors) == 29 and 0x44E029 in successors


if __name__ == "__main__":
    unittest.main()
