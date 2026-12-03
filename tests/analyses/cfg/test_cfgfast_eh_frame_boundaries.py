# pylint:disable=missing-class-docstring,missing-function-docstring,no-self-use
"""
Tests for tail-call targets being recovered as separate functions.

``tailcall_dispatch_*`` are stripped PIE builds of tests_src/tailcall_dispatch.c: ``key_verify`` dispatches through a
jump table whose cases are ``jmp verify_x`` tail calls, and ``verify_a``..``verify_f`` are reached only through those
jumps. Without a boundary at each target, CFGFast absorbs all of them into ``key_verify``.

- ``tailcall_dispatch_nocet``: .eh_frame FDEs, no endbr64. Only the FDE boundaries split the targets.
- ``tailcall_dispatch_cet_nofde``: endbr64, no FDEs for the functions. Only the endbr64 heuristic splits them.
- ``tailcall_dispatch_cet``: both.

``tailcall_table_dispatch`` is a stripped PIE build of tests_src/tailcall_table_dispatch.c: eight handlers are reached
only through a table of function pointers, and ``decode`` and every handler end in an indirect jump through that table.
``tailcall_single_dispatch`` is a stripped non-PIE build of tests_src/tailcall_single_dispatch.c: only ``dispatch``
jumps through the table, so every handler is absorbed as a cold part of it, and the table is not relocated.
``computed_goto_label_table`` and ``computed_goto_stateless_labels`` are computed gotos whose label tables are encoded
like tables of function pointers.
``shared_cold_label`` is a stripped non-PIE build of tests_src/shared_cold_label.c: an unreachable case of the switch in
``frame_context`` is an empty label at the end of its cold section, which the linker places at ``restack.cold``.
"""

from __future__ import annotations

import io
import os
import unittest
from unittest import mock

import angr
from angr.analyses.cfg.cfg_base import CFGBase
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "x86_64")

# nocet has a different layout after verify_c
CET_TARGETS = {0x4011C0, 0x401250, 0x4012E0, 0x401390, 0x401420, 0x4014B0}
NOCET_TARGETS = {0x4011C0, 0x401250, 0x4012E0, 0x401380, 0x401410, 0x4014A0}
KEY_VERIFY_COLD = 0x401050
CET_KEY_VERIFY = 0x401540
NOCET_KEY_VERIFY = 0x401530
# op_done, op_seg, op_bad, op_vex, op_lock, op_rep, op_size, op_rex
TABLE_HANDLERS = {0x401170, 0x401180, 0x4011D0, 0x4011E0, 0x401210, 0x401250, 0x401290, 0x4012D0}
TABLE_DECODE = 0x401320
# op_done, op_lock, op_rep, op_seg, op_size, op_rex, op_bad, op_vex
SINGLE_DISPATCH_HANDLERS = {0x401150, 0x401160, 0x401170, 0x401180, 0x4011A0, 0x4011B0, 0x4011D0, 0x4011E0}
SINGLE_DISPATCH = 0x401210
# op_halt, op_inc, op_dec, op_dbl, op_neg: labels of run(), aligned to 16 bytes like function entries
COMPUTED_GOTO_LABELS = {0x401160, 0x401190, 0x4011A0, 0x4011B0, 0x4011C0}
# op1, op0: labels of dispatch() that only set the return value and return
STATELESS_LABELS = {0x401150, 0x401160}
# restack.cold, which case 22 of frame_context's jump table points at
SHARED_COLD = 0x401060


class TestCfgFastEhFrameBoundaries(unittest.TestCase):
    def _cfg(self, binary: str, **kwargs):
        proj = angr.Project(os.path.join(test_location, binary), auto_load_libs=False)
        return proj.analyses.CFGFast(normalize=True, **kwargs)

    def _assert_tail_called(self, cfg, dispatcher: int, handlers: set[int]):
        functions = cfg.kb.functions
        # the dispatcher reaches each handler by a tail call, which the call graph records as a transition
        for addr in handlers:
            assert functions.callgraph.has_edge(dispatcher, addr)
            assert {data["type"] for data in functions.callgraph.get_edge_data(dispatcher, addr).values()} == {
                "transition"
            }
        # each block belongs to one of these functions only
        blocks = [functions[addr].block_addrs_set for addr in (dispatcher, *handlers)]
        assert sum(len(b) for b in blocks) == len(set().union(*blocks))

    def test_fde_boundaries_split_tail_calls(self):
        cfg = self._cfg("tailcall_dispatch_nocet")
        assert set(cfg.kb.functions).issuperset(NOCET_TARGETS)
        key_verify = cfg.kb.functions[NOCET_KEY_VERIFY]
        assert not key_verify.block_addrs_set & NOCET_TARGETS
        assert all(cfg.kb.functions[addr].returning for addr in NOCET_TARGETS)

    def test_fde_boundaries_can_be_disabled(self):
        cfg = self._cfg("tailcall_dispatch_nocet", eh_frame_boundaries=False)
        # nothing else identifies these functions, so the tail-called targets are absorbed
        assert not NOCET_TARGETS & set(cfg.kb.functions)

    def test_endbr_targets_split_without_fdes(self):
        cfg = self._cfg("tailcall_dispatch_cet_nofde")
        assert set(cfg.kb.functions).issuperset(CET_TARGETS)
        assert not cfg.kb.functions[CET_KEY_VERIFY].block_addrs_set & CET_TARGETS

    def test_endbr_targets_split_with_boundaries_disabled(self):
        cfg = self._cfg("tailcall_dispatch_cet", eh_frame_boundaries=False)
        assert set(cfg.kb.functions).issuperset(CET_TARGETS)

    def test_cold_part_stays_with_its_function(self):
        # key_verify.cold has its own FDE but is only reached by a conditional jump from key_verify
        for binary, key_verify in (
            ("tailcall_dispatch_cet", CET_KEY_VERIFY),
            ("tailcall_dispatch_nocet", NOCET_KEY_VERIFY),
        ):
            cfg = self._cfg(binary)
            assert KEY_VERIFY_COLD not in cfg.kb.functions
            assert KEY_VERIFY_COLD in cfg.kb.functions[key_verify].block_addrs_set

    def test_noreturn_tail_called_function_with_endbr_is_not_a_cold_chunk(self):
        # sftp-server: main ends with `jmp sftp_server_main`, which never returns and is reached by nothing else.
        # Its FDE start used to be dropped as a cold chunk of main; the endbr64 at the target says it is a function.
        main, sftp_server_main = 0x405180, 0x40DD00
        _, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "decompiler", "sftp-server_O2_noinline_stripped"),
            main,
            extra_func_addrs=[sftp_server_main],
            window=0x900,
            expand_call_tree=False,
            run_ccc=False,
            cfg_kwargs={"function_starts": [main]},
        )
        assert sftp_server_main in cfg.kb.functions
        assert cfg.kb.functions[sftp_server_main].returning is False
        assert sftp_server_main not in cfg.kb.functions[main].block_addrs_set
        assert len(cfg.kb.functions[main].block_addrs_set) < 10

    def test_functions_dispatched_through_a_table_are_kept(self):
        # every handler is a jump table target with no call predecessor, like a cold part of a switch, but it returns
        # on its own and never jumps back into the body of the function that owns the table
        cfg = self._cfg("tailcall_table_dispatch")
        assert set(cfg.kb.functions).issuperset(TABLE_HANDLERS)
        assert all(cfg.kb.functions[addr].returning for addr in TABLE_HANDLERS)
        assert not cfg.kb.functions[TABLE_DECODE].block_addrs_set & TABLE_HANDLERS
        self._assert_tail_called(cfg, TABLE_DECODE, TABLE_HANDLERS)

    def test_functions_dispatched_through_a_table_without_unwind_data(self):
        # without trusted FDEs the handlers are still recovered: the table is an array of relocated pointers to
        # aligned function entries, which no switch table is
        for kwargs in ({"eh_frame": False}, {"eh_frame_boundaries": False}):
            cfg = self._cfg("tailcall_table_dispatch", **kwargs)
            assert set(cfg.kb.functions).issuperset(TABLE_HANDLERS)
            assert not cfg.kb.functions[TABLE_DECODE].block_addrs_set & TABLE_HANDLERS
            self._assert_tail_called(cfg, TABLE_DECODE, TABLE_HANDLERS)

    def test_targets_that_continue_another_function_are_not_kept(self):
        # a target with evidence that it continues another function (a cold part shared by two functions jumps into
        # the body of one of them, or has blocks inside its FDE) is not kept, whatever the other targets of its table
        # are; here one handler is made to look like that
        op_size = 0x401290
        continues_another_function = CFGBase._continues_another_function

        def continues(cfg, functions, func_addr, owners):
            return func_addr == op_size or continues_another_function(cfg, functions, func_addr, owners)

        with mock.patch.object(CFGBase, "_continues_another_function", continues):
            cfg = self._cfg("tailcall_table_dispatch")
        # the other handlers make the table one of function pointers under .eh_frame, but op_size is left out; the
        # table's encoding does not bring it back, since a table that holds a part of another function is not an array
        # of function pointers
        assert op_size not in cfg.kb.functions
        assert set(cfg.kb.functions).issuperset(TABLE_HANDLERS - {op_size})

    def test_functions_dispatched_from_one_function_are_kept(self):
        # every jump to a handler comes from dispatch(), so each one is absorbed as a cold part of it; only .eh_frame
        # tells that they are functions, since the table of a non-PIE binary is not relocated
        cfg = self._cfg("tailcall_single_dispatch")
        assert all(cfg._eh_frame_chunks[addr] == {"conditional_only"} for addr in SINGLE_DISPATCH_HANDLERS)
        assert set(cfg.kb.functions).issuperset(SINGLE_DISPATCH_HANDLERS)
        assert all(cfg.kb.functions[addr].returning for addr in SINGLE_DISPATCH_HANDLERS)
        assert not cfg.kb.functions[SINGLE_DISPATCH].block_addrs_set & SINGLE_DISPATCH_HANDLERS
        self._assert_tail_called(cfg, SINGLE_DISPATCH, SINGLE_DISPATCH_HANDLERS)
        # without trusted FDEs nothing tells them apart from the cases of a switch
        cfg = self._cfg("tailcall_single_dispatch", eh_frame_boundaries=False)
        assert not set(cfg.kb.functions) & SINGLE_DISPATCH_HANDLERS

    def test_computed_goto_labels_are_not_functions(self):
        # the label table of a computed goto is an array of relocated pointers too, but a label continues its
        # function: it uses the registers that its function set up
        for kwargs in ({}, {"eh_frame": False}, {"eh_frame_boundaries": False}):
            cfg = self._cfg("computed_goto_label_table", **kwargs)
            assert not set(cfg.kb.functions) & COMPUTED_GOTO_LABELS

    def test_computed_goto_labels_inside_an_fde_are_not_functions(self):
        # these labels are entered like functions; only the FDE of dispatch(), which covers them, says they are not
        cfg = self._cfg("computed_goto_stateless_labels")
        assert not set(cfg.kb.functions) & STATELESS_LABELS

    def test_cold_part_of_another_function_is_not_kept(self):
        # restack.cold returns and never jumps into frame_context, which owns the table that reaches it, but it jumps
        # back into restack, inside the FDE of restack: it is part of restack, not a function
        for kwargs in ({}, {"eh_frame": False}):
            cfg = self._cfg("shared_cold_label", **kwargs)
            assert SHARED_COLD not in cfg.kb.functions

    def test_cold_part_that_never_returns_is_not_retaken(self):
        # #2642: a case of the switch in 0x4048c0 is a cold part that calls abort(). It was absorbed before abort() was
        # known not to return, so only "conditional_only" was recorded, and it is entered like a function; the finished
        # CFG shows that it never returns, so it stays a part of 0x4048c0
        proj = angr.Project(os.path.join(test_location, "true_ubuntu_2004"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        cold = 0x402543
        assert cfg._eh_frame_chunks[cold] == {"conditional_only"}
        assert not cfg._eh_frame_chunk_returns(cold, cfg.kb.functions)
        assert cold not in cfg.kb.functions
        assert cold in cfg.kb.functions[0x4048C0].block_addrs_set

    def test_fde_denies_function_starts(self):
        cfg = self._cfg("tailcall_dispatch_nocet")
        # inside the FDE of key_verify.cold, after its start
        assert cfg._eh_frame_denies_function_start(KEY_VERIFY_COLD + 1, cfg.kb.functions)
        assert cfg._eh_frame_start_containing(KEY_VERIFY_COLD + 1) == KEY_VERIFY_COLD
        assert cfg._eh_frame_start_containing(KEY_VERIFY_COLD) is None
        # key_verify.cold was absorbed only because every jump to it is conditional, which a jump through a table
        # would explain too
        assert cfg._eh_frame_chunks[KEY_VERIFY_COLD] == {"conditional_only"}
        assert not cfg._eh_frame_denies_function_start(KEY_VERIFY_COLD, cfg.kb.functions)
        # a chunk that jumps back into its owner or never returns is not a function, whatever table reaches it
        for reasons in ({"jumps_back"}, {"conditional_only", "non_returning"}):
            cfg._eh_frame_chunks[KEY_VERIFY_COLD] = frozenset(reasons)
            assert cfg._eh_frame_denies_function_start(KEY_VERIFY_COLD, cfg.kb.functions)
        # untrusted FDEs deny nothing
        cfg = self._cfg("tailcall_dispatch_nocet", eh_frame_boundaries=False)
        assert not cfg._eh_frame_denies_function_start(KEY_VERIFY_COLD + 1, cfg.kb.functions)
        assert cfg._eh_frame_start_containing(KEY_VERIFY_COLD + 1) is None


class TestEnteredLikeAFunction(unittest.TestCase):
    """
    CFGBase._entered_like_a_function on single x86-64 blocks (System V): a function uses only its arguments, the stack
    pointer and the return address before writing a register, may only spill other registers into its own frame, and
    reads nothing from its caller's stack that it did not write.
    """

    def _entered(self, code: bytes) -> bool:
        proj = angr.Project(
            io.BytesIO(code),
            main_opts={"backend": "blob", "arch": "amd64", "base_addr": 0x1000, "entry_point": 0x1000},
            auto_load_libs=False,
        )
        cfg = proj.analyses.CFGFast(normalize=True)
        return cfg._entered_like_a_function(0x1000)

    def test_uses_only_arguments(self):
        assert self._entered(bytes.fromhex("b80a000000c3"))  # mov eax, 10; ret
        assert self._entered(bytes.fromhex("b8010000004801f8c3"))  # mov eax, 1; add rax, rdi; ret
        # inc keeps the carry flag, which VEX carries over in the flag thunk without using it
        assert self._entered(bytes.fromhex("ffc789f8c3"))  # inc edi; mov eax, edi; ret

    def test_spills_to_the_stack(self):
        assert self._entered(bytes.fromhex("534889f85bc3"))  # push rbx; mov rax, rdi; pop rbx; ret
        assert self._entered(bytes.fromhex("50e800000000"))  # push rax; call $+5 (aligns the stack for the call)

    def test_restores_a_spill_only_into_its_register(self):
        assert self._entered(bytes.fromhex("535bc3"))  # push rbx; pop rbx; ret
        # the value loaded back is rbx at entry, so this returns it
        assert not self._entered(bytes.fromhex("5358c3"))  # push rbx; pop rax; ret
        # half of the spill was overwritten, so what is loaded back is no longer rbx at entry
        assert not self._entered(
            bytes.fromhex("53c7442404000000005bc3")
        )  # push rbx; mov dword [rsp+4], 0; pop rbx; ret

    def test_uses_a_register_it_did_not_write(self):
        assert not self._entered(bytes.fromhex("01d8c3"))  # add eax, ebx; ret
        # writing al leaves the upper bytes of rax as they were
        assert not self._entered(bytes.fromhex("b0014801f8c3"))  # mov al, 1; add rax, rdi; ret

    def test_stores_a_register_outside_its_frame(self):
        assert not self._entered(bytes.fromhex("48891fc3"))  # mov [rdi], rbx; ret
        assert not self._entered(bytes.fromhex("48895c2440c3"))  # mov [rsp+0x40], rbx; ret
        assert not self._entered(bytes.fromhex("4889fc48891c24c3"))  # mov rsp, rdi; mov [rsp], rbx; ret
        # over the return address: a local at the stack pointer of the code that jumped here
        assert not self._entered(bytes.fromhex("48891c24e9fb000000"))  # mov [rsp], rbx; jmp $+0x100

    def test_uses_the_flags(self):
        assert not self._entered(bytes.fromhex("0f95c0c3"))  # setnz al; ret
        assert not self._entered(bytes.fromhex("11f8c3"))  # adc eax, edi; ret
        # inc carries the carry flag at entry in the flag thunk, and adc uses it
        assert not self._entered(bytes.fromhex("ffc783d70089f8c3"))  # inc edi; adc edi, 0; mov eax, edi; ret

    def test_loads_the_callers_stack(self):
        assert not self._entered(bytes.fromhex("488b442408c3"))  # mov rax, [rsp+8]; ret
        assert not self._entered(bytes.fromhex("53488b4424105bc3"))  # push rbx; mov rax, [rsp+16]; pop rbx; ret
        # only the first byte was stored
        assert not self._entered(bytes.fromhex("c644240801488b442408c3"))  # mov byte [rsp+8], 1; mov rax, [rsp+8]; ret
        # reading back what it stored is fine
        assert self._entered(bytes.fromhex("48894c2408488b442408c3"))  # mov [rsp+8], rcx; mov rax, [rsp+8]; ret
        # VEX writes rsp - 8 + 0x18 as Add64(Add64(rsp, 0xff..f8), 0x18), which is rsp + 0x10
        assert not self._entered(bytes.fromhex("488d4424f8488b4018c3"))  # lea rax, [rsp-8]; mov rax, [rax+0x18]; ret

    def test_loads_below_the_stack_pointer(self):
        # the red zone of the code that jumped here
        assert not self._entered(bytes.fromhex("488b4424f0c3"))  # mov rax, [rsp-0x10]; ret
        # a leaf function may save a register in its own red zone and restore it
        # mov [rsp-8], rbx; mov rbx, rdi; mov rax, rbx; mov rbx, [rsp-8]; ret
        assert self._entered(bytes.fromhex("48895c24f84889fb4889d8488b5c24f8c3"))

    def test_uses_the_return_address_only_to_return(self):
        # a local at the stack pointer of the code that jumped here
        assert not self._entered(bytes.fromhex("488b0424c3"))  # mov rax, [rsp]; ret
        assert not self._entered(bytes.fromhex("8b442404c3"))  # mov eax, [rsp+4]; ret
        # jumping or calling through it is not returning
        assert not self._entered(bytes.fromhex("ff2424"))  # jmp qword [rsp]
        assert not self._entered(bytes.fromhex("ff1424"))  # call qword [rsp]
        assert self._entered(bytes.fromhex("c3"))  # ret

    def test_undecodable_block(self):
        assert not self._entered(bytes.fromhex("06"))  # push es, which is invalid in 64-bit mode


if __name__ == "__main__":
    unittest.main()
