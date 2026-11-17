#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import re
import unittest

import angr
from angr.ailment.expression import Phi
from angr.ailment.statement import Assignment
from angr.sim_type import PointerDisposition
from angr.utils.ssa import clobber_def_vvars
from tests.common import bin_location


def _decompile(code: bytes, vm_deobfuscation: bool = False):
    proj = angr.load_shellcode(code, "AMD64", load_address=0x400000, start_offset=0)
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
    proj.analyses.CompleteCallingConventions(recover_variables=False)
    dec = proj.analyses.Decompiler(
        cfg.functions[0x400000], cfg=cfg, fail_fast=True, vm_deobfuscation=vm_deobfuscation
    )
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec


class TestEscapedStackSlots(unittest.TestCase):
    """
    A callee may write a stack variable when the callee receives the address of the variable.
    A read of the variable after the call must not resolve to the definition before the call.
    """

    def test_read_after_call_through_escaped_address(self):
        # _start(n): lz = n - 4; helper(&lz); if (lz != n - 4) warn(3);    helper(p): *p = 7; return 1
        #   push rbx; sub rsp, 0x10; lea ebx, [rdi-4]; mov [rsp+0xc], ebx; lea rdi, [rsp+0xc]; call helper
        #   cmp [rsp+0xc], ebx; je L; mov edi, 3; call warn; L: add rsp, 0x10; pop rbx; ret
        # helper: mov dword [rdi], 7; mov eax, 1; ret      warn: mov eax, edi; ret
        code = bytes.fromhex(
            "534883ec108d5ffc895c240c488d7c240ce816000000395c240c740abf03000000e8120000004883c4105bc3"
            "c70707000000b801000000c389f8c3"
        )
        dec = _decompile(code)
        text = dec.codegen.text
        # the comparison is not folded away, so the second call stays
        assert "sub_400038(3)" in text, text
        assert not re.search(r"\b(v\d+) [!=]= \1\b", text), text

        # the call to helper defines the slot, and the read after the call uses that definition
        clobbered = [
            vvar
            for block in dec.clinic.cc_graph
            for stmt in block.statements
            for vvar in clobber_def_vvars(stmt)
            if vvar.was_stack
        ]
        assert [v.stack_offset for v in clobbered] == [-12]

    def test_second_call_writing_the_slot_defines_the_read(self):
        # _start(n): x = n; f(&x); g(&x); return x - n;      f: *p = 7      g: *p = 9
        code = bytes.fromhex(
            "534883ec1089fb897c240c488d7c240ce816000000488d7c240ce8130000008b44240c29d84883c4105bc3c70707000000c3"
            "c70709000000c3"
        )
        dec = _decompile(code)
        writers = {
            stmt.tags.get("ins_addr")
            for block in dec.clinic.cc_graph
            for stmt in block.statements
            if any(vvar.was_stack for vvar in clobber_def_vvars(stmt))
        }
        # the return reads the version that g writes
        assert 0x40001A in writers, writers

    def test_out_pointer_through_a_slot_copy_defines_the_slot(self):
        # _start(): p = &x; x = 0; helper(p); if (x != 0) warn(3);     helper(p): *p = 7; return 1
        #   push rbx; sub rsp, 0x20; lea rax, [rsp+0x1c]; mov [rsp+8], rax; mov dword [rsp+0x1c], 0
        #   mov rdi, [rsp+8]; call helper; cmp dword [rsp+0x1c], 0; je L; mov edi, 3; call warn
        #   L: add rsp, 0x20; pop rbx; ret
        code = bytes.fromhex(
            "534883ec20488d44241c4889442408c744241c00000000488b7c2408e817000000837c241c00740abf03000000e812000000"
            "4883c4205bc3c70707000000b801000000c389f8c3"
        )
        proj = angr.load_shellcode(code, "AMD64", load_address=0x400000, start_offset=0)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
        proj.analyses.CompleteCallingConventions(recover_variables=False)
        cfg.functions[0x400038].prototype.args[0].disposition = PointerDisposition.OUT
        dec = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "sub_400044(3)" in dec.codegen.text, dec.codegen.text

        # the read after the call does not use the store before the call as its definition
        clobbered = {
            (stmt.tags.get("ins_addr"), vvar.stack_offset)
            for block in dec.clinic.cc_graph
            for stmt in block.statements
            for vvar in clobber_def_vvars(stmt)
            if vvar.was_stack
        }
        assert clobbered == {(0x40001C, -12)}, clobbered

    def test_xchg_returns_the_old_value(self):
        # _start(n): x = n; old = xchg(&x, 5); return old + x;
        #   mov [rsp-8], edi; mov eax, 5; xchg [rsp-8], eax; add eax, [rsp-8]; ret
        text = _decompile(bytes.fromhex("897c24f8b805000000874424f8034424f8c3")).codegen.text
        assert "* 2" not in text, text
        assert re.search(r"(v\d+) = v\d+;\s+atomic_exchange\(&v\d+, 5\);\s+return \1 \+ v\d+;", text), text

    def test_versions_of_an_escaped_buffer_are_one_variable(self):
        # In the command loop of ctf_nuclear, `memset(buf)`, `read_line(buf)` and `strncmp(buf, ...)` define and read
        # several versions of one 512-byte buffer. An address names the slot and not a version, so the versions print
        # as one variable.
        proj = angr.Project(os.path.join(bin_location, "tests", "i386", "ctf_nuclear"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        dec = proj.analyses.Decompiler(cfg.functions[0x8048C65], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert len(re.findall(r"char v\d+\[512\];  // \[bp-0x23c\]", text)) == 1, text

    def test_stale_reference_does_not_split_a_slot(self):
        # privkey_info_int of certtool passes &m, a gnutls_datum_t, to get_pk_rsa_raw, which writes m. A later call
        # takes the address through an earlier copy. The address names the slot, so the version read after the first
        # call and the version that the earlier copy names are one variable.
        proj = angr.Project(
            os.path.join(bin_location, "tests", "x86_64", "decompiler", "certtool-common.o"), auto_load_libs=False
        )
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True, show_progressbar=False)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=False)
        dec = proj.analyses.Decompiler(cfg.functions[0x402210], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        offsets = re.findall(r"^    [^/]*;  // \[(bp-0x[0-9a-f]+)\]", text, re.M)
        assert len(offsets) == len(set(offsets)), text

    def test_addresses_do_not_keep_a_phi_of_the_slot(self):
        # _start(n): x = n; do {} while (dec(&x)); return x;      dec(p): return --*p;
        # only the address passed to dec would need a phi of x and the version that dec defines at the loop head
        code = bytes.fromhex("534883ec10897c240c488d7c240ce80e00000085c075f28b44240c4883c4105bc3ff0f8b07c3")
        dec = _decompile(code)
        stack_phis = [
            stmt
            for block in dec.clinic.cc_graph
            for stmt in block.statements
            if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi) and stmt.dst.was_stack
        ]
        assert not stack_phis, stack_phis
        assert re.search(r"while \(sub_400021\(&(v\d+)\)\);\s+return \1;", dec.codegen.text), dec.codegen.text

    def test_callee_reaches_only_the_object_at_its_address(self):
        # b = 5; f(&a); b = 6; x = *(int128 *)&a; g(&b); return x;     f: *p = 7      g: return *p
        # a and b are one variable for the wide read, but the address of b is taken, so f cannot reach b
        code = bytes.fromhex(
            "4883ec28c744240805000000488d3c24e820000000c7442408060000000f100424488d7c2408e811000000"
            "66480f7ec04883c428c3c70707000000c38b07c3"
        )
        dec = _decompile(code)
        stmts = [stmt for block in dec.clinic.cc_graph for stmt in block.statements]
        b5 = next(s.dst for s in stmts if isinstance(s, Assignment) and s.tags.get("ins_addr") == 0x400004)
        f_call = next(s for s in stmts if s.tags.get("ins_addr") == 0x400010 and "clobber_stack_defs" in s.tags)
        assert b5.varid not in f_call.tags.get("clobber_stack_reads", ()), f_call.tags

    def test_load_not_moved_across_call_after_escape(self):
        # _start(n): x = n; escape(&x); before = x; poke(); return before - x;
        #   push rbx; sub rsp, 0x10; mov [rsp+0xc], edi; lea rdi, [rsp+0xc]; call escape; mov ebx, [rsp+0xc]
        #   call poke; mov eax, ebx; sub eax, [rsp+0xc]; add rsp, 0x10; pop rbx; ret
        # escape: mov dword [rdi], 7; ret      poke: mov eax, 1; ret
        code = bytes.fromhex(
            "534883ec10897c240c488d7c240ce8150000008b5c240ce81300000089d82b44240c4883c4105bc3c70707000000c3"
            "b801000000c3"
        )
        text = _decompile(code).codegen.text
        assert not re.search(r"\b(v\d+) - \1\b", text), text

    def test_load_moved_across_call_before_escape(self):
        # _start(n): x = n; before = x; poke(); use(before); escape(&x); return x;
        # poke cannot write x yet, so `before` is still x at use()
        code = bytes.fromhex(
            "534883ec10897c240c8b5c240ce82200000089dfe821000000488d7c240ce80a0000008b44240c4883c4105bc3c707"
            "07000000c3b801000000c389f8c3"
        )
        text = _decompile(code).codegen.text
        assert re.search(r"sub_400034\(\);\s+sub_40003a\(v0\);", text), text

    def test_load_not_moved_across_call_after_escape_in_loop(self):
        # _start(n): x = n; do { before = x; poke(); use(before); } while (escape(&x)); return x;
        # from the second iteration on poke() runs after escape(&x)
        code = bytes.fromhex(
            "534883ec10897c240c8b5c240ce82800000089dfe827000000488d7c240ce80e00000085c075e28b44240c4883c410"
            "5bc3c7070700000031c0c3b801000000c389f8c3"
        )
        text = _decompile(code).codegen.text
        assert not re.search(r"sub_40003a\(\);\s+sub_400040\(v0\);", text), text

    def test_store_at_an_unresolved_frame_offset_defines_what_it_may_write(self):
        # f(p, i): long a[4]; a[1] = *p; a[i] = 7; return a[1];       (gcc -O0)
        code = bytes.fromhex("554889e548897dd8488975d0488b45d8488b00488945e8488b45d048c744c5e007000000488b45e85dc3")
        # this only applies to devirtualized VM code, because C code keeps the object rule of its arrays
        dec = _decompile(code, vm_deobfuscation=True)
        stmts = [stmt for block in dec.clinic.cc_graph for stmt in block.statements]
        store = next(s for s in stmts if s.tags.get("ins_addr") == 0x40001B)
        clobbered = _store_defined(stmts, store)
        # a[1] at s-32 gets a version at the store. The return reads that version and not *p.
        assert -32 in clobbered, store.tags
        ret = stmts[-1]
        assert {v.varid for v in _vvars(ret)} & {clobbered[-32]}, ret

    def test_store_at_an_unresolved_frame_offset_does_not_join_overlapping_variables(self):
        # sub rsp, 0x48; four dword stores at rsp+0x12 / 0x18 / 0x14 / 0x10; a dword store at rsp+0x12 on one arm;
        # mov [rsp+r8], r9d; dword stores at rsp+0x14 / 0x10; mov [rsp+r8*2], r9d; return [rsp+0x14] + [rsp+0x16]
        code = bytes.fromhex(
            "4883ec4889742412894c2418897c2414895424104585c974048954241246890c04895424148974241046890c44"
            "31c003442414034424164883c448c3"
        )
        dec = _decompile(code, vm_deobfuscation=True)
        stack_vvars = {
            (v.stack_offset, v.size)
            for block in dec.clinic.cc_graph
            for stmt in block.statements
            for v in _vvars(stmt)
            if v.was_stack
        }
        # The versions that the indexed stores end stay the variables they were. We do not make the overlapping dword
        # slots one 10-byte variable, which stack SSA takes for an x87 long double.
        assert all(size < 10 for _, size in stack_vvars), sorted(stack_vvars)
        assert "long double" not in dec.codegen.text, dec.codegen.text

    def test_store_through_a_held_frame_address_defines_what_it_may_write(self):
        # sub rsp, 0x48; lea rax, [rsp+0x20]; mov [rsp+8], rax; mov qword [rsp+0x20], 1; mov [rsp+rdi*8+0x30], rsi;
        # mov rax, [rsp+8]; mov [rax+rdx*8], rcx; mov rax, [rsp+0x20]; add rsp, 0x48; ret
        code = bytes.fromhex(
            "4883ec48488d442420488944240848c744242001000000488974fc30488b44240848890cd0488b4424204883c448c3"
        )
        dec = _decompile(code, vm_deobfuscation=True)
        stmts = [stmt for block in dec.clinic.cc_graph for stmt in block.statements]
        # The first indexed store may write the pointer slot, which then holds the frame address or the stored value.
        # The store through the pointer is a frame store too and ends the version of the slot that it may write.
        store = next(s for s in stmts if s.tags.get("ins_addr") == 0x400021)
        clobbered = _store_defined(stmts, store)
        assert -40 in clobbered, store.tags
        assert {v.varid for v in _vvars(stmts[-1])} & {clobbered[-40]}, stmts[-1]

    def test_store_through_an_unknown_pointer_ends_the_versions_a_frame_store_defined(self):
        # sub rsp, 0x48; mov qword [rsp+0x20], 1; mov [rsp+rdi*8+0x30], rsi; mov [rdx], rcx; mov rax, [rsp+0x20];
        # add rsp, 0x48; ret
        code = bytes.fromhex("4883ec4848c744242001000000488974fc3048890a488b4424204883c448c3")
        dec = _decompile(code, vm_deobfuscation=True)
        stmts = [stmt for block in dec.clinic.cc_graph for stmt in block.statements]
        # After the indexed store, the version of the slot stands for memory, which the store through rdx may also
        # write. The return reads the version of the store through rdx and not the version of the indexed store.
        store = next(s for s in stmts if s.tags.get("ins_addr") == 0x400012)
        clobbered = _store_defined(stmts, store)
        assert -40 in clobbered, store.tags
        assert {v.varid for v in _vvars(stmts[-1])} & {clobbered[-40]}, stmts[-1]

    def test_overlapping_integer_slots_spanning_ten_bytes_are_not_a_long_double(self):
        # sub rsp, 0x48; mov [rsp+0x10], esi; mov [rsp+0x12], esi; mov [rsp+r8], r9d; mov [rsp+0x12], edx;
        # mov [rsp+0x14], edi; mov [rsp+r8*2], r9d; return ([rsp+0x18] ^ [rsp+0x12]) + [rsp+0x16]
        code = bytes.fromhex(
            "4883ec48897424108974241246890c0489542412897c241446890c4431c03344241833442412034424164883c448c3"
        )
        text = _decompile(code, vm_deobfuscation=True).codegen.text
        assert "long double" not in text and "__float_as_int" not in text, text

    def test_x87_slot_stays_a_long_double_in_vm_code(self):
        # sub rsp, 0x48; fld tword [rdi]; fstp tword [rsp+0x10]; mov [rsp+rsi*8+0x30], rdx; fld tword [rsp+0x10];
        # fadd st0, st0; fstp tword [rdi]; add rsp, 0x48; ret
        code = bytes.fromhex("4883ec48db2fdb7c2410488954f430db6c2410dcc0db3f4883c448c3")
        text = _decompile(code, vm_deobfuscation=True).codegen.text
        assert "long double v" in text, text

    def test_slot_read_through_an_index_keeps_its_own_variable(self):
        # sub rsp, 0x48; mov qword [rsp+0x18], 5; mov qword [rsp+0x10], 7; test edi, edi; jz other;
        # mov rax, [rsp+0x18]; mov [rsp+0x08], rax; mov dword [rcx], 1; jmp join;
        # other: mov qword [rsp+0x08], 9; mov dword [rcx], 2;
        # join: and esi, 3; mov rax, [rsp+rsi*8+0x10]; add rax, [rsp+0x08]; add rsp, 0x48; ret
        code = bytes.fromhex(
            "4883ec4848c74424180500000048c74424100700000085ff7412488b4424184889442408c70101000000eb0f48c7442408"
            "09000000c7010200000083e603488b44f41048034424084883c448c3"
        )
        text = _decompile(code, vm_deobfuscation=True).codegen.text
        # The indexed load reads the slot that holds 5 as memory. The phi of the copy of 5 and of the 9 written to
        # another slot must not be printed as the variable of the slot that holds 5.
        five = re.search(r"(\w+) = 5;", text)
        assert five is not None, text
        assert "%s = 9;" % five.group(1) not in text, text

    def test_register_value_on_entry_is_not_printed_as_a_slot(self):
        # push rbx; sub rsp, 0x40; mov [rsp+0x10], rbx; test edi, edi; jz join; mov qword [rsp+0x10], 9;
        # mov dword [rsi], 1; join: mov rax, [rsp+0x10]; add rsp, 0x40; pop rbx; ret
        code = bytes.fromhex("534883ec4048895c241085ff740f48c744241009000000c70601000000488b4424104883c4405bc3")
        text = _decompile(code, vm_deobfuscation=True).codegen.text
        # The returned variable is rbx on entry or 9. The variable is assigned on both paths and is not read as a
        # stack variable that only the branch assigns.
        ret = re.search(r"return (\w+);", text)
        assert ret is not None, text
        assert re.search(r"\n    %s = \w+;" % ret.group(1), text), text
    def test_phi_of_a_store_defined_version_and_another_slot_is_one_variable(self):
        # sub rsp, 0x48; lea rax, [rsp+0x20]; mov [rsp+0x10], rax; test edi, edi; jz skip; mov [rsp+0x18], rax;
        # mov [rsp+rsi*8+0x30], rdx; mov rax, [rsp+0x18]; mov [rsp+0x10], rax; skip: mov rax, [rsp+0x10];
        # mov rax, [rax]; add rsp, 0x48; ret
        code = bytes.fromhex(
            "4883ec48488d442420488944241085ff74144889442418488954f430488b4424184889442410488b442410488b004883c448c3"
        )
        text = _decompile(code, vm_deobfuscation=True).codegen.text
        # The pointer read at the end is the phi of the version that the indexed store defines in slot 0x18 and the
        # definition before the branch in slot 0x10. The variable that the text reads is assigned on both paths.
        read = re.search(r"return \*(\w+);", text)
        if read is not None:
            assert re.search(r"\n    %s = &" % read.group(1), text), text



def _store_defined(stmts, store) -> dict[int, int]:
    # Map each stack offset to the version that the store defines. The version is a tag on the store or, once VM
    # code is ready for out-of-SSA, the load of the slot that follows the store.
    out = {v.stack_offset: v.varid for v in clobber_def_vvars(store) if v.was_stack}
    idx = next(i for i, stmt in enumerate(stmts) if stmt is store) + 1
    while idx < len(stmts) and stmts[idx].tags.get("store_defined_version"):
        out[stmts[idx].dst.stack_offset] = stmts[idx].dst.varid
        idx += 1
    return out


def _vvars(stmt):
    from angr.ailment.block_walker import AILBlockViewer  # pylint:disable=import-outside-toplevel

    found = []

    class _V(AILBlockViewer):
        def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
            found.append(expr)

    _V().walk_statement(stmt)
    return found


if __name__ == "__main__":
    unittest.main()
