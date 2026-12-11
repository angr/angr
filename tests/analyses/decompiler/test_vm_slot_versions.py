#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import re
import unittest

import networkx

import angr
from angr.ailment.block import Block
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Extract,
    Phi,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return, SideEffectStatement
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.decompiler.dephication.graph_vvar_mapping import GraphDephicationVVarMapping
from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CConstant, CUnaryOp, CVariable
from angr.analyses.decompiler.vm_deobfuscation_simplifier import VMDeobfuscationSimplifier
from angr.code_location import CodeLocation
from angr.sim_type import SimTypeChar, SimTypeFixedSizeArray, SimTypeInt, SimTypeLongLong
from angr.sim_variable import SimRegisterVariable, SimStackVariable


def _stack(varid: int, offset: int, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.STACK, oident=offset)


def _ref(vvar: VirtualVariable) -> UnaryOp:
    return UnaryOp(None, UnaryOpKind.Reference, vvar, bits=64)


def _clinic() -> VMDeobfuscationSimplifier:
    # the out-of-SSA preparation steps of Clinic for devirtualized VM code, which we run on a hand-made graph
    clinic = object.__new__(Clinic)
    clinic.project = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000)
    clinic.function = type("F", (), {"info": {}})()
    clinic._ail_manager = Manager()
    clinic.vvar_id_start = 100
    clinic._memory_vvars = None
    clinic.entry_node_addr = (0x400000, None)
    return VMDeobfuscationSimplifier(clinic)


def _vvars(stmt) -> list[VirtualVariable]:
    found = []

    class _V(AILBlockViewer):
        def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
            found.append(expr)

    _V().walk_statement(stmt, None, 0)
    return found


class TestVMSlotVersions(unittest.TestCase):
    def test_a_version_defined_by_a_call_in_the_jump_condition_is_loaded_before_the_jump(self):
        # `if (f(&x) < 0) ...` and x is read afterwards, so the call defines the next version of x
        call = Call(1, Const(2, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=32)
        a = Block(
            0x400000,
            4,
            statements=[
                ConditionalJump(
                    3,
                    BinaryOp(4, BinaryOpKind.CmpLT, [call, Const(5, 0, 32)], signed=True, bits=1),
                    Const(6, 0x400010, 64),
                    Const(7, 0x400020, 64),
                    ins_addr=0x400000,
                    clobber_stack_defs=[2, -32, 64],
                )
            ],
        )
        b = Block(0x400010, 4, statements=[Return(8, [_stack(2, -32)], ins_addr=0x400010)])
        c = Block(0x400020, 4, statements=[Return(9, [_stack(2, -32)], ins_addr=0x400020)])
        graph = networkx.DiGraph([(a, b), (a, c)])
        _clinic()._materialize_store_defined_versions(graph)

        stmts = a.statements
        assert isinstance(stmts[-1], ConditionalJump), stmts
        load = next(i for i, s in enumerate(stmts) if s.tags.get("store_defined_version"))
        assert stmts[load].dst.varid == 2
        # the call runs first, then the load of the slot, and then the jump on the result of the call
        assert isinstance(stmts[load - 1], Assignment) and isinstance(stmts[load - 1].src, Call), stmts
        assert stmts[load - 1].dst.varid in {v.varid for v in _vvars(stmts[-1])}, stmts

    def test_a_copy_out_of_a_slot_bound_version_is_a_temporary(self):
        # f(&x); while (x) { t = x / 10; x = t; }
        # The phi of x joins the slot of x and the slot of t.
        proj = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], show_progressbar=False)
        func = cfg.functions[0x400000]
        a = Block(
            0x400000,
            4,
            statements=[
                SideEffectStatement(
                    1, Call(2, Const(3, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=64), ins_addr=0x400000
                ),
                Jump(4, Const(5, 0x400010, 64), ins_addr=0x400001),
            ],
        )
        head = Block(
            0x400010,
            4,
            statements=[
                Assignment(
                    6, _stack(3, -32), Phi(7, 64, [((0x400000, 0), _stack(1, -32)), ((0x400020, 0), _stack(2, -80))])
                ),
                ConditionalJump(8, _stack(3, -32), Const(9, 0x400020, 64), Const(10, 0x400030, 64), ins_addr=0x400010),
            ],
        )
        body = Block(
            0x400020,
            4,
            statements=[
                Assignment(
                    11,
                    _stack(2, -80),
                    BinaryOp(12, BinaryOpKind.Div, [_stack(3, -32), Const(13, 10, 64)], bits=64),
                    ins_addr=0x400020,
                ),
                Assignment(
                    14,
                    _stack(4, -32),
                    BinaryOp(15, BinaryOpKind.Div, [_stack(3, -32), Const(16, 10, 64)], bits=64),
                    ins_addr=0x400021,
                ),
                Jump(17, Const(18, 0x400010, 64), ins_addr=0x400022),
            ],
        )
        end = Block(0x400030, 4, statements=[Return(19, [_stack(3, -32)], ins_addr=0x400030)])
        graph = networkx.DiGraph([(a, head), (head, body), (body, head), (head, end)])
        dephi = proj.analyses[GraphDephicationVVarMapping].prep()(
            func, graph, Manager(), entry=a, vvar_id_start=100, slot_bound_vvars={1, 3, 4}
        )
        assert dephi.copied_vvar_ids
        copies = [
            v for block in graph for stmt in block.statements for v in _vvars(stmt) if v.varid in dephi.copied_vvar_ids
        ]
        # a copy that keeps the versions of the slot apart from the other slot is not a version of the slot
        assert copies and all(v.was_tmp for v in copies), copies

    def test_stale_parts_of_different_widths_get_temporaries_of_their_own_width(self):
        # two reads of a replaced version at one offset, 8 and 32 bits wide, whose expressions share an idx
        x1 = lambda: _stack(1, -32, 128)
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(1, x1(), Const(2, 5, 128), ins_addr=0x400000),
                SideEffectStatement(3, Call(4, Const(5, 0x500000, 64), args=[_ref(x1())], bits=64)),
                Assignment(6, _stack(2, -24), Const(7, 6, 64), ins_addr=0x400002),
                Return(
                    8,
                    [
                        Extract(10, 8, x1(), Const(11, 8, 64), "Iend_LE"),
                        Extract(10, 32, x1(), Const(11, 8, 64), "Iend_LE"),
                    ],
                    ins_addr=0x400003,
                ),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_node(a)
        clinic = _clinic()
        clinic._split_stale_slot_reads(graph, clinic._slot_bound_versions(graph))

        byte, word = a.statements[-1].ret_exprs
        assert isinstance(byte, VirtualVariable) and byte.was_tmp and byte.bits == 8, a.statements
        assert isinstance(word, VirtualVariable) and word.was_tmp and word.bits == 32, a.statements
        assert byte.varid != word.varid

    def test_every_version_of_an_address_taken_slot_is_read_through_memory(self):
        a = Block(
            0x400000,
            4,
            statements=[
                SideEffectStatement(1, Call(2, Const(3, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=64)),
                Assignment(4, _stack(2, -32), Const(5, 6, 64), ins_addr=0x400002),
                Assignment(6, _stack(3, -48), Const(7, 6, 64), ins_addr=0x400003),
                Return(
                    8, [BinaryOp(9, BinaryOpKind.Add, [_stack(2, -32), _stack(3, -48)], bits=64)], ins_addr=0x400004
                ),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_node(a)
        clinic = _clinic()
        bound = clinic._slot_bound_versions(graph)
        # a pointer to the slot may be read at any later time
        assert 2 in bound and 2 in clinic._memory_vvars
        assert 3 not in bound and 3 not in clinic._memory_vvars

    def test_a_replaced_version_read_past_its_definition_s_reach_is_left_alone(self):
        # if (c) { x1 = 5; f(&x1); x2 = 6; }  return x1;
        # The definition of x1 does not dominate the read.
        cond = ConditionalJump(1, _stack(9, -64), Const(2, 0x400010, 64), Const(3, 0x400020, 64), ins_addr=0x400000)
        a = Block(0x400000, 4, statements=[cond])
        b = Block(
            0x400010,
            4,
            statements=[
                Assignment(4, _stack(1, -32), Const(5, 5, 64), ins_addr=0x400010),
                SideEffectStatement(6, Call(7, Const(8, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=64)),
                Assignment(9, _stack(2, -32), Const(10, 6, 64), ins_addr=0x400012),
                Jump(11, Const(12, 0x400020, 64), ins_addr=0x400013),
            ],
        )
        c = Block(0x400020, 4, statements=[Return(13, [_stack(1, -32)], ins_addr=0x400020)])
        graph = networkx.DiGraph([(a, b), (a, c), (b, c)])
        clinic = _clinic()
        clinic._split_stale_slot_reads(graph, clinic._slot_bound_versions(graph))
        # a temporary set at the definition would not be set on the other path, so the read stays a read of the slot
        assert [v.varid for v in _vvars(c.statements[0])] == [1], c.statements
        assert len(b.statements) == 4

    def test_a_partial_read_of_a_replaced_version_is_judged_by_the_bytes_it_reads(self):
        # x1 (16 bytes) = a; f(&x1); y (bytes 8..16 of the slot) = b; return x1[0:4] + x1[8:12]
        x1 = lambda: _stack(1, -32, 128)
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(1, x1(), Const(2, 5, 128), ins_addr=0x400000),
                SideEffectStatement(3, Call(4, Const(5, 0x500000, 64), args=[_ref(x1())], bits=64)),
                Assignment(6, _stack(2, -24), Const(7, 6, 64), ins_addr=0x400002),
                Return(
                    8,
                    [
                        BinaryOp(
                            9,
                            BinaryOpKind.Add,
                            [
                                Extract(10, 32, x1(), Const(11, 0, 64), "Iend_LE"),
                                Extract(12, 32, x1(), Const(13, 8, 64), "Iend_LE"),
                            ],
                            bits=32,
                        )
                    ],
                    ins_addr=0x400003,
                ),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_node(a)
        clinic = _clinic()
        clinic._split_stale_slot_reads(graph, clinic._slot_bound_versions(graph))

        # the bytes at 0 still hold x1, and the bytes at 8 come from a temporary of their size set where x1 is defined
        low, high = a.statements[-1].ret_exprs[0].operands
        assert isinstance(low, Extract) and low.base.varid == 1, a.statements
        assert isinstance(high, VirtualVariable) and high.was_tmp and high.bits == 32, a.statements
        copy = a.statements[1]
        assert copy.dst.varid == high.varid and isinstance(copy.src, Extract) and copy.src.offset.value == 8

    def test_a_read_of_a_replaced_version_reads_a_temporary(self):
        # `x1 = a; x2 = b; return x1 + x2`, where x1 and x2 are versions of one slot that the text keeps at its offset
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(1, _stack(1, -32), Const(2, 5, 64), ins_addr=0x400000),
                SideEffectStatement(3, Call(4, Const(5, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=64)),
                Assignment(6, _stack(2, -32), Const(7, 6, 64), ins_addr=0x400002),
                Return(
                    8, [BinaryOp(9, BinaryOpKind.Add, [_stack(1, -32), _stack(2, -32)], bits=64)], ins_addr=0x400003
                ),
            ],
        )
        graph = networkx.DiGraph()
        graph.add_node(a)
        clinic = _clinic()
        bound = clinic._slot_bound_versions(graph)
        assert {1, 2} <= bound
        clinic._split_stale_slot_reads(graph, bound)

        read = {v.varid: v for v in _vvars(a.statements[-1])}
        assert 2 in read and 1 not in read, a.statements
        (temp,) = [v for v in read.values() if v.varid != 2]
        assert temp.was_tmp
        # the temporary is assigned where the version is defined
        copy = a.statements[1]
        assert isinstance(copy, Assignment) and copy.dst.varid == temp.varid and copy.src.varid == 1, a.statements

    def test_a_phi_source_wider_than_the_phi_is_copied_as_the_part_that_is_the_phi_s_slot(self):
        # `x (8 bytes at -32) = phi(a, wide)`, where wide is a 16-byte version at -40 that contains the slot of x
        proj = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], show_progressbar=False)
        func = cfg.functions[0x400000]
        wide = lambda: _stack(2, -40, 128)
        a = Block(
            0x400000,
            4,
            statements=[
                Assignment(1, _stack(1, -32), Const(2, 5, 64), ins_addr=0x400000),
                Assignment(3, wide(), Const(4, 7, 128), ins_addr=0x400001),
                ConditionalJump(5, _stack(9, -80), Const(6, 0x400010, 64), Const(7, 0x400020, 64), ins_addr=0x400002),
            ],
        )
        b = Block(0x400010, 4, statements=[Jump(8, Const(9, 0x400020, 64), ins_addr=0x400010)])
        c = Block(
            0x400020,
            4,
            statements=[
                Assignment(10, _stack(3, -32), Phi(11, 64, [((0x400000, 0), _stack(1, -32)), ((0x400010, 0), wide())])),
                Return(12, [_stack(3, -32)], ins_addr=0x400021),
            ],
        )
        graph = networkx.DiGraph([(a, b), (a, c), (b, c)])
        dephi = proj.analyses[GraphDephicationVVarMapping].prep()(
            func, graph, Manager(), entry=a, vvar_id_start=100, sized_copies=True
        )
        # no 16-byte variable is at the offset of x, so the edge from b copies the 8 bytes of x from the wide version
        copy = b.statements[0]
        assert isinstance(copy, Assignment) and copy.dst.varid in dephi.copied_vvar_ids, b.statements
        assert copy.dst.bits == 64 and copy.dst.was_stack and copy.dst.stack_offset == -32, copy
        assert isinstance(copy.src, Extract) and copy.src.base.varid == 2 and copy.src.offset.value == 8, copy
        assert all(v.bits == 64 for st in c.statements for v in _vvars(st)), c.statements

    def test_the_load_of_a_store_defined_version_at_its_own_slot_is_not_printed(self):
        # sub rsp, 0x58; mov qword [rsp+0x30], 0; lea rdi, [rsp+0x38]; call rd; top: mov rax, [rsp+0x38]; test rax, rax;
        # jz done; mov rcx, [rsp+0x30]; imul rcx, rcx, 33; mov [rsp+0x30], rcx; xor edx, edx; mov ecx, 10; div rcx;
        # mov [rsp+8], rax; mov [rsp+0x38], rax; mov rax, [rsp+8]; mov [rsp+0x38], rax; jmp top;
        # done: mov rax, [rsp+0x30]; add rsp, 0x58; ret       rd: mov qword [rdi], 1234; ret
        code = bytes.fromhex(
            "4883ec5848c744243000000000488d7c2438e842000000488b4424384885c0742e488b4c2430486bc92148894c243031d2b90a0000"
            "0048f7f148894424084889442438488b4424084889442438ebc8488b4424304883c458c348c707d2040000c3"
        )
        proj = angr.load_shellcode(code, "AMD64", load_address=0x400000, start_offset=0)
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
        proj.analyses.CompleteCallingConventions(recover_variables=False)
        dec = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg, fail_fast=True, vm_deobfuscation=True)
        text = dec.codegen.text
        # the variable that the callee wrote is read as it is, and is not assigned from its own memory first
        call = re.search(r"sub_400059\(&(\w+)\);", text)
        assert call is not None, text
        assert f"&{call.group(1)};" not in text, text

    def test_the_ssa_variables_of_one_stack_array_share_one_array_type(self):
        proj = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000)
        manager = proj.kb.variables[0x400000]
        variables = []
        for varid in (1, 2, 3):
            var = SimStackVariable(-0x2C8, 160, base="bp", ident=manager.next_variable_ident("stack"), region=0x400000)
            manager.add_variable("stack", -0x2C8, var)
            atom = VirtualVariable(varid, varid, 1280, VirtualVariableCategory.STACK, oident=-0x2C8)
            manager.record_variable(CodeLocation(0x400000, varid), var, 0, atom=atom)
            variables.append(var)
        manager.unify_variables(interference=networkx.Graph(), vvar_classes={})
        arch = proj.arch
        longs = SimTypeFixedSizeArray(SimTypeLongLong().with_arch(arch), 20).with_arch(arch)
        ints = SimTypeFixedSizeArray(SimTypeInt(signed=False).with_arch(arch), 40).with_arch(arch)
        for var, ty in zip(variables, (longs, ints, longs)):
            manager.variable_to_types[var] = ty
        Clinic._one_array_type_per_variable(manager)
        # the declaration and every access use one element size
        assert {manager.get_variable_type(var) for var in variables} == {ints}

    def test_a_store_defined_version_read_past_another_path_is_loaded_there(self):
        # `if (c) { store that may write x }`, and x is read after the join as the version of the store on both edges
        cond = ConditionalJump(1, _stack(9, -64), Const(2, 0x400010, 64), Const(3, 0x400020, 64), ins_addr=0x400000)
        a = Block(0x400000, 4, statements=[cond])
        store = SideEffectStatement(
            4,
            Call(5, Const(6, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=64),
            ins_addr=0x400010,
            clobber_stack_defs=[2, -32, 64],
        )
        b = Block(0x400010, 4, statements=[store, Jump(7, Const(8, 0x400030, 64), ins_addr=0x400011)])
        c = Block(0x400020, 4, statements=[Jump(9, Const(10, 0x400030, 64), ins_addr=0x400020)])
        phi = Assignment(
            11, _stack(3, -32), Phi(12, 64, [((0x400010, 0), _stack(2, -32)), ((0x400020, 0), _stack(2, -32))])
        )
        d = Block(0x400030, 4, statements=[phi, Return(13, [_stack(3, -32)], ins_addr=0x400030)])
        graph = networkx.DiGraph([(a, b), (a, c), (b, d), (c, d)])
        _clinic()._materialize_store_defined_versions(graph)

        sources = {src: vvar.varid for src, vvar in d.statements[0].src.src_and_vvars}
        assert sources[(0x400010, 0)] == 2
        # on the edge without the store, the slot is loaded as a version of its own before the jump
        other = sources[(0x400020, 0)]
        assert other != 2
        load = c.statements[0]
        assert load.tags.get("store_defined_version") and load.dst.varid == other, c.statements
        assert isinstance(c.statements[-1], Jump)

    def test_a_wrapped_constant_in_an_address_is_a_negative_offset(self):
        for arch_name, wrapped, minus in (("X86", 0xFFFFFFFF, "- 1"), ("AMD64", 0x1FFFFFFFFFFFFFFD6, "- 42")):
            proj = angr.load_shellcode(b"\xc3", arch_name, load_address=0x400000, start_offset=0)
            cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], show_progressbar=False)
            codegen = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg).codegen
            arch = proj.arch
            char = SimTypeChar().with_arch(arch)
            word = (SimTypeInt if arch.bits == 32 else SimTypeLongLong)(signed=False).with_arch(arch)
            buf = CVariable(
                SimStackVariable(-0x128, 256, base="bp", name="buf"),
                variable_type=SimTypeFixedSizeArray(char, 256).with_arch(arch),
                codegen=codegen,
            )
            n = CVariable(SimRegisterVariable(8, arch.bytes, name="n"), variable_type=word, codegen=codegen)
            # in `wrapped + (&buf + n)`, the constant is not split by the stride of the array into an index
            addr = CBinaryOp(
                "Add",
                CConstant(wrapped, word, codegen=codegen),
                CBinaryOp("Add", CUnaryOp("Reference", buf, codegen=codegen), n, codegen=codegen),
                codegen=codegen,
            )
            text = codegen._access(addr, char, True).c_repr()
            assert "0x" not in text and minus in text, text


if __name__ == "__main__":
    unittest.main()
