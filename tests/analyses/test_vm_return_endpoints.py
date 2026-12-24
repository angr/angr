from __future__ import annotations

import gzip
import json
import os
import tempfile
from io import BytesIO
from types import SimpleNamespace
from unittest import TestCase, main

import networkx
import pyvex

import angr
from angr.analyses.calling_convention.fact_collector import FactCollector
from angr.analyses.cfg.vm_cfg_node import VMCFGENode
from angr.analyses.vm_deobfuscation.deobf_reader import load_decompilation_input, project_options_from_dump, read_dump
from angr.analyses.vm_deobfuscation.deobf_writer import dump_decompilation_input
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation, mark_return_endpoints, reads_reg_after
from angr.engines.vm_deobfuscation.context import vm_context
from angr.knowledge_plugins.cfg.block_id import BlockID
from angr.knowledge_plugins.functions.function import Function
from tests.common import bin_location

BINARY = os.path.join(bin_location, "tests", "x86_64", "fauxware")
A = 0x7000_0000_0000_0000
# test rcx, rcx; je +5 / xor eax, eax; ret / mov rbx, [rsp+0x30]; add rsp, 0x20; pop rdi; mov eax, 0xc000000d; ret
ENTRY = bytes.fromhex("4885c97403")
RET0 = bytes.fromhex("31c0c3")
RET1 = bytes.fromhex("488b5c24304883c4205fb80d0000c0c3")


def _vm_function(endpoints=True, exclude=()):
    """Build a devirtualized function like VM_1, with CFGENodes over synthetic IRSBs and two rets."""
    project = angr.Project(BINARY, auto_load_libs=False, selfmodifying_code=True)
    project.factory._default_cc = angr.calling_conventions.SimCCMicrosoftAMD64
    vm_context(project).active = True
    model = project.kb.cfgs.new_model("decomp_graph")
    nodes = []
    for i, code in enumerate((ENTRY, RET0, RET1)):
        addr = A + i * 0x10000
        irsb = pyvex.lift(code, addr, project.arch)
        if i == 0:
            irsb.next = pyvex.expr.Const(pyvex.const.U64(A + 0x10000))
            irsb.statements[-1].dst = pyvex.const.U64(A + 0x20000)
        vm_context(project).synthetic_irsbs[addr] = irsb
        nodes.append(VMCFGENode(addr, irsb.size, model, irsb=irsb, function_address=A))
    func = Function(project.kb.functions, A, "VM_1", None, is_simprocedure=False)
    func.calling_convention = project.factory.cc()
    project.kb.functions[A] = func
    _ = func.transition_graph
    func.transit_to(nodes[0], nodes[1])
    func.transit_to(nodes[0], nodes[2])
    func.startpoint = nodes[0]
    for n in nodes[1:]:
        func.mark_ret_site(n)
    if endpoints:
        mark_return_endpoints(func, {n.addr for n in nodes[1:]} - set(exclude))
    func.normalized = True
    return project, func


class TestVMReturnEndpoints(TestCase):
    def test_retval_size_read_at_cfgnode_endpoints(self):
        for endpoints, size in ((False, None), (True, 4)):
            project, func = _vm_function(endpoints=endpoints)
            project.analyses.VariableRecoveryFast(func)
            fc = project.analyses[FactCollector].prep()(func, vm_deobfuscation=True)
            assert fc.retval_size == size

    def test_ret_pops_of_synthetic_blocks(self):
        project, func = _vm_function()
        project.analyses.VariableRecoveryFast(func)
        fc = project.analyses[FactCollector].prep()(func, vm_deobfuscation=True)
        # we measure the last instruction of the IRSB, and do not lift from memory at a synthetic address
        assert fc._ret_pops(func) == {0}

    def test_vm_exit_is_no_return_endpoint(self):
        _, func = _vm_function(exclude={A + 0x20000})
        assert [n.addr for n in func.endpoints_with_type["return"]] == [A + 0x10000]

    def test_native_ret(self):
        project = angr.Project(BINARY, auto_load_libs=False, selfmodifying_code=True)
        model = project.kb.cfgs.new_model("t")
        irsb = pyvex.lift(RET0, A, project.arch)

        def node(vpc, irsb=irsb):
            return VMCFGENode(A, irsb.size, model, irsb=irsb, block_id=BlockID.new(A, (), "normal", vpc))

        assert VMDeobfuscation._is_native_ret(node(None))
        # the ret of a VM handler leaves the VM
        assert not VMDeobfuscation._is_native_ret(node(0x4F1000))
        jmp = pyvex.lift(bytes.fromhex("eb00"), A, project.arch)
        assert not VMDeobfuscation._is_native_ret(node(None, jmp))

    def test_native_ret_joined_into_vm_handler(self):
        # VMDeobfuscation joins the native epilogue after a VM exit into the VM handler that exits the VM
        project = angr.Project(BINARY, auto_load_libs=False, selfmodifying_code=True)
        model = project.kb.cfgs.new_model("t")
        analysis = VMDeobfuscation.__new__(VMDeobfuscation)
        analysis.project = project
        analysis._note_change = lambda node: None
        for join in (VMDeobfuscation._join_chain, VMDeobfuscation._join_with_successor):
            vm_context(project).joined_chain_tails.clear()
            handler_irsb = pyvex.lift(bytes.fromhex("4883c408"), A, project.arch)
            handler_irsb.next = pyvex.expr.Const(pyvex.const.U64(A + 0x10000))
            handler = VMCFGENode(
                A, handler_irsb.size, model, irsb=handler_irsb, block_id=BlockID.new(A, (), "normal", 0x4F1000)
            )
            epilogue_irsb = pyvex.lift(RET0, A + 0x10000, project.arch)
            epilogue = VMCFGENode(
                A + 0x10000,
                epilogue_irsb.size,
                model,
                irsb=epilogue_irsb,
                block_id=BlockID.new(A + 0x10000, (), "normal", None),
            )
            cfg = SimpleNamespace(graph=networkx.DiGraph())
            cfg.graph.add_edge(handler, epilogue, jumpkind="Ijk_Boring")
            join(analysis, cfg, cfg, handler, False)
            assert list(cfg.graph.nodes) == [handler]
            assert handler.irsb.jumpkind == "Ijk_Ret"
            assert VMDeobfuscation._is_native_ret(handler, vm_context(project).joined_chain_tails)

    @staticmethod
    def _native_caller(after_call: bytes):
        # call 0x20 / <after_call> / ... / 0x20: mov eax, 1; ret
        code = bytes.fromhex("e81b000000") + after_call
        code = code.ljust(0x20, b"\x90") + bytes.fromhex("b801000000c3")
        project = angr.Project(
            BytesIO(code),
            main_opts={"backend": "blob", "arch": "amd64", "base_addr": 0x400000, "entry_point": 0x400000},
            selfmodifying_code=True,
        )
        cfg = project.analyses.CFGFast(normalize=True)
        analysis = VMDeobfuscation.__new__(VMDeobfuscation)
        analysis.project = project
        analysis.start_addr = 0x400020
        return analysis, cfg

    def test_native_callers_ignore_return_value(self):
        # Tigress: main stores 0 over the leftover of the VM exit after `call SECRET`
        analysis, cfg = self._native_caller(bytes.fromhex("b800000000c3"))
        assert analysis._native_callers_ignore_return_value(cfg)
        assert not analysis._native_callers_ignore_return_value(None)
        analysis.start_addr = 0x400000
        assert not analysis._native_callers_ignore_return_value(cfg)

    def test_native_callers_use_return_value(self):
        # test eax, eax / je +0 / xor eax, eax / ret
        analysis, cfg = self._native_caller(bytes.fromhex("85c0740031c0c3"))
        assert not analysis._native_callers_ignore_return_value(cfg)
        # a caller that returns right after the call passes the value on
        analysis, cfg = self._native_caller(bytes.fromhex("c3"))
        assert not analysis._native_callers_ignore_return_value(cfg)

    def test_reads_reg_after(self):
        analysis, _ = self._native_caller(bytes.fromhex("b001" + "85c0" + "c3"))
        rax = analysis.project.arch.registers["rax"]
        # mov al, 1 leaves the upper bytes of rax, which test eax, eax reads
        assert reads_reg_after(analysis.project, 0x400005, *rax)
        # je 0x40000d / mov eax, 0 / ret / 0x40000d: test eax, eax / ret
        analysis, _ = self._native_caller(bytes.fromhex("7406b800000000c385c0c3"))
        assert reads_reg_after(analysis.project, 0x400005, *rax)
        assert not reads_reg_after(analysis.project, 0x400007, *rax)

    def test_dump_round_trips_endpoints(self):
        assert self._round_trip(old_format=False, exclude={A + 0x20000}) == [A + 0x10000]

    def test_old_dump_loads_without_endpoints(self):
        # an old dump does not record which rets are VM exits
        assert self._round_trip(old_format=True) == []

    def _round_trip(self, old_format, exclude=()):
        project, func = _vm_function(exclude=exclude)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "dump.json.gz")
            dump_decompilation_input(func, project, path, vm_deobfuscation=True, fail_fast=False)
            if old_format:
                with gzip.open(path, "rt") as f:
                    doc = json.load(f)
                del doc["function"]["endpoints"]
                with gzip.open(path, "wt") as f:
                    json.dump(doc, f)
            doc = read_dump(path)
            fresh = angr.Project(BINARY, **project_options_from_dump(doc))
            loaded, _ = load_decompilation_input(fresh, doc)
        return sorted(n.addr for n in loaded.endpoints_with_type["return"])


if __name__ == "__main__":
    main()
