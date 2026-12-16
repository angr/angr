#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from unittest import mock

import networkx

import angr
from angr import ailment
from angr.ailment.block import Block
from angr.ailment.expression import Call, Const, UnaryOp, UnaryOpKind, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Return, SideEffectStatement
from angr.analyses.calling_convention.calling_convention import CallingConventionAnalysis
from angr.analyses.calling_convention.fact_collector import FactCollector
from angr.analyses.decompiler.ail_simplifier import AILSimplifier
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from angr.analyses.decompiler.presets.vm import vm_simplification_options
from angr.analyses.decompiler.simplification_options import SimplificationOptions
from angr.analyses.reaching_definitions.reaching_definitions import ReachingDefinitionsAnalysis
from angr.analyses.s_propagator import SPropagator
from angr.codenode import BlockNode
from angr.engines.vm_deobfuscation.context import vm_context
from angr.knowledge_plugins.functions import Function
from angr.knowledge_plugins.key_definitions.constants import OP_AFTER

# main: call f; ret        f: mov rax, rdi; ret
CALLER_AND_CALLEE = bytes.fromhex("e801000000c34889f8c3")


def _spy(cls, option: str, seen: list):
    """
    Record the value of a constructor option of each new instance of a class.
    """
    init = cls.__init__

    def spy(self, *args, **kwargs):
        value = kwargs.get(option, False)
        if option == "simplification_options":
            # the Decompiler passes either the default options or the options of VM deobfuscation runs
            assert value in (None, SimplificationOptions(), vm_simplification_options())
            value = value == vm_simplification_options()
        seen.append((cls.__name__, value))
        init(self, *args, **kwargs)

    return mock.patch.object(cls, "__init__", spy)


def _spies(seen: list):
    return (
        _spy(SPropagator, "propagate_stack_addresses", seen),
        _spy(BlockSimplifier, "propagate_stack_addresses", seen),
        _spy(AILSimplifier, "simplification_options", seen),
        _spy(ReachingDefinitionsAnalysis, "vm_deobfuscation", seen),
        _spy(FactCollector, "vm_deobfuscation", seen),
        _spy(CallingConventionAnalysis, "vm_deobfuscation", seen),
    )


class TestVMDeobfuscationOptions(unittest.TestCase):
    """
    The project flag does not select the VM behavior of the analyses that take a constructor option.
    """

    def test_spropagator_propagates_stack_addresses_with_its_option(self):
        # s_24 = &s_0; call f(); return s_24
        for flag in (False, True):
            for option in (False, True):
                proj = angr.load_shellcode(b"\xc3", "AMD64", selfmodifying_code=True)
                vm_context(proj).active = flag

                def slot(varid: int, offset: int, bits: int = 64) -> VirtualVariable:
                    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.STACK, oident=offset)

                block = Block(
                    0x401000,
                    9,
                    statements=[
                        Assignment(
                            0,
                            slot(5, -24),
                            UnaryOp(10, UnaryOpKind.Reference, slot(6, 0, 8), bits=64),
                            ins_addr=0x401000,
                        ),
                        SideEffectStatement(1, Call(21, Const(22, 0x402000, 64), args=[]), ins_addr=0x401002),
                        Return(2, [slot(5, -24)], ins_addr=0x401007),
                    ],
                    idx=0,
                )
                graph = networkx.DiGraph()
                graph.add_node(block)
                prop = SPropagator(
                    proj,
                    Function(proj.kb.functions, 0x401000),
                    ail_manager=ailment.Manager(),
                    func_graph=graph,
                    propagate_stack_addresses=option,
                )
                replaced = any(
                    loc.stmt_idx == 2 and isinstance(expr, VirtualVariable) and expr.varid == 5
                    for loc, reps in prop.replacements.items()
                    for expr in reps
                )
                assert replaced is option, (flag, option)

    def test_ail_simplifier_keeps_referenced_arg_copies_with_its_option(self):
        # s = rdi; f(&s); return s
        for flag in (False, True):
            for option in (False, True):
                proj = angr.load_shellcode(b"\xc3", "AMD64", selfmodifying_code=True)
                vm_context(proj).active = flag
                rdi = VirtualVariable(5, 25, 64, VirtualVariableCategory.REGISTER, oident=proj.arch.registers["rdi"][0])

                def slot(idx: int) -> VirtualVariable:
                    return VirtualVariable(idx, 20, 64, VirtualVariableCategory.STACK, oident=-24)

                block = Block(
                    0x401000,
                    0x10,
                    statements=[
                        Assignment(0, slot(1), rdi, ins_addr=0x401000),
                        SideEffectStatement(
                            1,
                            Call(
                                11,
                                Const(12, 0x402000, 64),
                                args=[UnaryOp(13, UnaryOpKind.Reference, slot(2), bits=64)],
                            ),
                            ins_addr=0x401004,
                        ),
                        Return(2, [slot(3)], ins_addr=0x40100C),
                    ],
                    idx=0,
                )
                graph = networkx.DiGraph()
                graph.add_node(block)
                simp = proj.analyses.AILSimplifier(
                    Function(proj.kb.functions, 0x401000),
                    func_graph=graph,
                    ail_manager=ailment.Manager(),
                    unify_variables=True,
                    simplification_options=vm_simplification_options() if option else None,
                )
                ret = next(iter(simp.func_graph)).statements[-1].ret_exprs[0]
                assert ret.was_stack is option, (flag, option)

    def test_block_rda_seeds_bp_with_its_option(self):
        # mov rax, [rsp+8]; ret
        proj = angr.load_shellcode(bytes.fromhex("488b442408c3"), "AMD64", load_address=0x1000, selfmodifying_code=True)
        for flag in (False, True):
            for option in (False, True):
                vm_context(proj).active = flag
                rd = proj.analyses.ReachingDefinitions(
                    proj.factory.block(0x1000),
                    observation_points=[("node", 0x1000, OP_AFTER)],
                    vm_deobfuscation=option,
                )
                bp_defs = list(rd.one_result.get_register_definitions(proj.arch.bp_offset, proj.arch.bytes))
                assert bool(bp_defs) is option, (flag, option)

    def test_fact_collector_skips_hooked_nodes_with_its_option(self):
        # 0x1000: mov rax, rdi; jmp 0x1010        0x1010: mov rax, rsi; ret
        code = bytes.fromhex("4889f8eb0b") + b"\xcc" * 11 + bytes.fromhex("4889f0c3")
        for flag in (False, True):
            for option in (False, True):
                proj = angr.load_shellcode(code, "AMD64", load_address=0x1000, selfmodifying_code=True)
                vm_context(proj).active = flag
                func = Function(proj.kb.functions, 0x1000)
                proj.kb.functions[0x1000] = func
                entry, hooked = BlockNode(0x1000, 5), BlockNode(0x1010, 4)
                func.transit_to(entry, hooked)
                func.startpoint = entry
                proj.hook(0x1010, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
                facts = proj.analyses[FactCollector].prep()(func, vm_deobfuscation=option)
                reads_rsi = any(arg.reg_name == "rsi" for arg in facts.input_args)
                assert reads_rsi is not option, (flag, option)

    def test_calling_convention_analyses_pass_their_option_on(self):
        for flag in (False, True):
            for option in (False, True):
                proj = angr.load_shellcode(
                    CALLER_AND_CALLEE, "AMD64", load_address=0x400000, start_offset=0, selfmodifying_code=True
                )
                proj.analyses.CFGFast(normalize=True, function_starts=[0x400000, 0x400006], show_progressbar=False)
                vm_context(proj).active = flag
                seen: list = []
                with (
                    _spy(FactCollector, "vm_deobfuscation", seen),
                    _spy(ReachingDefinitionsAnalysis, "vm_deobfuscation", seen),
                    _spy(CallingConventionAnalysis, "vm_deobfuscation", seen),
                ):
                    proj.analyses.CompleteCallingConventions(
                        recover_variables=False, analyze_callsites=True, vm_deobfuscation=option
                    )
                assert {name for name, _ in seen} == {
                    "FactCollector",
                    "ReachingDefinitionsAnalysis",
                    "CallingConventionAnalysis",
                }, seen
                assert {value for _, value in seen} == {option}, (flag, option, seen)

    def test_decompiler_passes_its_option_on(self):
        for flag in (False, True):
            for option in (False, True):
                proj = angr.load_shellcode(
                    CALLER_AND_CALLEE, "AMD64", load_address=0x400000, start_offset=0, selfmodifying_code=True
                )
                cfg = proj.analyses.CFGFast(
                    normalize=True, function_starts=[0x400000, 0x400006], show_progressbar=False
                )
                vm_context(proj).active = flag
                seen: list = []
                spies = _spies(seen)
                for spy in spies:
                    spy.start()
                try:
                    dec = proj.analyses.Decompiler(
                        cfg.functions[0x400000], cfg=cfg.model, vm_deobfuscation=option, fail_fast=True
                    )
                finally:
                    for spy in spies:
                        spy.stop()
                assert dec.codegen is not None
                assert {"SPropagator", "BlockSimplifier", "AILSimplifier"} <= {name for name, _ in seen}, seen
                assert {value for _, value in seen} == {option}, (flag, option, seen)


if __name__ == "__main__":
    unittest.main()
