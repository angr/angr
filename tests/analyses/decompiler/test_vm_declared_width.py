#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest

import networkx

import angr
from angr.ailment import Assignment, Block
from angr.ailment.expression import Const, VirtualVariable, VirtualVariableCategory
from angr.analyses.decompiler.clinic import Clinic
from angr.code_location import CodeLocation
from angr.sim_type import SimTypeInt, SimTypeLongLong
from angr.sim_variable import SimRegisterVariable, SimStackVariable


def _project():
    return angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000, start_offset=0)


def _stack(manager, offset: int, size: int, varid: int) -> SimStackVariable:
    var = SimStackVariable(offset, size, base="bp", ident=manager.next_variable_ident("stack"), region=0x400000)
    manager.add_variable("stack", offset, var)
    atom = VirtualVariable(varid, varid, size * 8, VirtualVariableCategory.STACK, oident=offset)
    manager.record_variable(CodeLocation(0x400000, varid), var, 0, atom=atom)
    return var


class TestVMDeclaredWidth(unittest.TestCase):
    """A stack variable of devirtualized VM code is declared as wide as its widest access."""

    def test_the_unified_variable_has_the_size_of_its_widest_ssa_variable(self):
        for slot_vvars, size in ((None, 4), ({1, 2}, 8)):
            manager = _project().kb.variables[0x400000]
            narrow = _stack(manager, -0x20, 4, 1)
            wide = _stack(manager, -0x20, 8, 2)
            manager.unify_variables(interference=networkx.Graph(), vvar_classes={}, slot_vvars=slot_vvars)
            unified = manager.unified_variable(narrow)
            assert unified is manager.unified_variable(wide)
            assert unified.size == size, slot_vvars

    def test_a_scalar_type_narrower_than_its_stack_variable_is_widened(self):
        proj = _project()
        manager = proj.kb.variables[0x400000]
        var = _stack(manager, -0x20, 8, 1)
        other = _stack(manager, -0x30, 4, 2)
        manager.variable_to_types[var] = SimTypeInt(signed=False).with_arch(proj.arch)
        manager.variable_to_types[other] = SimTypeInt(signed=False).with_arch(proj.arch)
        # a temporary and an architecture register
        temp = SimRegisterVariable(4096 + 7, 8, ident=manager.next_variable_ident("register"), region=0x400000)
        rax = SimRegisterVariable(16, 8, ident=manager.next_variable_ident("register"), region=0x400000)
        for reg in (temp, rax):
            manager.add_variable("register", reg.reg, reg)
            manager.variable_to_types[reg] = SimTypeInt(signed=False).with_arch(proj.arch)
        clinic = object.__new__(Clinic)
        clinic.project = proj
        clinic._widen_narrow_stack_types(manager)
        assert manager.get_variable_type(var).size == 64
        assert manager.get_variable_type(other).size == 32
        assert manager.get_variable_type(temp).size == 64
        assert manager.get_variable_type(rax).size == 32

    def test_a_narrower_version_is_printed_as_the_leading_bytes_of_the_declared_variable(self):
        proj = _project()
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], show_progressbar=False)
        codegen = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg).codegen
        manager = codegen.kb.dec_variables[0x400000]
        narrow = _stack(manager, -0x20, 4, 1)
        wide = _stack(manager, -0x20, 8, 2)
        manager.variable_to_types[narrow] = SimTypeInt(signed=False).with_arch(proj.arch)
        manager.variable_to_types[wide] = SimTypeLongLong(signed=False).with_arch(proj.arch)
        manager.unify_variables(interference=networkx.Graph(), vvar_classes={}, slot_vvars={1, 2})
        manager.unified_variable(wide).name = "v0"
        codegen._widest_scalar_types = None

        def atom(varid, bits, var):
            vvar = VirtualVariable(varid + 10, varid, bits, VirtualVariableCategory.STACK, oident=-0x20)
            codegen._variable_map.set_variable(vvar, var, 0)
            return vvar

        # the 8-byte version is the variable, and the 4-byte version is its low half for reads and for writes
        assert codegen._handle_VirtualVariable(atom(2, 64, wide)).c_repr() == "v0"
        assert codegen._handle_VirtualVariable(atom(1, 32, narrow)).c_repr() == "(unsigned int)v0"
        assert codegen._handle_VirtualVariable(atom(1, 32, narrow), lvalue=True).c_repr() == "*(unsigned int *)&v0"
        assert codegen._widest_scalar_type(manager.unified_variable(wide)).size == 64

    def test_a_temporary_shared_by_vvars_of_different_sizes_has_the_widest_size(self):
        proj = _project()
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], show_progressbar=False)
        func = cfg.functions[0x400000]

        def tmp(idx, varid, bits):
            return VirtualVariable(idx, varid, bits, VirtualVariableCategory.TMP, oident=varid, ins_addr=0x400000)

        # out-of-SSA maps the 4-byte vvar 1 and the 8-byte vvar 2 to one variable
        narrow = Assignment(0, tmp(1, 1, 32), Const(2, 7, 32), ins_addr=0x400000)
        wide = Assignment(3, tmp(4, 2, 64), Const(5, 9, 64), ins_addr=0x400000)
        graph = networkx.DiGraph()
        graph.add_node(Block(0x400000, 1, statements=[narrow, wide]))

        clinic = object.__new__(Clinic)
        clinic.vm_deobfuscation = True
        clinic._slot_bound_vvars = set()
        assert clinic._mixed_vvar_sizes(graph, {1: 2}) == {2: 8}
        clinic._slot_bound_vvars = None
        assert clinic._mixed_vvar_sizes(graph, {1: 2}) is None

        for vvar_sizes, size in ((None, 4), ({2: 8}, 8)):
            kb = angr.KnowledgeBase(proj)
            kb.functions = cfg.kb.functions
            proj.analyses.VariableRecoveryFast(
                func, func_graph=graph, kb=kb, track_sp=False, vvar_to_vvar={1: 2}, vvar_sizes=vvar_sizes
            )
            manager = kb.variables[0x400000]
            (variable,) = [var for var, varids in manager._variable_to_vvarids.items() if varids == {1, 2}]
            assert variable.size == size, vvar_sizes

            kb = angr.KnowledgeBase(proj)
            kb.functions = cfg.kb.functions
            proj.analyses.VariableRecoverySSA(func, func_graph=graph, kb=kb, vvar_to_vvar={1: 2}, vvar_sizes=vvar_sizes)
            manager = kb.variables[0x400000]
            (variable,) = [var for var, varids in manager._variable_to_vvarids.items() if varids == {1, 2}]
            assert variable.size == size, vvar_sizes


if __name__ == "__main__":
    unittest.main()
