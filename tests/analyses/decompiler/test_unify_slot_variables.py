#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest

import networkx

import angr
from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
from angr.code_location import CodeLocation
from angr.sim_variable import SimRegisterVariable, SimStackVariable


def _manager():
    proj = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000)
    return proj.kb.variables[0x400000]


def _stack(manager, offset: int, varid: int) -> SimStackVariable:
    var = SimStackVariable(offset, 8, base="bp", ident=manager.next_variable_ident("stack"), region=0x400000)
    manager.add_variable("stack", offset, var)
    atom = VirtualVariable(varid, varid, 64, VirtualVariableCategory.STACK, oident=offset)
    manager.record_variable(CodeLocation(0x400000, varid), var, 0, atom=atom)
    return var


def _same(manager, a, b) -> bool:
    return manager.unified_variable(a) is manager.unified_variable(b)


class TestUnifySlotVariables(unittest.TestCase):
    """Tests of variable unification with vvars that are read as the memory of their slots in devirtualized VM code."""

    def test_phi_merge_across_offsets(self):
        for slot_vvars, merged in ((None, True), ({2}, False), ({3}, True)):
            manager = _manager()
            phi = _stack(manager, -0x40, 1)
            sub = _stack(manager, -0x20, 2)
            manager._phi_variables[phi] = {sub}
            manager.unify_variables(interference=networkx.Graph(), vvar_classes={}, slot_vvars=slot_vvars)
            # a variable that holds a memory version stays at its own offset
            assert _same(manager, phi, sub) is merged, slot_vvars

    def test_phi_merge_with_a_register_variable(self):
        manager = _manager()
        phi = _stack(manager, -0x40, 1)
        reg = SimRegisterVariable(24, 8, ident=manager.next_variable_ident("register"), region=0x400000)
        manager.add_variable("register", 24, reg)
        atom = VirtualVariable(2, 2, 64, VirtualVariableCategory.REGISTER, oident=24)
        manager.record_variable(CodeLocation(0x400000, 2), reg, 0, atom=atom)
        manager._phi_variables[phi] = {reg}
        manager.unify_variables(interference=networkx.Graph(), vvar_classes={}, slot_vvars={1})
        assert not _same(manager, phi, reg)

    def test_two_live_variables_at_one_offset(self):
        # each case maps the memory vvars to which of the two variables keeps the frame offset
        cases = ((None, (True, True)), ({1}, (True, False)), ({2}, (False, True)), ({1, 2}, (True, True)))
        for memory_vvars, at_slot in cases:
            manager = _manager()
            first = _stack(manager, -0x20, 1)
            second = _stack(manager, -0x20, 2)
            manager.unify_variables(
                interference=networkx.Graph([(1, 2)]), vvar_classes={}, memory_vvars=memory_vvars
            )
            assert not _same(manager, first, second)
            got = tuple(isinstance(manager.unified_variable(v), SimStackVariable) for v in (first, second))
            # The variable that is not read through the slot is declared without the frame offset. Neither variable
            # moves when a callee or a frame read may read both variables.
            assert got == at_slot, memory_vvars

    def test_versions_of_a_slot_read_as_memory_are_one_variable(self):
        # each case maps the slot vvars to whether two versions that liveness reports as interfering are one variable
        for slot_vvars, one in ((None, False), ({1}, False), ({1, 2}, True)):
            manager = _manager()
            first = _stack(manager, -0x20, 1)
            second = _stack(manager, -0x20, 2)
            manager.unify_variables(interference=networkx.Graph([(1, 2)]), vvar_classes={}, slot_vvars=slot_vvars)
            # Both versions are what the slot holds. Clinic leaves no by-value read of one version after the other
            # version is assigned.
            assert _same(manager, first, second) is one, slot_vvars


if __name__ == "__main__":
    unittest.main()
