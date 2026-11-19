#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest

import angr
from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
from angr.analyses.decompiler.clinic import Clinic
from angr.code_location import CodeLocation
from angr.sim_type import SimTypeInt
from angr.sim_variable import SimStackVariable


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

    def test_a_scalar_type_narrower_than_its_stack_variable_is_widened(self):
        proj = _project()
        manager = proj.kb.variables[0x400000]
        var = _stack(manager, -0x20, 8, 1)
        other = _stack(manager, -0x30, 4, 2)
        manager.variable_to_types[var] = SimTypeInt(signed=False).with_arch(proj.arch)
        manager.variable_to_types[other] = SimTypeInt(signed=False).with_arch(proj.arch)
        clinic = object.__new__(Clinic)
        clinic.project = proj
        clinic._widen_narrow_stack_types(manager)
        assert manager.get_variable_type(var).size == 64
        assert manager.get_variable_type(other).size == 32


if __name__ == "__main__":
    unittest.main()
