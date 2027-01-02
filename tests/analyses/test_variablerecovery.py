#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import logging
import os
import re
import unittest
from typing import Any

import networkx
import pyvex

import angr
from angr import ailment, claripy
from angr.ailment.expression import BinaryOpKind
from angr.analyses.typehoon.typevars import AddN, DerivedTypeVariable, SubN, TypeVariable, TypeVariableManager
from angr.analyses.variable_recovery.engine_ail import SimEngineVRAIL
from angr.analyses.variable_recovery.engine_base import RichR
from angr.analyses.variable_recovery.engine_vex import SimEngineVRVEX
from angr.analyses.variable_recovery.variable_recovery_base import VariableRecoveryStateBase
from angr.knowledge_plugins.variables import VariableType
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

l = logging.getLogger("test_variablerecovery")


#
# Utility methods
#


class TestVariableRecovery(unittest.TestCase):
    def test_link_register_writes(self):
        for analysis, virtual in (
            ("VariableRecoveryFast", False),
            ("VariableRecoveryFast", True),
            ("VariableRecoverySSA", True),
        ):
            with self.subTest(analysis=analysis, virtual=virtual):
                project = angr.Project(os.path.join(test_location, "armel", "checkbyte"), auto_load_libs=False)
                func = project.kb.functions.function(addr=project.entry, create=True)
                assert func is not None
                arch = project.arch
                offsets = (arch.lr_offset, arch.ip_offset, arch.sp_offset)
                category = ailment.Expr.VirtualVariableCategory.REGISTER
                writes = []
                for idx, offset in enumerate(offsets):
                    assert offset is not None
                    if virtual:
                        dst = ailment.Expr.VirtualVariable(idx, idx, arch.bits, category, oident=offset)
                    else:
                        dst = ailment.Expr.Register(idx, offset, arch.bits)
                    writes.append(ailment.Stmt.Assignment(idx, dst, ailment.Expr.Const(None, 1, arch.bits)))

                block = ailment.Block(func.addr, 4, statements=[*writes])
                graph = networkx.DiGraph()
                graph.add_node(block)
                if analysis == "VariableRecoveryFast":
                    with self.assertWarns(DeprecationWarning):
                        recovery = project.analyses.VariableRecoveryFast(
                            func, func_graph=graph, entry_node_addr=func.addr
                        )
                else:
                    recovery = project.analyses.VariableRecoverySSA(func, func_graph=graph, entry_node_addr=func.addr)
                manager = recovery.variable_manager[func.addr]
                variables = manager.find_variables_by_atom(block.addr, 0, writes[0].dst, block_idx=block.idx)
                self.assertEqual(len(variables), 1)
                variable, _ = next(iter(variables))
                assert isinstance(variable, SimRegisterVariable)
                self.assertEqual(variable.reg, arch.lr_offset)
                for idx in (1, 2):
                    self.assertFalse(
                        manager.find_variables_by_atom(block.addr, idx, writes[idx].dst, block_idx=block.idx)
                    )

    def test_link_register_byte_index(self):
        # setBit computes the byte index in lr. The low three bits of the original argument select the bit.
        binary = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        project, cfg = load_project_with_scoped_cfg(binary, 0x803E61D, window=0x32, expand_call_tree=False)
        dec = project.analyses.Decompiler(cfg.functions[0x803E61D], cfg=cfg.model)
        self.assertFalse(dec.errors)
        assert dec.codegen is not None and dec.codegen.text
        text = dec.codegen.text
        index = re.search(r"(\w+) = (\w+) >> 3;", text)
        assert index is not None, text
        self.assertNotEqual(index[1], index[2])
        self.assertIn(f"[{index[1]}]", text)
        self.assertIn(f"{index[2]} & 7", text)

    def _compare_memory_variable(self, variable, variable_info):
        if variable_info["location"] == "stack":
            if not isinstance(variable, SimStackVariable):
                return False

            # base
            if "base" in variable_info:
                base = variable_info["base"]
                if variable.base != base:
                    return False

            # offset
            if "offset" in variable_info:
                offset = variable_info["offset"]
                if variable.offset != offset:
                    return False

            # size
            if "size" in variable_info:
                size = variable_info["size"]
                if variable.size != size:
                    return False

            return True

        if isinstance(variable, SimStackVariable):
            # it is not a variable on the stack
            return False

        raise NotImplementedError

    def _compare_register_variable(self, variable, variable_info):  # pylint:disable=unused-argument
        if not isinstance(variable, SimRegisterVariable):
            return False

        if "reg" in variable_info:
            reg = variable_info["reg"]
            if variable.reg != reg:
                return False

        if "size" in variable_info:
            size = variable_info["size"]
            if variable.size != size:
                return False

        return True

    def _run_variable_recovery_analysis(self, func_name, groundtruth, is_fast):
        binary_path = os.path.join(test_location, "x86_64", "fauxware")
        project = angr.Project(binary_path, load_options={"auto_load_libs": False})
        cfg = project.analyses.CFG(normalize=True)
        func = cfg.kb.functions[func_name]

        # Create a temporary KnowledgeBase instance
        tmp_kb = angr.KnowledgeBase(project)

        if is_fast:
            l.debug("Running VariableRecoveryFast on function %r.", func)
            vr = project.analyses.VariableRecoveryFast(func, kb=tmp_kb)
        else:
            l.debug("Running VariableRecovery on function %r.", func)
            vr = project.analyses.VariableRecovery(func, kb=tmp_kb)

        variable_manager = vr.variable_manager[func.addr]

        for insn_addr, variables in groundtruth["variables_by_instruction"].items():
            for var_info in variables:
                var_sort = var_info["sort"]
                vars_and_offset = variable_manager.find_variables_by_insn(insn_addr, var_sort)

                # enumerate vars and find the variable that we want
                if var_sort == VariableType.MEMORY:
                    the_var = next(
                        (var for var, _ in vars_and_offset if self._compare_memory_variable(var, var_info)),
                        None,
                    )
                elif var_sort == VariableType.REGISTER:
                    the_var = next(
                        (var for var, _ in vars_and_offset if self._compare_register_variable(var, var_info)),
                        None,
                    )
                else:
                    l.error("Unsupported variable sort %s.", var_sort)
                    assert False

                assert the_var is not None, (
                    f"The variable {var_info} in groundtruth at instruction {insn_addr:#x} cannot be found in variable manager."
                )
                l.debug("Found variable %s at %#x.", the_var, insn_addr)

        for block_addr, variables in groundtruth["phi_variables_by_block"].items():
            phi_variables = variable_manager.get_phi_variables(block_addr)
            for var_info in variables:
                var_sort = var_info["sort"]

                # enumerate vars and find the variable that we want
                if var_sort == VariableType.MEMORY:
                    the_var = next(
                        (var for var in phi_variables if self._compare_memory_variable(var, var_info)),
                        None,
                    )
                elif var_sort == VariableType.REGISTER:
                    the_var = next(
                        (var for var in phi_variables if self._compare_register_variable(var, var_info)),
                        None,
                    )
                else:
                    l.error("Unsupported variable sort %s.", var_sort)
                    assert False

                assert the_var is not None, (
                    f"The phi variable {var_info} in groundtruth at block {block_addr:#x} cannot be found in variable manager."
                )
                l.debug("Found phi variable %s at %#x.", the_var, block_addr)

    def test_variable_recovery_fauxware_authenticate_true(self):
        self._run_variable_recovery_analysis(
            "authenticate",
            {
                "variables_by_instruction": {
                    0x40066C: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x18,
                            "size": 8,
                        },
                    ],
                    0x400670: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x20,
                            "size": 8,
                        },
                    ],
                    0x400674: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x8,
                            "size": 1,
                        },
                    ],
                    0x40067F: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x20,
                            "size": 8,
                        },
                    ],
                    0x400699: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x18,
                            "size": 8,
                        },
                    ],
                    0x4006AF: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x4,
                            "size": 4,
                        },
                    ],
                    0x4006B2: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x10,
                            "size": 1,
                        },
                    ],
                },
                "phi_variables_by_block": {
                    0x4006EB: [
                        {"sort": VariableType.REGISTER, "reg": 16, "size": 8},
                        {"sort": VariableType.REGISTER, "reg": 32, "size": 8},
                        {"sort": VariableType.REGISTER, "reg": 64, "size": 8},
                        {"sort": VariableType.REGISTER, "reg": 72, "size": 8},
                    ]
                },
            },
            True,
        )

    def test_variable_recovery_fauxware_authenticate_false(self):
        self._run_variable_recovery_analysis(
            "authenticate",
            {
                "variables_by_instruction": {
                    0x40066C: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x18,
                            "size": 8,
                        },
                    ],
                    0x400670: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x20,
                            "size": 8,
                        },
                    ],
                    0x400674: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x8,
                            "size": 1,
                        },
                    ],
                    0x40067F: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x20,
                            "size": 8,
                        },
                    ],
                    0x400699: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x18,
                            "size": 8,
                        },
                    ],
                    0x4006AF: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x4,
                            "size": 4,
                        },
                    ],
                    0x4006B2: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x10,
                            "size": 1,
                        },
                    ],
                },
                "phi_variables_by_block": {
                    0x4006EB: [
                        {"sort": VariableType.REGISTER, "reg": 16, "size": 8},
                        {"sort": VariableType.REGISTER, "reg": 32, "size": 8},
                        {"sort": VariableType.REGISTER, "reg": 64, "size": 8},
                        {"sort": VariableType.REGISTER, "reg": 72, "size": 8},
                    ]
                },
            },
            False,
        )

    def test_variable_recovery_fauxware_main_true(self):
        self._run_variable_recovery_analysis(
            "main",
            {
                "variables_by_instruction": {
                    0x400725: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x34,
                            "size": 4,
                        },
                    ],
                    0x400728: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x40,
                            "size": 8,
                        },
                    ],
                    0x40072C: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x8,
                            "size": 1,
                        },
                    ],
                    0x400730: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x18,
                            "size": 1,
                        },
                    ],
                    0x40073E: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x10,
                            "size": 1,
                        },
                    ],
                    0x400754: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x24,
                            "size": 1,
                        },
                    ],
                    0x400774: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x20,
                            "size": 1,
                        },
                    ],
                },
                "phi_variables_by_block": {},
            },
            True,
        )

    def test_variable_recovery_fauxware_main_false(self):
        self._run_variable_recovery_analysis(
            "main",
            {
                "variables_by_instruction": {
                    0x400725: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x34,
                            "size": 4,
                        },
                    ],
                    0x400728: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x40,
                            "size": 8,
                        },
                    ],
                    0x40072C: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x8,
                            "size": 1,
                        },
                    ],
                    0x400730: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x18,
                            "size": 1,
                        },
                    ],
                    0x40073E: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x10,
                            "size": 1,
                        },
                    ],
                    0x400754: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x24,
                            "size": 1,
                        },
                    ],
                    0x400774: [
                        {
                            "sort": VariableType.MEMORY,
                            "location": "stack",
                            "base": "bp",
                            "offset": -0x20,
                            "size": 1,
                        },
                    ],
                },
                "phi_variables_by_block": {},
            },
            False,
        )

    def test_format_string_type_hints_sscanf(self):
        """
        Test that VariableRecoveryFast extracts type hints from format strings.

        The read_six_numbers function in the CMU bomb binary calls:
            sscanf(buf, "%d %d %d %d %d %d", &a, &b, &c, &d, &e, &f)

        The format string tells us each variadic argument is an int*, so type constraints
        of the form Subtype(arg_typevar, Pointer64(Int32)) should be generated.
        """
        binary_path = os.path.join(test_location, "x86_64", "bomb")
        if not os.path.exists(binary_path):
            self.skipTest("bomb binary not found")

        project = angr.Project(binary_path, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True, data_references=True)

        func = cfg.kb.functions["read_six_numbers"]

        # Run the decompiler which invokes VariableRecoveryFast with AIL blocks internally
        dec = project.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None

        print_decompilation_result(dec)
        code = dec.codegen.text

        # The second parameter (a1) should be typed as a pointer (int* or unsigned int*)
        # rather than a plain integer or char*
        assert "int *" in code or "int*" in code, f"Expected a1 to be typed as an int pointer, but got:\n{code}"
        # It should NOT be char* - the format string should override that
        assert "char *a1" not in code and "char* a1" not in code, f"a1 should not be typed as char*, but got:\n{code}"


class TestPointerOffsetLabels(unittest.TestCase):
    """
    Constant displacements added to (or subtracted from) a pointer must be interpreted as signed. An unsigned
    0xffff_ffff_ffff_ffe8 ends up as a struct field at offset 2 ** 64 - 24, which yields a garbage type and makes the
    decompilation cache unserializable (the protobuf field is an int64).
    """

    WRAPPED_NEG_24 = 0xFFFF_FFFF_FFFF_FFE8

    def _ail_labels(self, op: BinaryOpKind, value: int, bits: int = 64):
        engine: Any = object.__new__(SimEngineVRAIL)
        engine.tv_manager = TypeVariableManager(0x400000)
        ptr_typevar = TypeVariable(name="ptr")
        engine._expr_pair = lambda arg0, arg1, non_pointer=False: (
            RichR(claripy.BVS("ptr", bits), typevar=ptr_typevar),
            RichR(claripy.BVV(value, bits)),
        )
        expr = ailment.Expr.BinaryOp(0, op, [ailment.Expr.Const(0, 0, bits), ailment.Expr.Const(1, value, bits)], False)

        result = engine._handle_binop_Add(expr) if op == BinaryOpKind.Add else engine._handle_binop_Sub(expr)
        assert isinstance(result.typevar, DerivedTypeVariable)
        assert result.typevar.type_var is ptr_typevar
        return result.typevar.labels

    def _vex_labels(self, op: str, value: int, bits: int = 64):
        engine: Any = object.__new__(SimEngineVRVEX)
        engine.tv_manager = TypeVariableManager(0x400000)
        engine.tyenv = None
        ptr_typevar = TypeVariable(name="ptr")
        engine._expr_pair = lambda arg0, arg1: (
            RichR(claripy.BVS("ptr", bits), typevar=ptr_typevar),
            RichR(claripy.BVV(value, bits)),
        )
        const = pyvex.expr.Const(pyvex.const.U64(value) if bits == 64 else pyvex.const.U32(value))
        expr = pyvex.expr.Binop(f"Iop_{op}{bits}", [const, const])

        result = engine._handle_binop_Add(expr) if op == "Add" else engine._handle_binop_Sub(expr)
        assert isinstance(result.typevar, DerivedTypeVariable)
        assert result.typevar.type_var is ptr_typevar
        return result.typevar.labels

    def test_ail_add_of_a_wrapped_negative_constant_becomes_subn(self):
        (label,) = self._ail_labels(BinaryOpKind.Add, self.WRAPPED_NEG_24)
        assert isinstance(label, SubN)
        assert label.n == 24

    def test_ail_sub_of_a_wrapped_negative_constant_becomes_addn(self):
        (label,) = self._ail_labels(BinaryOpKind.Sub, self.WRAPPED_NEG_24)
        assert isinstance(label, AddN)
        assert label.n == 24

    def test_ail_add_of_a_positive_constant_is_unchanged(self):
        (label,) = self._ail_labels(BinaryOpKind.Add, 24)
        assert isinstance(label, AddN)
        assert label.n == 24

    def test_ail_add_of_a_wrapped_negative_32bit_constant_becomes_subn(self):
        (label,) = self._ail_labels(BinaryOpKind.Add, 0xFFFF_FFF8, bits=32)
        assert isinstance(label, SubN)
        assert label.n == 8

    def test_vex_add_of_a_wrapped_negative_constant_becomes_subn(self):
        (label,) = self._vex_labels("Add", self.WRAPPED_NEG_24)
        assert isinstance(label, SubN)
        assert label.n == 24

    def test_vex_sub_of_a_wrapped_negative_constant_becomes_addn(self):
        (label,) = self._vex_labels("Sub", self.WRAPPED_NEG_24)
        assert isinstance(label, AddN)
        assert label.n == 24


class TestStackAddressesOnA16BitArchitecture(unittest.TestCase):
    """
    `stack_addr_from_offset` turns a frame offset into the key the analysis stores that slot
    under in its own `stack_region`. It carried arms for 32 and 64 bits only, so on a 16-bit
    architecture it raised `AngrRuntimeError` the first time a function touched its frame,
    and every function that did so was lost.
    """

    @staticmethod
    def _state_for(*path_parts: str):
        """A `VariableRecoveryStateBase` for the first function of a tracked binary.

        The architecture, function, project and owning analysis are the real ones; the
        analysis is a `VariableRecoveryFast` over that same function. `VariableRecoveryFast`
        builds a `VariableRecoveryFastState` and hands it several further keyword arguments,
        none of which reach `stack_addr_from_offset` -- it reads only `self.arch.bits`.
        """
        project = angr.Project(os.path.join(test_location, *path_parts), auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        func = min(cfg.functions.values(), key=lambda f: f.addr)
        analysis = project.analyses.VariableRecoveryFast(func)
        state = VariableRecoveryStateBase(
            func.addr,
            analysis,
            project.arch,
            func,
            project,
            tv_manager=TypeVariableManager(func.addr),
        )
        return state, project.arch

    def test_16bit_offsets_become_addresses_instead_of_raising(self):
        # hello.exe is a real-mode MS-DOS .EXE, so cle's MZ backend gives it a 16-bit p-code
        # architecture. On master this test raises AngrRuntimeError("Unsupported bits 16").
        state, arch = self._state_for("i386", "dos", "hello.exe")
        assert arch.bits == 16

        # 0x7F00 is the 16-bit stack base angr already uses, as
        # LiveDefinitions.INITIAL_SP_16BIT.
        assert state.stack_addr_from_offset(0) == 0x7F00
        assert state.stack_addr_from_offset(-2) == 0x7EFE
        assert state.stack_addr_from_offset(0x100) == 0x8000

        # Distinct offsets have to stay distinct, or two stack slots share one key.
        addresses = {state.stack_addr_from_offset(offset) for offset in range(-0x400, 0x400)}
        assert len(addresses) == 0x800


if __name__ == "__main__":
    l.setLevel(logging.DEBUG)
    logging.getLogger("angr.analyses.variable_recovery_fast").setLevel(logging.DEBUG)
    logging.getLogger("angr.analyses.variable_recovery").setLevel(logging.DEBUG)

    unittest.main()
