#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import ast
import inspect
import unittest

import angr
from angr import claripy
from angr import sim_options as o
from angr.analyses.vm_deobfuscation import vm_deobfuscation
from angr.engines.vm_deobfuscation import PushanUberEngine
from angr.engines.vm_deobfuscation.context import vm_context
from angr.engines.vm_deobfuscation.state_options import (
    VM_DEOBFUSCATION_STATE_OPTIONS,
    VM_EXECUTION_STATE_OPTIONS,
    VM_RUN_STATE_OPTIONS,
    set_state_mode,
    vm_deobfuscation_state_options,
)
from angr.errors import SimError

# setb al; ret
SETB = b"\x0f\x92\xc0\xc3"


def _project(code=b"\x90\xc3", engine=None):
    proj = angr.load_shellcode(code, "amd64", load_address=0x1000, engine=engine, selfmodifying_code=True)
    # the state options alone select the behaviours
    vm_context(proj).active = True
    return proj


class TestDropFalseConstraints(unittest.TestCase):
    def _satisfiable(self, add_options=None):
        state = _project().factory.blank_state(addr=0x1000, add_options=add_options)
        state.add_constraints(claripy.false())
        return state.satisfiable()

    def test_default(self):
        assert not self._satisfiable()

    def test_option(self):
        assert self._satisfiable({o.DROP_FALSE_CONSTRAINTS})


class TestSymbolizeFlagsOnSymbolicCcOp(unittest.TestCase):
    def _al_after_setb(self, add_options=None, block_id=True):
        state = _project(SETB).factory.blank_state(addr=0x1000, add_options=add_options)
        state.regs.cc_op = claripy.BVS("cc_op", 64)
        if block_id:
            state.globals["cur_block_id"] = 0x1000
        (succ,) = state.project.factory.successors(state, num_inst=1).flat_successors
        return succ.regs.al

    def test_default(self):
        with self.assertRaises(SimError):
            self._al_after_setb()

    def test_option(self):
        al = self._al_after_setb({o.SYMBOLIZE_FLAGS_ON_SYMBOLIC_CC_OP})
        assert any(v.startswith("symbolized_flag_4096") for v in al.variables)

    def test_option_needs_block_id(self):
        with self.assertRaises(SimError):
            self._al_after_setb({o.SYMBOLIZE_FLAGS_ON_SYMBOLIC_CC_OP}, block_id=False)


class TestVMDeobfuscationStateOptions(unittest.TestCase):
    def test_option_sets(self):
        assert VM_RUN_STATE_OPTIONS < VM_EXECUTION_STATE_OPTIONS < VM_DEOBFUSCATION_STATE_OPTIONS
        assert o.REPLACEMENT_SOLVER_IGNORE_ANNOTATIONS in VM_DEOBFUSCATION_STATE_OPTIONS
        # no state mode has these options
        for options in o.modes.values():
            assert not options & (VM_DEOBFUSCATION_STATE_OPTIONS | {o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS})

    def test_project_options(self):
        proj = _project()
        assert vm_deobfuscation_state_options(proj) == VM_DEOBFUSCATION_STATE_OPTIONS
        vm_context(proj).options.vm_deob_clobber_volatile = True
        assert vm_deobfuscation_state_options(proj) == VM_DEOBFUSCATION_STATE_OPTIONS | {
            o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS
        }

    def test_prepare_state(self):
        proj = _project()
        vm_context(proj).options.vm_deob_clobber_volatile = True
        state = proj.factory.blank_state(addr=0x1000)
        assert not any(option in state.options for option in vm_deobfuscation_state_options(proj))
        added = vm_deobfuscation.prepare_state_for_vm_deobfuscation(state)
        assert set(added) == VM_RUN_STATE_OPTIONS
        assert all(option in state.options for option in vm_deobfuscation_state_options(proj))
        # copies, successors and merged states inherit the options
        child = state.copy()
        (succ,) = proj.factory.successors(state, num_inst=1).flat_successors
        merged, _, _ = state.copy().merge(child)
        for s in (child, succ, merged):
            assert all(option in s.options for option in VM_DEOBFUSCATION_STATE_OPTIONS)

    def test_every_created_state_gets_the_options(self):
        tree = ast.parse(inspect.getsource(vm_deobfuscation))
        option_sets = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Attribute) and node.func.attr == "blank_state":
                keywords = {kw.arg: kw.value for kw in node.keywords}
                assert "add_options" in keywords, f"line {node.lineno}"
                option_sets.append(keywords["add_options"])
            option_sets.extend(kw.value for kw in node.keywords if kw.arg == "state_add_options")
        # four `blank_state` calls and two `state_add_options` arguments
        assert len(option_sets) == 6
        for option_set in option_sets:
            assert "vm_deobfuscation_state_options(proj)" in ast.unparse(option_set), f"line {option_set.lineno}"

    def test_set_state_mode(self):
        state = _project().factory.blank_state(
            add_options=VM_DEOBFUSCATION_STATE_OPTIONS | {o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS, o.DO_CCALLS}
        )
        set_state_mode(state, "fastpath")
        assert state.mode == "fastpath"
        assert all(option in state.options for option in VM_EXECUTION_STATE_OPTIONS)
        assert o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS in state.options
        assert o.DO_CCALLS not in state.options

        state = _project().factory.blank_state()
        set_state_mode(state, "fastpath")
        assert not any(option in state.options for option in VM_EXECUTION_STATE_OPTIONS)


class TestVMEngineStateOptions(unittest.TestCase):
    def _options_after_step(self, running: bool):
        proj = _project(engine=PushanUberEngine)
        vm_context(proj).active = running
        state = proj.factory.blank_state(addr=0x1000)
        (succ,) = proj.factory.successors(state, num_inst=1).flat_successors
        return {option for option in VM_EXECUTION_STATE_OPTIONS if option in succ.options}

    def test_states_executed_during_the_analysis(self):
        assert self._options_after_step(True) == VM_EXECUTION_STATE_OPTIONS

    def test_states_executed_outside_the_analysis(self):
        assert self._options_after_step(False) == {o.SYMBOLIZE_FLAGS_ON_SYMBOLIC_CC_OP}


if __name__ == "__main__":
    unittest.main()
