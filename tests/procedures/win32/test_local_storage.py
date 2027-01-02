#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.procedures.win32"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import claripy
from angr.procedures.win32.local_storage import FlsAlloc, FlsFree, FlsGetValue, FlsSetValue
from angr.state_plugins.globals import SimStateGlobals


class TestLocalStorage(unittest.TestCase):
    @staticmethod
    def _state():
        project = angr.load_shellcode(b"\x90", arch="amd64")
        return project, project.factory.blank_state()

    @staticmethod
    def _alloc(state, callback):
        proc = FlsAlloc(prototype="unsigned int FlsAlloc(void *callback)")
        return state.solver.eval(proc.execute(state, arguments=[callback]).ret_expr)

    def test_fls_alloc_accepts_callback(self):
        _, state = self._state()
        callback = claripy.BVV(0x401000, 64)

        index = self._alloc(state, callback)
        self.assertEqual(index, 1)
        self.assertEqual(state.solver.eval(state.globals["win32_fls_callbacks"][index]), 0x401000)

        set_proc = FlsSetValue(prototype="int FlsSetValue(unsigned int index, void *value)")
        set_ret = set_proc.execute(state, arguments=[claripy.BVV(index, 64), claripy.BVV(0x1234, 64)])
        self.assertEqual(state.solver.eval(set_ret.ret_expr), 1)

        get_proc = FlsGetValue(prototype="void *FlsGetValue(unsigned int index)")
        value = get_proc.execute(state, arguments=[claripy.BVV(index, 64)]).ret_expr
        self.assertEqual(state.solver.eval(value), 0x1234)

    def test_fls_free_without_callback(self):
        _, state = self._state()
        index = self._alloc(state, claripy.BVV(0, 64))

        set_proc = FlsSetValue(prototype="int FlsSetValue(unsigned int index, void *value)")
        set_proc.execute(state, arguments=[claripy.BVV(index, 64), claripy.BVV(0x1234, 64)])

        free_proc = FlsFree(prototype="int FlsFree(unsigned int index)")
        free_ret = free_proc.execute(state, arguments=[claripy.BVV(index, 64)])
        self.assertEqual(state.solver.eval(free_ret.ret_expr), 1)

        get_proc = FlsGetValue(prototype="void *FlsGetValue(unsigned int index)")
        value = get_proc.execute(state, arguments=[claripy.BVV(index, 64)]).ret_expr
        self.assertEqual(state.solver.eval(value), 0)

    def test_fls_free_invokes_callback(self):
        project = angr.load_shellcode(b"\x90", arch="amd64")
        callback_calls = []
        done_states = []

        class Callback(angr.SimProcedure):
            def run(self, value):
                callback_calls.append(self.state.solver.eval(value))
                return 0

        class Done(angr.SimProcedure):
            def run(self):
                globals_ = self.state.globals
                assert isinstance(globals_, SimStateGlobals)
                done_states.append(
                    {
                        "return_value": self.state.solver.eval(self.state.regs.rax),
                        "fls": {k: self.state.solver.eval(v) for k, v in (globals_.get("win32_fls") or {}).items()},
                        "callbacks": {
                            k: self.state.solver.eval(v) for k, v in (globals_.get("win32_fls_callbacks") or {}).items()
                        },
                    }
                )
                self.exit(0)

        project.hook(0x5000, Callback(prototype="void callback(void *value)"))
        project.hook(0x4000, FlsFree(prototype="int FlsFree(unsigned int index)"))
        project.hook(0x6000, Done(prototype="void done()"))

        state = project.factory.call_state(
            0x4000,
            claripy.BVV(1, 64),
            ret_addr=0x6000,
            prototype="int FlsFree(unsigned int index)",
        )
        state.globals["win32_fls"] = {1: claripy.BVV(0x1234, 64)}
        state.globals["win32_fls_callbacks"] = {1: claripy.BVV(0x5000, 64)}

        simgr = project.factory.simgr(state)
        simgr.run()

        self.assertEqual(callback_calls, [0x1234])
        self.assertEqual(done_states, [{"return_value": 1, "fls": {1: 0}, "callbacks": {}}])

    def test_fls_free_skips_callback_for_null_value(self):
        _, state = self._state()
        state.globals["win32_fls"] = {1: claripy.BVV(0, 64)}
        state.globals["win32_fls_callbacks"] = {1: claripy.BVV(0x5000, 64)}

        free_proc = FlsFree(prototype="int FlsFree(unsigned int index)")
        free_ret = free_proc.execute(state, arguments=[claripy.BVV(1, 64)])
        self.assertEqual(state.solver.eval(free_ret.ret_expr), 1)
        self.assertNotIn(1, state.globals["win32_fls_callbacks"])

    def test_fls_free_rejects_symbolic_callback_without_mutating_state(self):
        _, state = self._state()
        callback = claripy.BVS("callback", 64)
        state.globals["win32_fls"] = {1: claripy.BVV(0x1234, 64)}
        state.globals["win32_fls_callbacks"] = {1: callback}

        free_proc = FlsFree(prototype="int FlsFree(unsigned int index)")
        with self.assertRaises(angr.errors.SimValueError):
            free_proc.execute(state, arguments=[claripy.BVV(1, 64)])

        self.assertEqual(state.solver.eval(state.globals["win32_fls"][1]), 0x1234)
        self.assertIs(state.globals["win32_fls_callbacks"][1], callback)


if __name__ == "__main__":
    unittest.main()
