# pylint: disable=missing-class-docstring,no-self-use,arguments-differ
from __future__ import annotations

import unittest

import angr
from angr.calling_conventions import default_cc
from angr.sim_type import SimTypeChar, SimTypeFunction, SimTypeInt, SimTypePointer


class _VariadicIndexProc(angr.SimProcedure):
    def run(self, fmt):  # pylint: disable=unused-argument
        second = self.va_arg("int", index=1)
        first = self.va_arg("int", index=0)
        seq0 = self.va_arg("int")
        seq1 = self.va_arg("int")
        return (second << 16) | (first << 8) | (seq0 + seq1)


class TestIndexedVaArg(unittest.TestCase):
    def test_indexed_va_arg_across_register_and_stack_slots(self):
        class _SevenVarArgsProc(angr.SimProcedure):
            def run(self, fmt):  # pylint: disable=unused-argument
                v5 = self.va_arg("int", index=5)
                v0 = self.va_arg("int", index=0)
                v3 = self.va_arg("int", index=3)
                seq0 = self.va_arg("int")
                return (v5 << 16) | (v3 << 8) | (v0 + seq0)

        for arch in ("AMD64", "X86"):
            proj = angr.load_shellcode(b"\xc3", arch=arch, load_address=0x10000)
            proc_addr = 0x11000
            proj.hook(proc_addr, _SevenVarArgsProc())

            state = proj.factory.blank_state(addr=proc_addr)
            state.regs.sp = 0x30000

            cc_cls = default_cc(arch)
            assert cc_cls is not None
            cc = cc_cls(proj.arch)
            ptr_ty = SimTypePointer(SimTypeChar()).with_arch(proj.arch)
            int_ty = SimTypeInt().with_arch(proj.arch)
            proto = SimTypeFunction([ptr_ty] + [int_ty] * 6, int_ty).with_arch(proj.arch)
            cc.setup_callsite(state, 0x10000, [0x20000, 1, 2, 3, 4, 5, 6], proto)

            succ = proj.factory.successors(state).flat_successors[0]
            ret_val = succ.solver.eval(succ.regs.eax if arch == "X86" else succ.regs.rax)
            self.assertEqual(ret_val, (6 << 16) | (4 << 8) | 2)

    def test_indexed_va_arg_preserves_sequential_cursor_and_fallback_session(self):
        proj = angr.load_shellcode(b"\xc3", arch="AMD64", load_address=0x10000)
        proc_addr = 0x11000
        proj.hook(proc_addr, _VariadicIndexProc())

        state = proj.factory.blank_state(addr=proc_addr)
        state.regs.sp = 0x30000
        cc_cls = default_cc("AMD64")
        assert cc_cls is not None
        cc = cc_cls(proj.arch)
        ptr_ty = SimTypePointer(SimTypeChar()).with_arch(proj.arch)
        int_ty = SimTypeInt().with_arch(proj.arch)
        proto = SimTypeFunction([ptr_ty, int_ty, int_ty], int_ty).with_arch(proj.arch)
        cc.setup_callsite(state, 0x10000, [0x20000, 0x11, 0x22], proto)

        succ = proj.factory.successors(state).flat_successors[0]
        self.assertEqual(succ.solver.eval(succ.regs.rax), (0x22 << 16) | (0x11 << 8) | 0x33)

        # Direct invocation when _va_arg_base_session is None falls back to cloning self.arg_session
        manual = _VariadicIndexProc(project=proj)
        manual.arch = proj.arch
        manual.cc = cc
        manual.state = state
        manual.use_state_arguments = True
        sess = cc.arg_session(ptr_ty)
        cc.next_arg(sess, ptr_ty)
        manual.arg_session = sess
        self.assertEqual(state.solver.eval(manual.va_arg("int", index=1)), 0x22)
