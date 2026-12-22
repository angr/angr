# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

import unittest

import angr
from angr import claripy
from angr import options as so
from angr.state_plugins import unicorn_engine


@unittest.skipUnless(unicorn_engine.unicornlib.available, "unicorn is not available")
class TestUnicornSymregMemread(unittest.TestCase):
    """Regression tests for native Unicorn hook_mem_read / taint synchronization."""

    @staticmethod
    def _make_amd64_state(code: bytes):
        proj = angr.load_shellcode(code, arch="amd64", load_address=0x400000)
        opts = so.unicorn | {
            so.UNICORN_SYM_REGS_SUPPORT,
            so.ZERO_FILL_UNCONSTRAINED_MEMORY,
            so.ZERO_FILL_UNCONSTRAINED_REGISTERS,
        }
        state = proj.factory.blank_state(addr=0x400000, add_options=opts)
        state.memory.map_region(0x800000, 0x2000, 3)
        state.memory.store(0x800000, b"\x11" * 8 + b"\x22" * 8)
        state.memory.map_region(0x700000, 0x1000, 3)
        state.memory.store(0x700000, bytes(0x100))
        state.regs.rcx = 0x800000
        state.regs.rdx = 0x801000
        state.regs.rsp = 0x700000
        state.unicorn.cooldown_nonunicorn_blocks = 0
        state.unicorn.countdown_nonunicorn_blocks = 0
        return proj, state

    def test_dead_register_load_with_symbolic_reg(self):
        # jmp b1; b1: add r8, 1; mov rax, [rcx]; mov rax, 1; jmp b2; b2: nop; nop
        code = bytes.fromhex("eb00 4983c001 488b01 48c7c001000000 eb00 9090")
        _, state = self._make_amd64_state(code)
        sym_r8 = claripy.BVS("sym_r8", 64)
        state.regs.r8 = sym_r8
        state.unicorn.max_steps = 2

        succ = state.step()
        assert succ.description.startswith("Unicorn")
        (out,) = succ.successors
        assert out.solver.eval_one(out.regs.rax) == 1
        assert out.regs.r8.symbolic
        assert out.solver.eval_one(out.regs.r8, extra_constraints=[sym_r8 == 41]) == 42

    def test_dead_load_before_live_load_preserves_exact_memory_dep(self):
        # jmp b1; b1: mov eax, [rcx]; mov rax, 1; mov rbx, [rcx + 8]; add rbx, r8; jmp b2; b2: nop; nop
        code = bytes.fromhex("eb00 8b01 48c7c001000000 488b5908 4c01c3 eb00 9090")
        _, state = self._make_amd64_state(code)
        sym_r8 = claripy.BVS("sym_r8", 64)
        state.regs.r8 = sym_r8
        state.unicorn.max_steps = 2

        succ = state.step()
        assert succ.description.startswith("Unicorn")
        (out,) = succ.successors
        assert out.solver.eval_one(out.regs.rax) == 1
        assert out.regs.rbx.symbolic
        assert out.solver.eval_one(out.regs.rbx, extra_constraints=[sym_r8 == 0]) == 0x2222222222222222

    def test_dead_flag_cmp_load_with_symbolic_reg(self):
        # jmp b1; b1: add r8, 1; cmp dword ptr [rcx], 0; add rsp, 8; jmp b2; b2: nop; nop
        code = bytes.fromhex("eb00 4983c001 833900 4883c408 eb00 9090")
        _, state = self._make_amd64_state(code)
        sym_r8 = claripy.BVS("sym_r8", 64)
        state.regs.r8 = sym_r8
        state.unicorn.max_steps = 2

        succ = state.step()
        assert succ.description.startswith("Unicorn")
        (out,) = succ.successors
        assert out.solver.eval_one(out.regs.rsp) == 0x700008
        assert out.solver.eval_one(out.regs.r8, extra_constraints=[sym_r8 == 9]) == 10

    def test_midrun_symbolic_mem_to_reg_followed_by_and_zero_mem(self):
        # jmp b1; b1: mov r8, [rdx]; jmp b2; b2: and qword ptr [rcx], 0; and qword ptr [rdx], 0; jmp b3; b3: nop; nop
        code = bytes.fromhex("eb00 4c8b02 eb00 48832100 48832200 eb00 9090")
        _, state = self._make_amd64_state(code)
        mid_sym = claripy.BVS("mid_sym", 64)
        state.memory.store(0x801000, mid_sym, endness="Iend_LE")
        state.unicorn.max_steps = 3

        succ = state.step()
        assert succ.description.startswith("Unicorn")
        (out,) = succ.successors
        assert (out.regs.r8 == mid_sym).is_true()
        rcx_mem = out.memory.load(0x800000, 8)
        rdx_mem = out.memory.load(0x801000, 8)
        assert not rcx_mem.symbolic
        assert not rdx_mem.symbolic
        assert out.solver.eval_one(rcx_mem) == 0
        assert out.solver.eval_one(rdx_mem) == 0

    def test_unsupported_cas_with_midrun_symbolic_mem(self):
        # Subcase A: lock cmpxchg [rdx], rdi directly on symbolic [rdx] with empty initial symbolic_registers
        code_a = bytes.fromhex("eb00 31c0 f0480fb13a ebfe")
        _, state_a = self._make_amd64_state(code_a)
        mid_sym_a = claripy.BVS("mid_sym_a", 64)
        state_a.memory.store(0x801000, mid_sym_a, endness="Iend_LE")
        state_a.regs.rdi = 0x42
        state_a.unicorn.max_steps = 4

        succ_a1 = state_a.step()
        assert "STOP_UNSUPPORTED_STMT_CAS" in succ_a1.description
        (mid_a,) = succ_a1.successors
        assert mid_a.addr == 0x400002
        succ_a2 = mid_a.step()
        (out_a,) = succ_a2.successors
        assert out_a.memory.load(0x801000, 8).symbolic

        # Subcase B: concrete lock cmpxchg [rcx], rdi followed by symbolic load mov r8, [rdx] in same block
        code_b = bytes.fromhex("eb00 31c0 f0480fb139 4c8b02 ebfe")
        _, state_b = self._make_amd64_state(code_b)
        mid_sym_b = claripy.BVS("mid_sym_b", 64)
        state_b.memory.store(0x800000, claripy.BVV(0, 64))
        state_b.memory.store(0x801000, mid_sym_b, endness="Iend_LE")
        state_b.regs.rdi = 0x42
        state_b.unicorn.max_steps = 4

        succ_b1 = state_b.step()
        assert "STOP_UNSUPPORTED_STMT_CAS" in succ_b1.description
        (mid_b,) = succ_b1.successors
        assert mid_b.addr == 0x400002
        # The concrete CAS store to [0x800000] must have been rolled back on stop
        assert mid_b.solver.eval_one(mid_b.memory.load(0x800000, 8)) == 0
        succ_b2 = mid_b.step()
        (out_b,) = succ_b2.successors
        assert out_b.solver.eval_one(out_b.memory.load(0x800000, 8, endness="Iend_LE")) == 0x42
        assert (out_b.regs.r8 == mid_sym_b).is_true()

    def test_self_modifying_store_in_active_block_with_symbolic_reg(self):
        # jmp b1; b1: add r8, 1; mov byte ptr [rip + 0], 0x90; mov rax, [rcx]; jmp $
        code = bytes.fromhex("eb00 4983c001 c6050000000090 488b01 ebfe")
        _, state = self._make_amd64_state(code)
        sym_r8 = claripy.BVS("sym_r8", 64)
        state.regs.r8 = sym_r8
        state.unicorn.max_steps = 4

        succ1 = state.step()
        assert "STOP_VEX_LIFT_FAILED" in succ1.description
        (mid,) = succ1.successors
        assert mid.addr == 0x400002
        # Direct-mapped byte at 0x40000d must be rolled back to REX.W (0x48)
        assert mid.solver.eval_one(mid.memory.load(0x40000D, 1)) == 0x48

        succ2 = mid.step()
        (out,) = succ2.successors
        assert out.solver.eval_one(out.regs.r8, extra_constraints=[sym_r8 == 100]) == 101

    def test_concrete_loop_with_symbolic_reg_stays_in_unicorn(self):
        # xor eax, eax; loop: inc eax; cmp eax, 500; jb loop; nop; nop
        code = bytes.fromhex("31c0 ffc0 3df4010000 72f7 9090")
        _, state = self._make_amd64_state(code)
        sym_r8 = claripy.BVS("sym_r8", 64)
        state.regs.r8 = sym_r8
        state.unicorn.max_steps = 501

        succ = state.step()
        assert succ.description.startswith("Unicorn")
        (out,) = succ.successors
        assert out.solver.eval_one(out.regs.rax) == 500
        assert out.regs.r8 is sym_r8

    def test_arm_thumb_symbolic_loadg_and_arm32_dead_load(self):
        # ARM Thumb: b next (ff e7 -> PC+4-2 = 0x400002); next: ldr r0, [r1] (08 68); b . (fe e7)
        thumb_code = bytes.fromhex("ffe7 0868 fee7")
        proj_t = angr.load_shellcode(thumb_code, arch="armel", load_address=0x400000, thumb=True)
        opts = so.unicorn | {
            so.UNICORN_SYM_REGS_SUPPORT,
            so.ZERO_FILL_UNCONSTRAINED_MEMORY,
            so.ZERO_FILL_UNCONSTRAINED_REGISTERS,
        }
        state_t = proj_t.factory.blank_state(addr=0x400001, add_options=opts)
        state_t.memory.map_region(0x800000, 0x1000, 3)
        sym_arm = claripy.BVS("sym_arm", 32)
        state_t.memory.store(0x800000, sym_arm, endness="Iend_LE")
        state_t.regs.r1 = 0x800000
        state_t.unicorn.max_steps = 3

        succ_t1 = state_t.step()
        assert "STOP_UNSUPPORTED_STMT_LOADG" in succ_t1.description
        (mid_t,) = succ_t1.successors
        succ_t2 = mid_t.step()
        (out_t,) = succ_t2.successors
        assert (out_t.regs.r0 == sym_arm).is_true()

        # ARM32: b next; next: ldr r0, [r1]; mov r0, #1; b done; done: mov r0, r0
        arm_code = bytes.fromhex("ffffffea 000091e5 0100a0e3 ffffffea 0000a0e1")
        proj_a = angr.load_shellcode(arm_code, arch="armel", load_address=0x400000)
        state_a = proj_a.factory.blank_state(addr=0x400000, add_options=opts)
        state_a.memory.map_region(0x800000, 0x1000, 3)
        state_a.memory.store(0x800000, b"\x55" * 4)
        state_a.regs.r1 = 0x800000
        sym_r3 = claripy.BVS("sym_r3", 32)
        state_a.regs.r3 = sym_r3
        state_a.unicorn.max_steps = 2

        succ_a = state_a.step()
        assert succ_a.description.startswith("Unicorn")
        (out_a,) = succ_a.successors
        assert out_a.solver.eval_one(out_a.regs.r0) == 1
        assert (out_a.regs.r3 == sym_r3).is_true()


if __name__ == "__main__":
    unittest.main()
