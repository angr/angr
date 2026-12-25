#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

import logging
import unittest

import pyvex

import angr.engines.vex.claripy.ccall as s_ccall
from angr import SimState, claripy, load_shellcode
from angr.engines import HeavyVEXMixin
from tests.common import minimal_project

l = logging.getLogger(__name__)


class TestVex(unittest.TestCase):
    def test_ccall(self):
        p = load_shellcode(b"\xc3", arch="AMD64")
        s = SimState(project=p)

        l.debug("Testing amd64_actions_ADD")
        l.debug("(8-bit) 1 + 1...")
        arg_l = claripy.BVV(1, 8)
        arg_r = claripy.BVV(1, 8)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ADD(s, 8, arg_l, arg_r, 0, platform="AMD64")
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("(32-bit) (-1) + (-2)...")
        arg_l = claripy.BVV(-1, 32)
        arg_r = claripy.BVV(-1, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ADD(s, 32, arg_l, arg_r, 0, platform="AMD64")
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 1)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 1)
        assert s.solver.is_true(of == 0)

        l.debug("Testing pc_actions_SUB")
        l.debug(
            "(8-bit) 1 - 1...",
        )
        arg_l = claripy.BVV(1, 8)
        arg_r = claripy.BVV(1, 8)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_SUB(s, 8, arg_l, arg_r, 0, platform="AMD64")
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(pf == 1)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 1)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("(32-bit) (-1) - (-2)...")
        arg_l = claripy.BVV(-1, 32)
        arg_r = claripy.BVV(-2, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_SUB(s, 32, arg_l, arg_r, 0, platform="AMD64")
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("Testing pc_actions_ROL")
        l.debug("(8-bit) ROL 1 1...")
        result = claripy.BVV(2, 8)  # the result of rol(1, 1)
        oldflags = claripy.BVV(0, 8)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ROL(s, 8, result, None, oldflags, platform="AMD64")
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("(32-bit) ROL (-1) (-2)... (shift out of range)")
        result = claripy.BVV(-1, 32)  # the result of rol(-1, 0xfe)
        oldflags = claripy.BVV(0, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ROL(s, 32, result, None, oldflags, platform="AMD64")
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("Testing pc_actions_ROR")
        l.debug("(32-bit) ROR 2 1...")
        result = claripy.BVV(1, 32)  # the result of ror(2, 1)
        oldflags = claripy.BVV(0, 8)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ROR(s, 32, result, None, oldflags, platform="AMD64")
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("Testing pc_actions_ROR")
        l.debug("(32-bit) ROR 1 1...")
        result = claripy.BVV(0x80000000, 32)  # the result of ror(1, 1)
        oldflags = claripy.BVV(0, 8)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ROR(s, 32, result, None, oldflags, platform="AMD64")
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 1)

        l.debug("Testing amd64g_calculate_RCR")
        l.debug("(64-bit) RCR E6 3E...")
        arg = claripy.BVV(0xE6, 8)
        rot_amt = claripy.BVV(0x3E, 8)
        eflags = claripy.BVV(1, 8)
        sz = claripy.BVV(1, 8)
        res = s_ccall.amd64g_calculate_RCR(s, arg, rot_amt, eflags, sz)
        assert s.solver.is_true(res == claripy.BVV(0xBC, 8))

        l.debug("Testing pc_actions_ROR")
        l.debug("(32-bit) ROR -1 1...")
        result = claripy.BVV(-1, 32)  # the result of ror(0xffffffff, 1)
        oldflags = claripy.BVV(0, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ROR(s, 32, result, None, oldflags, platform="AMD64")
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("(32-bit) ROR (-1) (-2)... (shift out of range)")
        result = claripy.BVV(-1, 32)  # the result of ror(0xffffffff, 0xfe)
        oldflags = claripy.BVV(0, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ROR(s, 32, result, None, oldflags, platform="AMD64")
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(pf == 0)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 0)

        l.debug("Testing pc_actions_SHR")
        l.debug("(64-bit) SHR 0xffffffffffffffff 1")
        result = claripy.BVV(0x7FFFFFFFFFFFFFFF, 64)
        subshifted_result = claripy.BVV(0xFFFFFFFFFFFFFFFF, 64)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_SHR(s, 64, result, subshifted_result, None, platform="AMD64")
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(pf == 1)
        assert s.solver.is_true(af == 0)
        assert s.solver.is_true(zf == 0)
        assert s.solver.is_true(sf == 0)
        assert s.solver.is_true(of == 1)

        l.debug("Testing amd64_actions_ADCX")

        l.debug("(ADCX, 32-bit) 0xffffffff + 1...")
        arg_l = claripy.BVV(0xFFFFFFFF, 32)
        arg_r = claripy.BVV(1, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ADCX(
            s, 32, arg_l, arg_r, claripy.BVV(0, 32), True, platform="AMD64"
        )
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(of == 0)

        l.debug("(ADOX, 32-bit) 0xffffffff + 1...")
        arg_l = claripy.BVV(0xFFFFFFFF, 32)
        arg_r = claripy.BVV(1, 32)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ADCX(
            s, 32, arg_l, arg_r, claripy.BVV(0, 32), False, platform="AMD64"
        )
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(of == 1)

        l.debug("(ADCX, 64-bit) 0xffffffffffffffff + 1...")
        arg_l = claripy.BVV(0xFFFFFFFFFFFFFFFF, 64)
        arg_r = claripy.BVV(1, 64)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ADCX(
            s, 64, arg_l, arg_r, claripy.BVV(0, 64), True, platform="AMD64"
        )
        assert s.solver.is_true(cf == 1)
        assert s.solver.is_true(of == 0)

        l.debug("(ADOX, 64-bit) 0xffffffffffffffff + 1...")
        arg_l = claripy.BVV(0xFFFFFFFFFFFFFFFF, 64)
        arg_r = claripy.BVV(1, 64)
        cf, pf, af, zf, sf, of = s_ccall.pc_actions_ADCX(
            s, 64, arg_l, arg_r, claripy.BVV(0, 64), False, platform="AMD64"
        )
        assert s.solver.is_true(cf == 0)
        assert s.solver.is_true(of == 1)

    def test_aarch64_ccall_symbolic_op(self):
        # GitHub issue #5460

        # CCMP            W9, W8, #4, NE
        proj = load_shellcode(b"\x24\x11\x48\x7a", arch="arm64")
        state = proj.factory.blank_state()
        state.regs.w8 = 0xE0
        successors = state.step()
        assert len(successors.flat_successors) == 1  # we are good as long as it does not raise any exceptions

    def test_aarch64_ccall_ite_cc_op_or_constant(self):
        # CCMP/CCMN hands arm64g_calculate_condition (cond << 4) | cc_op. After a conditional flag-setting
        # instruction cc_op is an ITE over constants, and op_concretize must keep every value it can take. If it
        # only returns the constant, cc_op silently becomes COPY and the SUB flags are read as raw NZCV bits.
        x = claripy.BVS("x", 32)
        y = claripy.BVS("y", 32)
        op_copy = s_ccall.ARM64G_CC_OP_COPY
        op_add32 = s_ccall.ARM64G_CC_OP_ADD32
        op_sub32 = s_ccall.ARM64G_CC_OP_SUB32
        cond_ne = s_ccall.ARM64CondNE << 4

        def bvv(v):
            return claripy.BVV(v, 64)

        for cc_op, expected in [
            (claripy.If(x != 0x1000, bvv(op_sub32), bvv(op_copy)), {op_copy, op_sub32}),
            # excavate_ite only hoists the outer ITE out of the Or, leaving `If(y == 2, ...) | cond_ne` in a branch
            (
                claripy.If(x == 1, bvv(op_add32), claripy.If(y == 2, bvv(op_sub32), bvv(op_copy))),
                {op_copy, op_add32, op_sub32},
            ),
        ]:
            for op in (cc_op | bvv(cond_ne), bvv(cond_ne) | cc_op):
                with self.assertRaises(s_ccall.CCallMultivaluedException) as cm:
                    s_ccall.op_concretize(op)
                cases, to_replace = cm.exception.args
                assert to_replace is op
                assert {v.concrete_value for _, v in cases} == {cond_ne | v for v in expected}
                # each case must agree with the original cond_n_op under its own condition
                solver = claripy.Solver()
                for cond, v in cases:
                    assert not solver.satisfiable(extra_constraints=(cond, op != v))

        # an ITE that is not constant in every case is left to the symbolic-op fallback (GitHub issue #5460)
        z = claripy.BVS("z", 64)
        cc_op = claripy.If(x == 1, bvv(op_add32), claripy.If(y == 2, z, bvv(op_copy)))
        for op in (cc_op | bvv(cond_ne), bvv(cond_ne) | cc_op):
            assert s_ccall.op_concretize(op) == cond_ne

    def test_aarch64_32bit_ccalls(self):
        # GitHub issue #1238
        s = SimState(project=minimal_project("AArch64"))

        x = claripy.BVS("x", 32)
        # A normal operation
        flag_z = s_ccall.arm64g_calculate_flag_z(s, s_ccall.ARM64G_CC_OP_ADD32, x, claripy.BVV(1, 32), 0)
        assert s.satisfiable(extra_constraints=(flag_z == 0,))
        assert s.satisfiable(extra_constraints=(flag_z == 1,))
        # What VEX does
        flag_z = s_ccall.arm64g_calculate_flag_z(
            s, s_ccall.ARM64G_CC_OP_ADD32, x.zero_extend(32), claripy.BVV(1, 64), 0
        )
        assert s.satisfiable(extra_constraints=(flag_z == 0,))
        assert s.satisfiable(extra_constraints=(flag_z == 1,))

    def test_riscv_fclass_ccalls(self):
        cases = {
            32: (
                0xFF800000,
                0xBF800000,
                0x80000001,
                0x80000000,
                0x00000000,
                0x00000001,
                0x3F800000,
                0x7F800000,
                0x7F800001,
                0x7FC00000,
            ),
            64: (
                0xFFF0000000000000,
                0xBFF0000000000000,
                0x8000000000000001,
                0x8000000000000000,
                0x0000000000000000,
                0x0000000000000001,
                0x3FF0000000000000,
                0x7FF0000000000000,
                0x7FF0000000000001,
                0x7FF8000000000000,
            ),
        }
        solver = claripy.Solver()
        for width, values in cases.items():
            handler = s_ccall.riscv64g_calculate_fclass_s if width == 32 else s_ccall.riscv64g_calculate_fclass_d
            for result_bit, value in enumerate(values):
                result = handler(None, claripy.BVV(value, width))
                assert solver.eval(result, 1)[0] == 1 << result_bit

        for width, values in cases.items():
            handler = s_ccall.riscv64g_calculate_fclass_s if width == 32 else s_ccall.riscv64g_calculate_fclass_d
            value = claripy.BVS(f"riscv_fclass_value_{width}", width)
            result = handler(None, value.raw_to_fp())
            assert len(result) == 64
            for result_bit, concrete in enumerate(values):
                assert solver.satisfiable(extra_constraints=(value == concrete,))
                assert not solver.satisfiable(extra_constraints=(value == concrete, result != 1 << result_bit))

    def test_riscv_fclass_symbolic_partition(self):
        # Independently express IEEE-754 classes as unsigned encoding intervals.
        # The implementation instead splits exponent and fraction fields.
        for width, min_normal, infinity, quiet_nan in (
            (32, 0x00800000, 0x7F800000, 0x7FC00000),
            (64, 0x0010000000000000, 0x7FF0000000000000, 0x7FF8000000000000),
        ):
            value = claripy.BVS(f"riscv_fclass_partition_{width}", width)
            sign = 1 << (width - 1)
            magnitude = value & (sign - 1)
            negative = value.UGE(sign)
            zero = magnitude == 0
            subnormal = claripy.And(magnitude.UGT(0), magnitude.ULT(min_normal))
            normal = claripy.And(magnitude.UGE(min_normal), magnitude.ULT(infinity))
            infinite = magnitude == infinity
            signaling = claripy.And(magnitude.UGT(infinity), magnitude.ULT(quiet_nan))
            quiet = magnitude.UGE(quiet_nan)
            predicates = (
                claripy.And(negative, infinite),
                claripy.And(negative, normal),
                claripy.And(negative, subnormal),
                claripy.And(negative, zero),
                claripy.And(claripy.Not(negative), zero),
                claripy.And(claripy.Not(negative), subnormal),
                claripy.And(claripy.Not(negative), normal),
                claripy.And(claripy.Not(negative), infinite),
                signaling,
                quiet,
            )
            handler = s_ccall.riscv64g_calculate_fclass_s if width == 32 else s_ccall.riscv64g_calculate_fclass_d
            result = handler(None, value.raw_to_fp())
            solver = claripy.Solver()
            assert not solver.satisfiable(extra_constraints=(result == 0,))
            assert not solver.satisfiable(extra_constraints=((result & (result - 1)) != 0,))
            assert not solver.satisfiable(extra_constraints=(result[63:10] != 0,))
            for bit, predicate in enumerate(predicates):
                assert solver.satisfiable(extra_constraints=(predicate,))
                assert not solver.satisfiable(extra_constraints=(predicate, result != 1 << bit))

    def test_riscv_fclass_execution(self):
        cases = (
            (bytes.fromhex("539505e0"), "f11", 0xFFFFFFFF3F800000, 1 << 6),
            (bytes.fromhex("539505e0"), "f11", 0x000000003F800000, 1 << 9),
            (bytes.fromhex("539505e2"), "f11", 0xFFF0000000000000, 1 << 0),
        )
        for instruction, source_register, source, expected in cases:
            project = load_shellcode(instruction, arch="riscv64", load_address=0x1000)
            state = project.factory.blank_state(addr=0x1000)
            setattr(state.regs, source_register, source)
            successors = state.step(num_inst=1)
            assert len(successors.flat_successors) == 1
            successor = successors.flat_successors[0]
            assert successor.solver.eval(successor.regs.a0) == expected

    def test_reinterp_preserves_symbolic_nan_bits(self):
        # Exercise the internal VEX operation entry point to isolate bitcast behavior.
        for width in (32, 64):
            project = minimal_project()
            engine = HeavyVEXMixin(project)
            engine.state = SimState(project=project)
            raw = claripy.BVS(f"reinterp_bits_{width}", width)
            # pylint: disable-next=protected-access
            result = engine._perform_vex_expr_Op(f"Iop_ReinterpF{width}asI{width}", (raw.raw_to_fp(),))
            assert not claripy.Solver().satisfiable(extra_constraints=(result != raw,))

    def test_riscv_fclass_symbolic_execution(self):
        for encoding, cases in (
            ("539505e0", ((0xFFFFFFFF7F800001, 8), (0xFFFFFFFF7FC00000, 9), (0x000000003F800000, 9))),
            ("539505e2", ((0x7FF0000000000001, 8), (0x7FF8000000000000, 9), (0xFFF0000000000000, 0))),
        ):
            project = load_shellcode(bytes.fromhex(encoding), arch="riscv64", load_address=0x1000)
            state = project.factory.blank_state(addr=0x1000)
            source = claripy.BVS("fclass_source", 64)
            state.regs.f11 = source
            successors = state.step(num_inst=1)
            assert len(successors.flat_successors) == 1
            successor = successors.flat_successors[0]
            assert not successor.solver.constraints
            if encoding == "539505e0":
                expected = claripy.If(
                    source[63:32] == 0xFFFFFFFF,
                    s_ccall.riscv64g_calculate_fclass_s(None, source[31:0]),
                    claripy.BVV(1 << 9, 64),
                )
            else:
                expected = s_ccall.riscv64g_calculate_fclass_d(None, source)
            assert not successor.solver.satisfiable(extra_constraints=(successor.regs.a0 != expected,))
            for value, bit in cases:
                assert successor.solver.satisfiable(extra_constraints=(source == value,))
                assert not successor.solver.satisfiable(
                    extra_constraints=(source == value, successor.regs.a0 != 1 << bit)
                )

    def test_riscv_fclass_execution_boundaries(self):
        for width, encoding, min_normal, infinity, quiet_nan in (
            (32, "539505e0", 0x00800000, 0x7F800000, 0x7FC00000),
            (64, "539505e2", 0x0010000000000000, 0x7FF0000000000000, 0x7FF8000000000000),
        ):
            project = load_shellcode(bytes.fromhex(encoding), arch="riscv64", load_address=0x1000)
            # FCLASS must not write FCSR (even for sNaN); only rd and PC change.
            allowed_writes = {project.arch.registers["a0"][0], project.arch.ip_offset}
            block = project.factory.block(0x1000, num_inst=1).vex
            assert all(stmt.offset in allowed_writes for stmt in block.statements if isinstance(stmt, pyvex.stmt.Put))
            magnitudes = (
                (0, 4, 3),
                (1, 5, 2),
                (min_normal - 1, 5, 2),
                (min_normal, 6, 1),
                (infinity - 1, 6, 1),
                (infinity, 7, 0),
                (infinity + 1, 8, 8),
                (quiet_nan - 1, 8, 8),
                (quiet_nan, 9, 9),
                ((1 << (width - 1)) - 1, 9, 9),
            )
            for magnitude, positive_bit, negative_bit in magnitudes:
                for sign, bit in ((0, positive_bit), (1, negative_bit)):
                    raw = magnitude | (sign << (width - 1))
                    inputs = [(raw, 1 << bit)]
                    if width == 32:
                        inputs = [(raw | (0xFFFFFFFF << 32), 1 << bit)]
                        # Every possible missing upper box bit must yield qNaN.
                        inputs += [(raw | ((0xFFFFFFFF ^ (1 << i)) << 32), 1 << 9) for i in range(32)]
                    for source, expected in inputs:
                        with self.subTest(width=width, source=hex(source)):
                            state = project.factory.blank_state(addr=0x1000)
                            state.regs.f11 = source
                            successors = state.step(num_inst=1)
                            assert len(successors.flat_successors) == 1
                            successor = successors.flat_successors[0]
                            assert successor.solver.eval(successor.regs.a0) == expected
                            assert successor.solver.eval(successor.regs.f11) == source

    def test_some_vector_ops(self):
        p = load_shellcode(b"\xc3", arch="AMD64")
        s = SimState(project=p)
        engine = HeavyVEXMixin(p)

        def translate(state, op, args):  # pylint:disable=unused-argument
            engine.state = state
            return engine._perform_vex_expr_Op(op, args)

        a = claripy.BVV(0xFFFF0000000100020003000400050006, 128)
        b = claripy.BVV(0x00020002000200020002000200020002, 128)

        calc_result = translate(s, "Iop_Sub16x8", (a, b))
        correct_result = claripy.BVV(0xFFFDFFFEFFFF00000001000200030004, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_CmpEQ16x8", (a, b))
        correct_result = claripy.BVV(0x000000000000FFFF0000000000000000, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_CmpEQ8x16", (a, b))
        correct_result = claripy.BVV(0x0000FF00FF00FFFFFF00FF00FF00FF00, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_CmpGT16Sx8", (a, b))
        correct_result = claripy.BVV(0x0000000000000000FFFFFFFFFFFFFFFF, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_CmpGT16Ux8", (a, b))
        correct_result = claripy.BVV(0xFFFF000000000000FFFFFFFFFFFFFFFF, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_InterleaveLO16x8", (a, b))
        correct_result = claripy.BVV(0x00030002000400020005000200060002, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_InterleaveLO8x16", (a, b))
        correct_result = claripy.BVV(0x00000302000004020000050200000602, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Min8Ux16", (a, b))
        correct_result = claripy.BVV(0x00020000000100020002000200020002, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Min8Sx16", (a, b))
        correct_result = claripy.BVV(0xFFFF0000000100020002000200020002, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_QNarrowBin16Sto8Ux16", (a, b))
        correct_result = claripy.BVV(0x00000102030405060202020202020202, 128)
        assert s.solver.is_true(calc_result == correct_result)

        c = claripy.BVV(0xFF008877, 32)
        d = claripy.BVV(0x11111111, 32)

        calc_result = translate(s, "Iop_HAdd8Sx4", (c, d))
        correct_result = claripy.BVV(0x0808CC44, 32)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_QAdd8Sx4", (c, d))
        correct_result = claripy.BVV(0x1011997F, 32)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_QAdd8Ux4", (c, d))
        correct_result = claripy.BVV(0xFF119988, 32)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_QSub8Sx4", (c, d))
        correct_result = claripy.BVV(0xEEEF8066, 32)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_QSub8Ux4", (c, d))
        correct_result = claripy.BVV(0xEE007766, 32)
        assert s.solver.is_true(calc_result == correct_result)

        e = claripy.BVV(0xFF00887766554433, 64)
        f = claripy.BVV(0x0202000200020002, 64)

        calc_result = translate(s, "Iop_QNarrowBin16Sto8Ux8", (e, f))
        correct_result = claripy.BVV(0x0000FFFFFF020202, 64)
        assert s.solver.is_true(calc_result == correct_result)

        gg = claripy.BVV(0x111111112222222233333333FFFFFFFF, 128)
        h = claripy.BVV(0x1111111100000000FFFFFFFFFFFFFFFF, 128)

        calc_result = translate(s, "Iop_CmpEQ32Fx4", (gg, h))
        correct_result = claripy.BVV(0xFFFFFFFF000000000000000000000000, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Clz32x4", (gg,))
        correct_result = claripy.BVV(0x00000003000000020000000200000000, 128)
        assert s.solver.is_true(calc_result == correct_result)

        i = claripy.BVV(0x1001000000001000, 64)
        j = claripy.BVV(0x100000000000F000, 64)

        calc_result = translate(s, "Iop_Mull16Sx4", (i, j))
        correct_result = claripy.BVV(0x10010000000000000000000FF000000, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Mull16Ux4", (i, j))
        correct_result = claripy.BVV(0x100100000000000000000000F000000, 128)
        assert s.solver.is_true(calc_result == correct_result)

        k = claripy.BVV(0xE7, 8)
        ll = claripy.BVV(0x1234, 16)
        m = claripy.BVV(0x12345678, 32)

        calc_result = translate(s, "Iop_Dup8x8", (k,))
        correct_result = claripy.BVV(0xE7E7E7E7E7E7E7E7, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Dup8x16", (k,))
        correct_result = claripy.BVV(0xE7E7E7E7E7E7E7E7E7E7E7E7E7E7E7E7, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Dup16x4", (ll,))
        correct_result = claripy.BVV(0x1234123412341234, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Dup16x8", (ll,))
        correct_result = claripy.BVV(0x12341234123412341234123412341234, 128)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Dup32x2", (m,))
        correct_result = claripy.BVV(0x1234567812345678, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_Dup32x4", (m,))
        correct_result = claripy.BVV(0x12345678123456781234567812345678, 128)
        assert s.solver.is_true(calc_result == correct_result)

        n = claripy.BVV(0x0123456789ABCDEF, 64)
        o = claripy.BVV(0xAF, 8)
        p = claripy.BVV(0xDFEC, 16)
        q = claripy.BVV(0xBFCFDFEF, 32)
        r = claripy.BVV(0x0102030405060708, 64)
        ss = claripy.BVS("index", 8)

        # According to the source code of LibVex, the index is a U8 constant
        calc_result = translate(s, "Iop_GetElem8x8", (n, claripy.BVV(0, 8)))
        correct_result = claripy.BVV(0xEF, 8)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem8x8", (n, claripy.BVV(1, 8)))
        correct_result = claripy.BVV(0xCD, 8)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem8x8", (n, claripy.BVV(6, 8)))
        correct_result = claripy.BVV(0x23, 8)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem8x8", (n, claripy.BVV(7, 8)))
        correct_result = claripy.BVV(0x01, 8)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem16x4", (n, claripy.BVV(0, 8)))
        correct_result = claripy.BVV(0xCDEF, 16)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem16x4", (n, claripy.BVV(3, 8)))
        correct_result = claripy.BVV(0x0123, 16)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem32x2", (n, claripy.BVV(0, 8)))
        correct_result = claripy.BVV(0x89ABCDEF, 32)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem32x2", (n, claripy.BVV(1, 8)))
        correct_result = claripy.BVV(0x01234567, 32)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem8x8", (n, claripy.BVV(0, 8), o))
        correct_result = claripy.BVV(0x0123456789ABCDAF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem8x8", (n, claripy.BVV(1, 8), o))
        correct_result = claripy.BVV(0x0123456789ABAFEF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem8x8", (n, claripy.BVV(6, 8), o))
        correct_result = claripy.BVV(0x01AF456789ABCDEF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem8x8", (n, claripy.BVV(7, 8), o))
        correct_result = claripy.BVV(0xAF23456789ABCDEF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem16x4", (n, claripy.BVV(0, 8), p))
        correct_result = claripy.BVV(0x0123456789ABDFEC, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem16x4", (n, claripy.BVV(3, 8), p))
        correct_result = claripy.BVV(0xDFEC456789ABCDEF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem32x2", (n, claripy.BVV(0, 8), q))
        correct_result = claripy.BVV(0x01234567BFCFDFEF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_SetElem32x2", (n, claripy.BVV(1, 8), q))
        correct_result = claripy.BVV(0xBFCFDFEF89ABCDEF, 64)
        assert s.solver.is_true(calc_result == correct_result)

        # Symbolic indexes
        calc_result = translate(ss, "Iop_GetElem8x8", (r, ss))
        correct_result = claripy.If(
            ss == 7,
            claripy.BVV(0x01, 8),
            claripy.If(
                ss == 6,
                claripy.BVV(0x02, 8),
                claripy.If(
                    ss == 5,
                    claripy.BVV(0x03, 8),
                    claripy.If(
                        ss == 4,
                        claripy.BVV(0x04, 8),
                        claripy.If(
                            ss == 3,
                            claripy.BVV(0x05, 8),
                            claripy.If(
                                ss == 2,
                                claripy.BVV(0x06, 8),
                                claripy.If(ss == 1, claripy.BVV(0x07, 8), claripy.BVV(0x08, 8)),
                            ),
                        ),
                    ),
                ),
            ),
        )
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem16x4", (r, ss))
        correct_result = claripy.If(
            ss == 3,
            claripy.BVV(0x0102, 16),
            claripy.If(
                ss == 2,
                claripy.BVV(0x0304, 16),
                claripy.If(ss == 1, claripy.BVV(0x0506, 16), claripy.BVV(0x0708, 16)),
            ),
        )
        assert s.solver.is_true(calc_result == correct_result)

        calc_result = translate(s, "Iop_GetElem32x2", (r, ss))
        correct_result = claripy.If(ss == 1, claripy.BVV(0x01020304, 32), claripy.BVV(0x05060708, 32))
        assert s.solver.is_true(calc_result == correct_result)

        r_slices = r.chop(8)
        calc_result = translate(s, "Iop_SetElem8x8", (r, ss, o))
        correct_result = claripy.Concat(
            claripy.If(ss == 7, o, r_slices[0]),
            claripy.If(ss == 6, o, r_slices[1]),
            claripy.If(ss == 5, o, r_slices[2]),
            claripy.If(ss == 4, o, r_slices[3]),
            claripy.If(ss == 3, o, r_slices[4]),
            claripy.If(ss == 2, o, r_slices[5]),
            claripy.If(ss == 1, o, r_slices[6]),
            claripy.If(ss == 0, o, r_slices[7]),
        )
        assert s.solver.is_true(calc_result == correct_result)

        r_slices = r.chop(16)
        calc_result = translate(s, "Iop_SetElem16x4", (r, ss, p))
        correct_result = claripy.Concat(
            claripy.If(ss == 3, p, r_slices[0]),
            claripy.If(ss == 2, p, r_slices[1]),
            claripy.If(ss == 1, p, r_slices[2]),
            claripy.If(ss == 0, p, r_slices[3]),
        )
        assert s.solver.is_true(calc_result == correct_result)

        r_slices = r.chop(32)
        calc_result = translate(s, "Iop_SetElem32x2", (r, ss, q))
        correct_result = claripy.Concat(
            claripy.If(ss == 1, q, r_slices[0]),
            claripy.If(ss == 0, q, r_slices[1]),
        )
        assert s.solver.is_true(calc_result == correct_result)

    def test_store_simplification(self):
        p = load_shellcode(b"\xc3", arch="X86")
        state = SimState(project=p)
        state.regs.esp = claripy.BVS("stack_pointer", 32)
        state.regs.ebp = claripy.BVS("base_pointer", 32)
        state.regs.eax = claripy.BVS("base_eax", 32)

        irsb = pyvex.IRSB(b"PT]\xc2\x10\x00", 0x4000, state.arch)
        sim_successors = HeavyVEXMixin(p).process(state.copy(), irsb=irsb)
        exit_state = sim_successors.all_successors[0]

        solver = claripy.Solver()
        maybe_true = solver.eval(exit_state.regs.ebp == state.regs.esp - 4, 1)[0]
        assert solver.is_true(maybe_true)

    def test_loadg_no_constraint_creation(self):
        p = load_shellcode(b"\x00\x00\x00\x00", arch="armel")
        state = SimState(project=p, mode="symbolic")
        engine = HeavyVEXMixin(p)

        stmt = pyvex.IRStmt.LoadG(
            "Iend_LE",
            "ILGop_16Uto32",
            0,  # dst
            pyvex.IRExpr.Const(pyvex.const.U32(0x2000)),  # addr (src)
            pyvex.IRExpr.Const(pyvex.const.U32(0x1337)),  # alt
            pyvex.IRExpr.RdTmp(1),  # guard
        )
        tyenv = pyvex.IRTypeEnv(state.arch)
        tyenv.types = ["Ity_I32", "Ity_I32"]
        state.scratch.set_tyenv(tyenv)
        state.scratch.temps[1] = claripy.BVS("tmp_1", 32)
        engine.state = state
        engine._handle_vex_stmt(stmt)

        # LOADG should not create new constraints - it is a simple conditional memory read. The conditions should only
        # be used inside the value AST to guard the memory read.
        assert not state.solver.constraints
        assert state.scratch.temps[0] is not None
        assert state.scratch.temps[0].variables.issuperset(state.scratch.temps[1].variables)
        assert state.scratch.temps[0].op == "If"

    def test_amd64_ud012_behaviors(self):
        # Test if VEX's lifter behaves as what CFGFast expects
        #
        # Note: if such behaviors change in the future, you also need to fix the ud{0,1,2} handling logic in
        # CFGFast._generate_cfgnode().

        # according to VEX, ud0 is not part of the block
        a = load_shellcode(b"\x90\x90\x0f\xff", "amd64")
        block_0 = a.factory.block(0)
        assert block_0.size == 2

        # according to VEX, ud1 is not part of the block
        a = load_shellcode(b"\x90\x90\x0f\xb9", "amd64")
        block_1 = a.factory.block(0)
        assert block_1.size == 2

        # according to VEX, ud2 under AMD64 *is* part of the block
        a = load_shellcode(b"\x90\x90\x0f\x0b", "amd64")
        block_2 = a.factory.block(0)
        assert block_2.size == 4

    def test_x86_ud2_behaviors(self):
        # Test if VEX's lifter behaves as what CFGFast expects
        #
        # Note: if such behaviors change in the future, you also need to fix the ud2 handling logic in
        # CFGFast._generate_cfgnode().

        # according to VEX, ud2 under x86 *is* part of the block, just like under AMD64
        a = load_shellcode(b"\x90\x90\x0f\x0b", "x86")
        block_0 = a.factory.block(0)
        assert block_0.size == 4

        # ud0 and ud1 remain undecodable on x86, so they are not part of the block
        a = load_shellcode(b"\x90\x90\x0f\xff", "x86")
        assert a.factory.block(0).size == 2
        a = load_shellcode(b"\x90\x90\x0f\xb9", "x86")
        assert a.factory.block(0).size == 2

    def test_x86_sysenter_resumes_after_instruction(self):
        # libVEX ends a sysenter block with a bogus next of 0; the system call must return behind the sysenter
        # mov eax, 0x14; mov ebx, 7; sysenter; inc ebx; ret
        code = bytes.fromhex("b814000000 bb07000000 0f34 43 c3")

        p = load_shellcode(code, "x86", load_address=0x400000)
        (succ,) = p.factory.blank_state(addr=0x400000).step().flat_successors
        assert succ.history.jumpkind == "Ijk_Sys_sysenter"
        assert succ.addr == 0x40000C
        assert succ.solver.eval_one(succ.regs.ip_at_syscall) == 0x40000C

        p = load_shellcode(code, "x86", load_address=0x400000, simos="linux")
        (succ,) = p.factory.blank_state(addr=0x400000).step().flat_successors
        assert p.simos.is_syscall_addr(succ.addr)
        assert p.simos.syscall_from_addr(succ.addr).display_name == "getpid"
        (ret,) = succ.step().flat_successors
        assert ret.addr == 0x40000C

    def test_blsr(self):
        p = load_shellcode(bytes.fromhex("c4e2f8f3cf0f95c00fb6c0c3"), arch="amd64")
        # compiled form of !!(x & (x - 1))
        # 2c0:   c4 e2 f8 f3 cf          blsr   %rdi,%rax

        # 2c5:   0f 95 c0                setne  %al
        # 2c8:   0f b6 c0                movzbl %al,%eax
        # 2cb:   c3                      retq
        x = claripy.BVS("x", 64)
        s = p.factory.call_state(0, x)
        sm = p.factory.simulation_manager(s)
        sm.run()

        target_func = claripy.If((x & (x - 1)) == 0, claripy.BVV(0, 64), 1)
        solver = claripy.Solver()
        solver.add(sm.one_deadended.regs.rax != target_func)
        assert not solver.satisfiable()

    def test_mods128_is_a_signed_remainder(self):
        # libvex_ir.h: Iop_ModS128 is the signed remainder, which takes the dividend's sign
        from angr.engines.vex.claripy import irop

        op = irop.vexop_to_simop("Iop_ModS128")
        for a, b, expected in ((-7, 2, -1), (7, -2, 1), (-7, -2, -1), (7, 2, 1)):
            r = op.calculate(claripy.BVV(a, 128), claripy.BVV(b, 128))
            assert r.concrete_value == expected % (1 << 128), (a, b)

    def test_cmpltsd(self):
        p = load_shellcode(bytes.fromhex("f20fc2c101c3"), arch="amd64")
        # 0000000000000000 F20FC2C101                      CMPLTSD XMM0,XMM1
        # 0000000000000005 C3                              RET
        x = claripy.BVS("x", 64)
        x_fp = claripy.fpToFP(x, claripy.FSORT_DOUBLE)
        y = claripy.BVS("y", 64)
        y_fp = claripy.fpToFP(y, claripy.FSORT_DOUBLE)
        s = p.factory.call_state(0)
        s.regs.xmm0lq = x
        s.regs.xmm1lq = y
        sm = p.factory.simulation_manager(s)
        sm.run()

        target_func = claripy.If(x_fp < y_fp, claripy.BVV(-1, 64), claripy.BVV(0, 64))
        solver = claripy.Solver()
        solver.add(sm.one_deadended.regs.xmm0lq != target_func)
        assert not solver.satisfiable()

    def test_cmplesd(self):
        p = load_shellcode(bytes.fromhex("f20fc2c102c3"), arch="amd64")
        # 0000000000000000 F20FC2C102                      CMPLESD XMM0,XMM1
        # 0000000000000005 C3                              RET
        x = claripy.BVS("x", 64)
        x_fp = claripy.fpToFP(x, claripy.FSORT_DOUBLE)
        y = claripy.BVS("y", 64)
        y_fp = claripy.fpToFP(y, claripy.FSORT_DOUBLE)
        s = p.factory.call_state(0)
        s.regs.xmm0lq = x
        s.regs.xmm1lq = y
        sm = p.factory.simulation_manager(s)
        sm.run()

        target_func = claripy.If(x_fp <= y_fp, claripy.BVV(-1, 64), claripy.BVV(0, 64))
        solver = claripy.Solver()
        solver.add(sm.one_deadended.regs.xmm0lq != target_func)
        assert not solver.satisfiable()


if __name__ == "__main__":
    unittest.main()
