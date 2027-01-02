# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import pickle
import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pyvex
import unicorn

import angr
from angr import claripy
from angr import sim_options as o
from angr.engines import SimSuccessors, UberEngine
from angr.engines.vex.heavy.heavy import VEXEarlyExit
from angr.errors import SimEngineError, SimIRSBNoDecodeError, SimMemoryError, SimMissingTempError, SimValueError
from angr.state_plugins import unicorn_engine
from angr.state_plugins.inspect import BP_AFTER


@unittest.skipUnless(unicorn_engine.unicornlib.available, "unicorn is not available")
class TestUnicornVexReplay(unittest.TestCase):
    def test_smc_symbolic_reg_replay_aligns_tyenv_and_stmt_indices(self):
        # sim_unicorn.cpp (State::lift_block) always lifts with opt_level=1 and cross_insn_opt=True,
        # whereas VEXLifter downgrades to opt_level=0 when selfmodifying_code=True.
        # Ensure SimEngineUnicorn replays against an opt_level=1 IRSB loaded from live memory
        # and propagates the symbolic result accurately.
        code = (
            b"\x48\x89\xd8"  # mov rax, rbx
            b"\x48\xc1\xe0\x02"  # shl rax, 2
            b"\x48\x8d\x44\x18\x07"  # lea rax, [rax + rbx + 7]
            b"\x48\x89\x01"  # mov [rcx], rax
            b"\x90\xc3"  # nop; ret
            b"\x90\x90\x90\x90"  # mapped return target at 0x10011
        )
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x10000, selfmodifying_code=True)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options=o.unicorn
            | {
                o.UNICORN_SYM_REGS_SUPPORT,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        sym_rbx = claripy.BVS("sym_rbx", 64)
        state.regs.rbx = sym_rbx
        state.regs.rcx = 0x20000
        state.regs.rsp = 0x30000
        state.memory.store(0x20000, claripy.BVV(0, 64))
        state.memory.store(0x30000, claripy.BVV(0x10011, 64), endness=proj.arch.memory_endness)

        succ = proj.factory.successors(state, extra_stop_points={0x10011})
        self.assertEqual(succ.sort, "Unicorn")
        self.assertEqual(len(succ.flat_successors), 1)
        out_state = succ.flat_successors[0]
        stored = out_state.memory.load(0x20000, 8, endness=proj.arch.memory_endness)
        self.assertTrue(stored.symbolic)
        self.assertEqual(out_state.solver.eval(stored, extra_constraints=[sym_rbx == 10]), 57)

    def test_arm_thumb_vex_block_details_aligns_with_native_lifter(self):
        # ARM Thumb blocks pass odd addresses (addr | 1) and require lookback slack for Thumb decoding.
        code = b"\x05\x30\x70\x47"  # adds r0, #5; bx lr
        proj = angr.load_shellcode(code, arch="ARMEL", load_address=0x10000, selfmodifying_code=True)
        engine: Any = UberEngine(proj)
        state = proj.factory.blank_state(
            addr=0x10001,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        engine.state = state
        irsb = engine._get_vex_block_details(0x10001, len(code))
        self.assertEqual(irsb.size, 4)
        self.assertEqual(irsb.instructions, 2)
        self.assertEqual(irsb.jumpkind, "Ijk_Ret")

    def test_truncated_block_cache_does_not_collide_with_full_block(self):
        # Replaying a truncated prefix at 0x10000 first must not poison _block_details_cache
        # when the full block at 0x10000 is subsequently replayed.
        code = (
            b"\x48\x83\xc0\x01"  # 0x10000: add rax, 1 (4 bytes)
            b"\x48\x83\xc3\x02"  # 0x10004: add rbx, 2 (4 bytes)
            b"\x48\x01\xd8"  # 0x10008: add rax, rbx (3 bytes)
            b"\xc3"  # 0x1000b: ret (1 byte)
        )
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x10000)
        engine: Any = UberEngine(proj)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        engine.state = state
        engine.successors = SimSuccessors(0x10000, state)

        engine._execute_block_instrs_in_vex(
            {
                "block_addr": 0x10000,
                "block_size": 4,
                "registers": [],
                "stmts": [],
                "has_symbolic_exit": False,
            }
        )
        full_irsb = pyvex.lift(code, 0x10000, proj.arch, max_bytes=len(code), opt_level=1, cross_insn_opt=True)
        assert full_irsb.statements is not None
        last_put_idx = max(i for i, st in enumerate(full_irsb.statements) if isinstance(st, pyvex.IRStmt.Put))
        state.regs.rax = claripy.BVS("sym_rax", 64)
        state.regs.rbx = 5
        engine._execute_block_instrs_in_vex(
            {
                "block_addr": 0x10000,
                "block_size": len(code),
                "registers": [],
                "stmts": [
                    {"stmt_idx": i, "mem_dep": []}
                    for i in range(last_put_idx + 1)
                    if not isinstance(full_irsb.statements[i], pyvex.IRStmt.IMark)
                ],
                "has_symbolic_exit": False,
            }
        )
        self.assertFalse(hasattr(engine, "_instr_mem_write_addrs"))
        self.assertTrue(state.regs.rax.symbolic)
        self.assertEqual(state.solver.eval(state.regs.rax, extra_constraints=[state.regs.rax == 100]), 100)

    def test_vex_replay_exception_cleans_up_inspect_breakpoints_and_empty_stmts_exit(self):
        # 1) If _handle_vex_stmt raises SimMissingTempError during replay, temporary
        #    _save_mem_write_addrs breakpoints must not leak onto state.inspect.
        # 2) Empty stmts with has_symbolic_exit=True must not raise UnboundLocalError
        #    and must preserve user mem_write breakpoints on successor states.
        code = b"\x48\x83\xc0\x01\xc3"  # add rax, 1; ret
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x10000)
        engine: Any = UberEngine(proj)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.regs.rsp = 0x30000
        state.memory.store(0x30000, claripy.BVV(0x40000, 64), endness=proj.arch.memory_endness)

        write_events: list[int] = []
        user_bp = state.inspect.b("mem_write", when=BP_AFTER, action=lambda s: write_events.append(s.addr))

        engine.state = state
        engine.successors = SimSuccessors(0x10000, state)
        irsb = engine._get_vex_block_details(0x10000, len(code))
        assert irsb.statements is not None
        rax_offset = proj.arch.registers["rax"][0]
        bad_stmt = pyvex.IRStmt.Put(pyvex.IRExpr.RdTmp(len(irsb.tyenv.types) + 99), rax_offset)
        irsb.statements.append(bad_stmt)

        with self.assertRaises(SimMissingTempError):
            engine._execute_block_instrs_in_vex(
                {
                    "block_addr": 0x10000,
                    "block_size": len(code),
                    "registers": [],
                    "stmts": [{"stmt_idx": len(irsb.statements) - 1, "mem_dep": []}],
                    "has_symbolic_exit": False,
                }
            )
        irsb.statements.pop()

        self.assertEqual([bps for bps in state.inspect._breakpoints.values() if bps], [[user_bp]])
        # Subsequent memory stores on state must not crash with AttributeError('_instr_mem_write_addrs')
        # and must fire only user_bp.
        state.memory.store(0x20000, claripy.BVV(0x1234, 64))
        self.assertEqual(len(write_events), 1)

        # VEXEarlyExit suppresses default exit while still restoring breakpoints cleanly
        with patch.object(
            UberEngine.__mro__[UberEngine.__mro__.index(angr.engines.SimEngineUnicorn) + 1],
            "_handle_vex_stmt",
            side_effect=VEXEarlyExit,
        ):
            engine._execute_block_instrs_in_vex(
                {
                    "block_addr": 0x10000,
                    "block_size": len(code),
                    "registers": [("rax", 7)],
                    "stmts": [{"stmt_idx": 1, "mem_dep": []}],
                    "has_symbolic_exit": True,
                }
            )
        self.assertEqual(len(engine.successors.successors), 0)

        # Empty stmts + has_symbolic_exit=True must not raise UnboundLocalError and must keep jmp_bp on successors
        jmp_proj = angr.load_shellcode(b"\xeb\x00\x90", arch="AMD64", load_address=0x10000)
        jmp_engine: Any = UberEngine(jmp_proj)
        jmp_state = jmp_proj.factory.blank_state(
            addr=0x10000,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        jmp_bp = jmp_state.inspect.b("mem_write", when=BP_AFTER, action=lambda s: write_events.append(s.addr))
        jmp_engine.state = jmp_state
        jmp_engine.successors = SimSuccessors(0x10000, jmp_state)
        jmp_engine._execute_block_instrs_in_vex(
            {
                "block_addr": 0x10000,
                "block_size": 2,
                "registers": [],
                "stmts": [],
                "has_symbolic_exit": True,
            }
        )
        self.assertEqual(len(jmp_engine.successors.successors), 1)
        for succ_state in jmp_engine.successors.successors:
            self.assertEqual([bps for bps in succ_state.inspect._breakpoints.values() if bps], [[jmp_bp]])
            before_count = len(write_events)
            succ_state.memory.store(0x20000, claripy.BVV(0x9ABC, 64))
            self.assertEqual(len(write_events), before_count + 1)

    def test_load_live_block_bytes_fallbacks_and_cr0_cache_isolation(self):
        code = b"\x48\x83\xc0\x01\xc3"  # add rax, 1; ret
        proj = angr.load_shellcode(code, arch="AMD64", load_address=0x10000)
        engine: Any = UberEngine(proj)

        # Fallback to project.loader.memory when engine.state is None
        engine.state = None  # type: ignore[assignment]
        irsb_loader = engine._get_vex_block_details(0x10000, len(code))
        self.assertEqual(irsb_loader.size, len(code))
        with self.assertRaises(SimEngineError):
            engine._get_vex_block_details(0x90000, 4)
        self.assertEqual(engine._load_live_block_bytes(0x10000, 0), b"")

        # Active unicorn plugin live read success and UcError fallback
        engine._active_uc_plugin = SimpleNamespace(_uc_state=object(), uc=SimpleNamespace(mem_read=lambda a, s: code))
        self.assertEqual(engine._load_live_block_bytes(0x10000, len(code)), code)

        engine._active_uc_plugin = SimpleNamespace(
            _uc_state=object(),
            uc=SimpleNamespace(mem_read=lambda a, s: (_ for _ in ()).throw(unicorn.UcError(1))),  # pyright: ignore[reportPrivateImportUsage]
        )
        self.assertEqual(engine._load_live_block_bytes(0x10000, len(code)), code)
        engine._active_uc_plugin = None

        # Concrete prefix extraction when trailing byte in block window is symbolic, plus x86_cr0 cache key
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.memory.store(0x10000 + len(code), claripy.BVS("sym_tail", 8))
        state.globals["x86_cr0"] = 0x80050033
        engine.state = state
        irsb_prefix = engine._get_vex_block_details(0x10000, len(code) + 1)
        self.assertEqual(irsb_prefix.size, len(code))
        # Second lookup hits _block_details_cache
        self.assertIs(engine._get_vex_block_details(0x10000, len(code) + 1), irsb_prefix)

        # SimMemoryError fallback to loader.memory and PyVEXError translation to SimIRSBNoDecodeError
        with patch.object(state.memory, "load", side_effect=SimMemoryError("fault")):
            self.assertEqual(engine._load_live_block_bytes(0x10000, len(code)), code)
        with (
            patch("pyvex.lift", side_effect=pyvex.PyVEXError("decode err")),
            self.assertRaises(SimIRSBNoDecodeError),
        ):
            engine._get_vex_block_details(0x10000, 1)

    def test_execute_symbolic_instrs_branch_selection_and_cgc_replay(self):
        # 0x10000: test eax, eax (85 c0); je 0x10006 (74 02); nop (90); nop (90)
        code = b"\x85\xc0\x74\x02\x90\x90"
        proj = angr.load_shellcode(code, arch="X86", load_address=0x10000)
        engine: Any = UberEngine(proj)
        state = proj.factory.blank_state(
            addr=0x10000,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        engine.state = state
        irsb = engine._get_vex_block_details(0x10000, 4)
        assert irsb.statements is not None
        all_stmts = [
            {"stmt_idx": i, "mem_dep": []}
            for i, st in enumerate(irsb.statements)
            if not isinstance(st, pyvex.IRStmt.IMark)
        ]

        # 1) Single-successor symbolic exit (unconditional jmp) and multi-successor selection via recent_bbl_addrs & stop_details
        state.regs.eax = claripy.BVS("sym_eax", 32)
        engine.state = state
        engine.successors = SimSuccessors(0x10000, state)
        blocks = [
            {
                "block_addr": 0x10000,
                "block_size": 4,
                "block_hist_ind": 0,
                "registers": [],
                "stmts": all_stmts,
                "has_symbolic_exit": True,
            },
            {
                "block_addr": 0x10000,
                "block_size": 4,
                "block_hist_ind": 1,
                "registers": [("eax", claripy.BVS("sym_eax3", 32))],
                "stmts": all_stmts,
                "has_symbolic_exit": True,
            },
        ]
        with (
            patch.object(state.unicorn, "get_details_of_blocks_with_symbolic_vex_stmts", return_value=blocks),
            patch.object(state.unicorn, "get_recent_bbl_addrs", return_value=[0x10000, 0x10006]),
            patch.object(state.unicorn, "get_stop_details", return_value=SimpleNamespace(block_addr=0x10004)),
        ):
            state.regs.eax = claripy.BVS("sym_eax2", 32)
            engine._execute_symbolic_instrs({})
        self.assertEqual(engine.state.addr, 0x10004)
        self.assertFalse(hasattr(engine, "_instr_mem_write_addrs"))

        # 2) Single newly-added successor path, SimValueError recovery, and CGC receive/random syscall replay
        jmp_proj = angr.load_shellcode(b"\xeb\x00\x90", arch="X86", load_address=0x20000)
        jmp_engine: Any = UberEngine(jmp_proj)
        cgc_state = jmp_proj.factory.blank_state(
            addr=0x20000,
            add_options={
                o.UNICORN_HANDLE_CGC_RANDOM_SYSCALL,
                o.ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        cgc_state.unicorn.cgc_receive_addr = 0xDEAD0001
        cgc_state.unicorn.cgc_random_addr = 0xDEAD0002
        cgc_state.regs.ecx = 4

        class DummySyscall:
            run_func = "run"

            def run(self, *_args):
                return claripy.BVV(0x77, 32)

        fake_simos = SimpleNamespace(
            syscall_from_number=lambda num, abi=None: DummySyscall(),
            syscall_cc=lambda st: None,
        )
        cgc_blocks = [
            {"block_addr": 0xDEAD0001, "registers": [("ebx", 1)], "stmts": [], "has_symbolic_exit": False},
            {"block_addr": 0xDEAD0002, "registers": [("ebx", 0x30000)], "stmts": [], "has_symbolic_exit": False},
            {"block_addr": 0x20000, "block_size": 2, "registers": [], "stmts": [], "has_symbolic_exit": True},
        ]
        cgc_state.os_name = "CGC"
        jmp_engine.state = cgc_state
        jmp_engine.successors = SimSuccessors(0x20000, cgc_state)
        with (
            patch.object(jmp_proj, "simos", fake_simos),
            patch.object(cgc_state.unicorn, "get_details_of_blocks_with_symbolic_vex_stmts", return_value=cgc_blocks),
            patch.object(cgc_state.unicorn, "get_recent_bbl_addrs", return_value=[0x20000]),
            patch.object(cgc_state.unicorn, "get_stop_details", return_value=SimpleNamespace(block_addr=0x20000)),
        ):
            jmp_engine._execute_symbolic_instrs({"random": [(0x11223344, 4)]})
            cgc_state.options.discard(o.UNICORN_HANDLE_CGC_RANDOM_SYSCALL)
            jmp_engine._execute_symbolic_instrs({})
        self.assertEqual(jmp_engine.state.solver.eval(jmp_engine.state.regs.eax), 0x77)

        # Unmatched multi-successor trace raises Exception, and engine pickle round-trip resets _active_uc_plugin
        restored_eng: Any = pickle.loads(pickle.dumps(engine))
        self.assertIsNone(restored_eng._active_uc_plugin)
        state.regs.eax = claripy.BVS("sym_eax_unmatched", 32)
        engine.state = state
        engine.successors = SimSuccessors(0x10000, state)
        with (
            patch.object(
                state.unicorn,
                "get_details_of_blocks_with_symbolic_vex_stmts",
                return_value=[blocks[0]],
            ),
            patch.object(state.unicorn, "get_recent_bbl_addrs", return_value=[0x10000]),
            patch.object(state.unicorn, "get_stop_details", return_value=SimpleNamespace(block_addr=0xDEAD9999)),
            self.assertRaisesRegex(Exception, "Multiple valid successor states"),
        ):
            engine._execute_symbolic_instrs({})

        # Leading symbolic byte falls back to loader.memory, and 0-size NoDecode checks is_hooked
        state.memory.store(0x10000, claripy.BVS("sym_head", 8))
        self.assertEqual(engine._load_live_block_bytes(0x10000, 2), code[:2])
        bad_proj = angr.load_shellcode(b"\x06", arch="AMD64", load_address=0x50000)
        bad_eng: Any = UberEngine(bad_proj)
        bad_eng.state = bad_proj.factory.blank_state(addr=0x50000)
        with self.assertRaises(SimIRSBNoDecodeError):
            bad_eng._get_vex_block_details(0x50000, 1)
        bad_proj.hook(0x50000, lambda _s: None, length=1)
        with self.assertRaises(angr.errors.SimIRSBError):
            bad_eng._get_vex_block_details(0x50000, 1)

        # Also exercise SimValueError catch inside _execute_symbolic_instrs
        with (
            patch.object(
                jmp_engine.state.unicorn,
                "get_details_of_blocks_with_symbolic_vex_stmts",
                return_value=[
                    {"block_addr": 0x20000, "block_size": 2, "registers": [], "stmts": [], "has_symbolic_exit": False}
                ],
            ),
            patch.object(jmp_engine, "_execute_block_instrs_in_vex", side_effect=SimValueError("bad val")),
        ):
            jmp_engine._execute_symbolic_instrs({})
