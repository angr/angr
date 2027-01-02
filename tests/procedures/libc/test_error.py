#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.libc"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest import mock

import angr
from angr.engines import UberEngine
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests", "x86_64")


class TestError(unittest.TestCase):
    @staticmethod
    def _dynamic_returns(path: str, *block_addrs: int, **project_kwargs) -> tuple[bool | None, list[str | None]]:
        """
        Run error.dynamic_returns on blocks lifted the way CFGFast._is_call_returning lifts the call site's predecessor
        and the call site. It reads only the blocks, so any call site serves. Also return what the engine ran for each
        block, which must be the block itself, not a syscall.
        """
        proj = angr.Project(os.path.join(test_location, path), auto_load_libs=False, **project_kwargs)
        error = angr.SIM_PROCEDURES["libc"]["error"]()
        error.project = proj
        error.arch = proj.arch
        blocks = [proj.factory.block(addr, opt_level=1, cross_insn_opt=False).vex for addr in block_addrs]
        engine = proj.factory.default_engine
        assert isinstance(engine, UberEngine)
        process, ran = engine.process, []

        def recording_process(state, **kwargs):
            successors = process(state, **kwargs)
            ran.append(successors.sort)
            return successors

        with mock.patch.object(engine, "process", recording_process):
            return error.dynamic_returns(blocks), ran

    def test_fault_exit_before_the_branch_to_the_call_site(self):
        # 0x409c4d (in xvasprintf) branches to the call site 0x409d13, which passes 1 as the first argument. A movaps
        # store in 0x409c4d makes VEX guard its alignment with an Ijk_SigSEGV exit that comes before that branch.
        assert self._dynamic_returns(os.path.join("decompiler", "dd"), 0x409C4D, 0x409D13) == (False, ["IRSB", "IRSB"])

    def test_fault_exits_in_the_call_site(self):
        # the call site 0x4127ae (in main) passes 0xb as the first argument to a call through the GOT, after nine
        # movaps stores whose fault exits come before the call
        assert self._dynamic_returns("bbbq", 0x41272F, 0x4127AE) == (False, ["IRSB", "IRSB"])

    def test_syscall_before_the_call_site(self):
        # 0x4012ba ends in a syscall and returns to the call site 0x4012d5, which passes 6 as the first argument. Under
        # a SimOS with no syscalls, as static archives get, the syscall exit stays at 0x4012d5 and is listed before the
        # FakeRet exit; continuing from it would run the syscall instead of the call site.
        result = self._dynamic_returns("elf_with_static_libc_ubuntu_2004", 0x4012BA, 0x4012D5, simos=angr.simos.SimOS)
        assert result == (False, ["IRSB", "IRSB"])


if __name__ == "__main__":
    unittest.main()
