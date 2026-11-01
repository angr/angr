#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import unittest

import angr
from angr.ailment.expression import Phi, VirtualVariable
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.clinic import Clinic, ClinicStage
from tests.common import WORKER, bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring, no-self-use
class TestSSAStack(unittest.TestCase):
    @staticmethod
    def _stack_phis(binary: str, addr: int):
        proj = angr.Project(os.path.join(test_location, "x86_64", binary), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        clinic = proj.analyses[Clinic].prep(fail_fast=True)(
            cfg.functions[addr], cfg=cfg.model, end_stage=ClinicStage.SSA_LEVEL1_TRANSFORMATION
        )
        assert clinic.graph is not None
        return {
            (block.addr, stmt.dst.stack_offset): (stmt.dst, dict(stmt.src.src_and_vvars))
            for block in clinic.graph
            for stmt in block.statements
            if isinstance(stmt, Assignment)
            and isinstance(stmt.src, Phi)
            and isinstance(stmt.dst, VirtualVariable)
            and stmt.dst.was_stack
        }

    def test_stack_phi_after_taking_slot_address(self):
        # Passing the buffer to puts seeds a one-byte extern. The loop merges two bytes at its start.
        phis = self._stack_phis("test_arrays", 0x40059D)
        dst, sources = phis[0x400636, -56]
        entry = sources[0x400606, 0]
        back_edge = sources[0x400612, 0]
        assert entry is not None and back_edge is not None
        assert entry.stack_offset == dst.stack_offset
        assert entry.size == dst.size == 2
        assert entry.varid != dst.varid
        assert back_edge.varid == dst.varid

    def test_stack_phis_share_extern_source(self):
        phis = self._stack_phis("netfilter_b64.sys", 0x1400014A8)
        # The same unwritten slot reaches two joins through different predecessors.
        _, first_join = phis[0x1400014EA, -232]
        _, second_join = phis[0x14000158A, -232]
        first = first_join[0x1400014E1, 0]
        second = second_join[0x140001586, 0]
        assert first is not None and second is not None
        assert first.size == second.size == 4
        assert first.varid == second.varid
        # A path with no reaching definition still has no source.
        _, sources = phis[0x1400014EA, -136]
        assert sources[0x1400014E1, 0] is None

    def test_missing_stack_defs(self):
        bin_path = os.path.join(
            test_location,
            "i386",
            "windows",
            "22322afab6d7b2b21e715ff2568b02454ac39fb6a5fe305537bb529e106e407b",
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4720B2, run_ccc=False)

        func = cfg.functions[0x4720B2]
        dec = proj.analyses.Decompiler(func, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        # basic sanity check
        assert "WideCharToMultiByte(" in dec.codegen.text
        assert "CreateDCA(" in dec.codegen.text
        assert '"DISPLAY"' in dec.codegen.text

    def test_incorrect_narrowing_of_phi_vars(self):
        bin_path = os.path.join(
            test_location,
            "x86_64",
            "windows",
            "28ce9dfc983d8489242743635c792d3fc53a45c96316b5854301f6fa514df55e.sys",
        )
        proj = angr.Project(bin_path)
        cfg = proj.analyses.CFG(data_references=True, normalize=True, show_progressbar=not WORKER)

        func = cfg.functions[0x14001A314]
        dec = proj.analyses.Decompiler(func, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        # basic sanity check
        lines = dec.codegen.text.splitlines()
        assert len(lines) >= 100

    def test_removing_arm_stack_pointer_alignments(self):
        bin_path = os.path.join(
            test_location,
            "armel",
            "chall.bin",
        )
        proj = angr.Project(bin_path, main_opts={"backend": "blob", "arch": "ARMEL", "base_addr": 0x0})
        cfg = proj.analyses.CFG(normalize=True, show_progressbar=not WORKER)

        func = cfg.functions[0x35D]
        dec = proj.analyses.Decompiler(func, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert "0xfffffffc" not in dec.codegen.text  # the stack pointer alignment mask should be simplified away


if __name__ == "__main__":
    unittest.main()
