#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from unittest import mock

import angr
from angr.analyses.decompiler.clinic import Clinic, ClinicStage

# the stages of upstream angr, whose values are saved in serialized Clinic objects
STAGES = {
    "INITIALIZATION": 0,
    "AIL_GRAPH_CONVERSION": 1,
    "MAKE_RETURN_SITES": 2,
    "MAKE_ARGUMENT_LIST": 3,
    "TRACK_STACK_POINTERS": 4,
    "CONSTANT_PROPAGATION": 5,
    "MAKE_CALLSITES": 6,
    "POST_CALLSITES": 7,
    "PRE_SSA_LEVEL0_FIXUPS": 8,
    "SSA_LEVEL0_TRANSFORMATION": 9,
    "PRE_SSA_LEVEL1_SIMPLIFICATIONS": 10,
    "SSA_LEVEL1_TRANSFORMATION": 11,
    "POST_SSA_LEVEL1_SIMPLIFICATIONS": 12,
    "RECOVER_VARIABLES": 13,
    "SEMANTIC_VARIABLE_NAMING": 14,
    "COLLECT_EXTERNS": 15,
}


class TestVMClinicStage(unittest.TestCase):
    def _calls(self, vm_deobfuscation: bool) -> list[str]:
        """Decompile `xor eax, eax; ret` and return the Clinic steps around the VM deobfuscation stage in order."""
        proj = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        calls = []

        def record(name):
            original = getattr(Clinic, name)

            def wrapper(self, *args, **kwargs):
                calls.append(name)
                return original(self, *args, **kwargs)

            return mock.patch.object(Clinic, name, wrapper)

        with (
            record("_stage_post_ssa_level1_simplifications"),
            record("_collect_dephi_vvar_mapping_and_rewrite_blocks"),
            record("_vm_deobfuscation_stage"),
            record("_stage_recover_variables"),
        ):
            dec = proj.analyses.Decompiler(cfg.functions[0], cfg=cfg.model, vm_deobfuscation=vm_deobfuscation)
        assert dec.codegen is not None
        return calls

    def test_stage_values_match_upstream(self):
        assert {name: int(stage) for name, stage in ClinicStage.__members__.items()} == STAGES

    def test_vm_stage_runs_at_the_end_of_post_ssa_level1_simplifications(self):
        assert self._calls(True) == [
            "_stage_post_ssa_level1_simplifications",
            "_collect_dephi_vvar_mapping_and_rewrite_blocks",
            "_vm_deobfuscation_stage",
            # the VM deobfuscation stage collects the dephi mapping again
            "_collect_dephi_vvar_mapping_and_rewrite_blocks",
            "_stage_recover_variables",
        ]

    def test_stock_runs_skip_the_vm_stage(self):
        assert self._calls(False) == [
            "_stage_post_ssa_level1_simplifications",
            "_collect_dephi_vvar_mapping_and_rewrite_blocks",
            "_stage_recover_variables",
        ]


if __name__ == "__main__":
    unittest.main()
