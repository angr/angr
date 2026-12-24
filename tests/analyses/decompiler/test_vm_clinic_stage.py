#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import contextlib
import unittest
from unittest import mock

import angr
from angr.analyses.decompiler.clinic import Clinic, ClinicStage
from angr.analyses.decompiler.optimization_passes import (
    ALL_OPTIMIZATION_PASSES,
    VM_FIRST_OPTIMIZATION_PASSES,
    vm_context_passes,
)
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS
from angr.analyses.decompiler.vm_deobfuscation_simplifier import (
    VMDeobfuscationSimplifier,
    VMDeobfuscationSimplifierMixin,
    vm_deobfuscation_stage,
)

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

# the stages of upstream angr, followed by the stages that were added after AFTER_STRUCTURING
PASS_STAGES = {
    "AFTER_AIL_GRAPH_CREATION": 0,
    "BEFORE_SSA_LEVEL0_TRANSFORMATION": 1,
    "AFTER_SINGLE_BLOCK_SIMPLIFICATION": 2,
    "BEFORE_SSA_LEVEL1_TRANSFORMATION": 3,
    "AFTER_SSA_LEVEL1_TRANSFORMATION": 4,
    "AFTER_MAKING_CALLSITES": 5,
    "AFTER_GLOBAL_SIMPLIFICATION": 6,
    "BEFORE_VARIABLE_RECOVERY": 7,
    "AFTER_VARIABLE_RECOVERY": 8,
    "BEFORE_REGION_IDENTIFICATION": 9,
    "DURING_REGION_IDENTIFICATION": 10,
    "AFTER_STRUCTURING": 11,
    "AFTER_SSA_LEVEL0_TRANSFORMATION": 12,
    "BEFORE_STACK_SSA": 13,
}
NEW_PASS_STAGES = (OptimizationPassStage.AFTER_SSA_LEVEL0_TRANSFORMATION, OptimizationPassStage.BEFORE_STACK_SSA)


def _record_vvar_id(ids: list):
    def record(clinic, *args, **kwargs):
        ids.append(clinic.vvar_id_start)
        raise ValueError("stop the decompilation")

    return record


class TestVMClinicStage(unittest.TestCase):
    def _calls(self, **kwargs) -> list[str]:
        """Decompile `xor eax, eax; ret` and return the Clinic steps around the VM deobfuscation stage in order."""
        proj = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        calls = []

        def record(name, cls=Clinic):
            original = getattr(cls, name)

            def wrapper(self, *args, **kwargs):
                calls.append(name)
                return original(self, *args, **kwargs)

            return mock.patch.object(cls, name, wrapper)

        with (
            record("_stage_post_ssa_level1_simplifications"),
            record("_collect_dephi_vvar_mapping_and_rewrite_blocks"),
            record("_vm_deobfuscation_stage", VMDeobfuscationSimplifier),
            record("_stage_recover_variables"),
        ):
            dec = proj.analyses.Decompiler(cfg.functions[0], cfg=cfg.model, use_cache=False, **kwargs)
        assert dec.codegen is not None
        return calls

    def test_stage_values_match_upstream(self):
        assert {name: int(stage) for name, stage in ClinicStage.__members__.items()} == STAGES

    def test_pass_stage_values_match_upstream(self):
        assert {name: stage.value for name, stage in OptimizationPassStage.__members__.items()} == PASS_STAGES

    def test_stock_presets_have_no_pass_at_the_new_stages(self):
        for name, preset in DECOMPILATION_PRESETS.items():
            if name != "vm":
                assert not [p for p in preset.opt_passes if p.STAGE in NEW_PASS_STAGES], name
        assert not [p for p in ALL_OPTIMIZATION_PASSES if p.STAGE in NEW_PASS_STAGES]

    def _steps(self, steps, **kwargs) -> tuple[list[str], dict]:
        """Decompile `xor eax, eax; ret` and return the given Clinic steps and the VM passes in the order they run."""
        proj = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        calls = []

        def record(cls, name, label):
            original = getattr(cls, name)

            def wrapper(self, *args, **kwargs):
                calls.append(label)
                return original(self, *args, **kwargs)

            return mock.patch.object(cls, name, wrapper)

        with contextlib.ExitStack() as stack:
            for step in steps:
                stack.enter_context(record(Clinic, step, step))
            for pass_ in VM_FIRST_OPTIMIZATION_PASSES:
                stack.enter_context(record(pass_, "_analyze", pass_.__name__))
            dec = proj.analyses.Decompiler(cfg.functions[0], cfg=cfg.model, **kwargs)
        if kwargs.get("fail_fast", True):
            assert dec.codegen is not None
        return calls, dec._optimization_scratch

    def test_lock_words_are_collected_right_after_register_ssa(self):
        steps = ("_transform_to_ssa_level0", "_stage_pre_ssa_level1_simplifications")
        for kwargs in ({"vm_deobfuscation": True}, {"preset": "vm"}):
            calls, scratch = self._steps(steps, **kwargs)
            assert calls[:3] == ["_transform_to_ssa_level0", "VMLockWordCollector", steps[1]], kwargs
            assert scratch["vm_lock_words"] == set()
        calls, scratch = self._steps(steps)
        assert calls == list(steps)
        assert "vm_lock_words" not in scratch

    def test_vm_context_passes_run_right_before_stack_ssa(self):
        steps = ("_eliminate_dead_stack_stores", "_simplify_function", "_transform_to_ssa_level1")
        passes = ["VMContextGlobalForwarder", "VMContextStackSlotPromoter"]
        for kwargs in ({"vm_deobfuscation": True}, {"preset": "vm"}):
            calls, scratch = self._steps(steps, **kwargs)
            at = calls.index("_transform_to_ssa_level1")
            assert calls[at - 3 : at] == ["_eliminate_dead_stack_stores", *passes], kwargs
            assert scratch["private_global_layout"] is not None and not scratch["private_global_layout"]
        # Clinic simplifies the function again when a pass of this stage changes the graph
        for changed in ((True, False), (False, True)):
            with (
                mock.patch.object(vm_context_passes, "forward_context_globals", return_value=changed[0]),
                mock.patch.object(vm_context_passes, "promote_context_slots", return_value=changed[1]),
            ):
                calls, _ = self._steps(steps, preset="vm")
            at = calls.index("_transform_to_ssa_level1")
            assert calls[at - 4 : at] == ["_eliminate_dead_stack_stores", *passes, "_simplify_function"], changed
        calls, scratch = self._steps(steps)
        at = calls.index("_transform_to_ssa_level1")
        assert calls[at - 1] == "_eliminate_dead_stack_stores"
        assert "private_global_layout" not in scratch

    def test_vm_context_passes_keep_their_vvar_ids(self):
        ids = []

        def forward(project, graph, manager, variable_map, scratch, func_addr, new_vvar_id, **kwargs):
            ids.extend((new_vvar_id(), new_vvar_id()))
            return False

        def promote(graph, manager, scratch, func_addr, new_vvar_id, **kwargs):
            ids.append(new_vvar_id())
            return False

        with (
            mock.patch.object(vm_context_passes, "forward_context_globals", forward),
            mock.patch.object(vm_context_passes, "promote_context_slots", promote),
            mock.patch.object(Clinic, "_transform_to_ssa_level1", autospec=True, side_effect=_record_vvar_id(ids)),
        ):
            self._steps((), preset="vm", fail_fast=False)
        assert ids[1:4] == [ids[0] + 1, ids[0] + 2, ids[0] + 3]
        assert not OptimizationPass.KEEP_VVAR_IDS_WITHOUT_OUT_GRAPH

    def test_clinic_drops_the_layout_of_an_earlier_run(self):
        proj = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        scratch = {"private_global_layout": object(), "other": 1}
        proj.analyses.Clinic(cfg.functions[0], cfg=cfg.model, optimization_scratch=scratch, end_stage=ClinicStage(1))
        assert scratch == {"other": 1}

    def test_vm_stage_runs_at_the_end_of_post_ssa_level1_simplifications(self):
        for kwargs in ({"vm_deobfuscation": True}, {"preset": "vm"}):
            assert self._calls(**kwargs) == [
                "_stage_post_ssa_level1_simplifications",
                "_collect_dephi_vvar_mapping_and_rewrite_blocks",
                "_vm_deobfuscation_stage",
                # the VM deobfuscation stage collects the dephi mapping again
                "_collect_dephi_vvar_mapping_and_rewrite_blocks",
                "_stage_recover_variables",
            ], kwargs

    def test_late_ssa_hook_comes_from_the_preset(self):
        for name, preset in DECOMPILATION_PRESETS.items():
            assert (preset.get_late_ssa_hook() is vm_deobfuscation_stage) == (name == "vm"), name
        proj = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        calls = []
        clinic = proj.analyses.Clinic(cfg.functions[0], cfg=cfg.model, late_ssa_hook=calls.append)
        assert calls == [clinic]
        assert proj.analyses.Clinic(cfg.functions[0], cfg=cfg.model)._late_ssa_hook is None

    def test_vm_stage_hook_needs_the_vm_option(self):
        with mock.patch.object(VMDeobfuscationSimplifier, "_vm_deobfuscation_stage") as stage:
            vm_deobfuscation_stage(mock.Mock(vm_deobfuscation=False))
            assert not stage.called
            vm_deobfuscation_stage(mock.Mock(vm_deobfuscation=True))
            assert stage.call_count == 1

    def test_simplifier_reads_and_writes_the_attributes_of_its_clinic(self):
        clinic = mock.Mock(vvar_id_start=7)
        simplifier = VMDeobfuscationSimplifier(clinic)
        assert simplifier._next_vvar_id() == 7
        assert clinic.vvar_id_start == 8
        simplifier._ail_graph = "graph"
        assert clinic._ail_graph == "graph"
        assert "_ail_graph" not in vars(simplifier)

    def test_clinic_has_no_vm_deobfuscation_base(self):
        assert [cls.__module__ for cls in Clinic.__mro__ if "vm_deobfuscation" in cls.__module__] == []
        assert not issubclass(Clinic, VMDeobfuscationSimplifierMixin)
        for name in vars(VMDeobfuscationSimplifierMixin):
            assert name.startswith("__") or not hasattr(Clinic, name), name
        proj = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        clinic = proj.analyses.Clinic(cfg.functions[0], cfg=cfg.model, vm_deobfuscation=True, end_stage=ClinicStage(1))
        assert clinic._late_ssa_hook is None
        assert clinic.peephole_optimizations is None and clinic._pass_peephole_optimizations is None

    def test_stock_runs_skip_the_vm_stage(self):
        assert self._calls() == [
            "_stage_post_ssa_level1_simplifications",
            "_collect_dephi_vvar_mapping_and_rewrite_blocks",
            "_stage_recover_variables",
        ]


if __name__ == "__main__":
    unittest.main()
