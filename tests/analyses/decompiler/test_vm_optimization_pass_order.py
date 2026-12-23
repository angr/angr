#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from unittest import mock

import angr
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.decompiler.optimization_passes import (
    ALL_OPTIMIZATION_PASSES,
    VM_FIRST_OPTIMIZATION_PASSES,
    VM_OPTIMIZATION_PASSES,
    DuplicateBranchMerger,
    InlinedStrlenSimplifier,
    ReturnDeduplicator,
    StackSelectLoadFolder,
)
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS, DecompilationPreset
from angr.analyses.decompiler.presets.vm import vm_preset

# the optimization passes of a VM deobfuscation run on AMD64, in order
VM_PASSES = {
    "fast": [
        "StackSelectLoadFolder",
        "VMLockWordCollector",
        "VMContextGlobalForwarder",
        "VMContextStackSlotPromoter",
        "IRegReplacer",
        "InsertExtractReverter",
        "RegisterSaveAreaSimplifier",
        "StackCanarySimplifier",
        "WinStackCanarySimplifier",
        "RegisterSaveAreaSimplifierAdvanced",
        "BasePointerSaveSimplifier",
        "ConstantDereferencesSimplifier",
        "ITERegionConverter",
        "ITEExprConverter",
        "ExprOpSwapper",
        "NaNGuardRemover",
        "ReturnDuplicatorHigh",
        "DeadblockRemover",
        "SwitchDefaultCaseDuplicator",
        "SwitchReusedEntryRewriter",
        "LoweredSwitchSimplifier",
        "ReturnDuplicatorLow",
        "ReturnDeduplicator",
        "DuplicateBranchMerger",
        "FlipBooleanCmp",
        "LoopConditionMSERewriter",
        "InlinedStringTransformationSimplifier",
        "X87StatusWordSimplifier",
        "InlinedStrlenSimplifier",
        "RepStringSimplifier",
        "MemsetLoopSimplifier",
        "DefortifyCalls",
        "X87FpremLoopSimplifier",
        "ExclusiveAccessLoopSimplifier",
        "FpNegation",
        "KnownPatternOutliner",
        "PatternOutliner",
        "CallStatementRewriter",
        "ConditionConstantPropagation",
        "DetermineLoadSizes",
        "PostStructuringPeepholeOptimizationPass",
        "CmpFValueLowering",
        "EagerStdStringConcatenationPass",
        "IRegReplacer",
        "InsertExtractReverter",
        "ITESimplifier",
        "StringObfType3Rewriter",
        "EquivalenceAwareCodeMotionOptimization",
        "InlinedGlobalStrcpySimplifier",
        "InlinedGlobalWcscpySimplifier",
    ],
    "full": [
        "StackSelectLoadFolder",
        "VMLockWordCollector",
        "VMContextGlobalForwarder",
        "VMContextStackSlotPromoter",
        "RegisterSaveAreaSimplifier",
        "StackCanarySimplifier",
        "WinStackCanarySimplifier",
        "RegisterSaveAreaSimplifierAdvanced",
        "BasePointerSaveSimplifier",
        "DivSimplifier",
        "ModSimplifier",
        "ITESimplifier",
        "ConstantDereferencesSimplifier",
        "ITERegionConverter",
        "ITEExprConverter",
        "ExprOpSwapper",
        "NaNGuardRemover",
        "ReturnDuplicatorHigh",
        "DeadblockRemover",
        "SwitchDefaultCaseDuplicator",
        "ConstPropOptReverter",
        "DuplicationReverter",
        "LoweredSwitchSimplifier",
        "ReturnDuplicatorLow",
        "ReturnDeduplicator",
        "DuplicateBranchMerger",
        "CrossJumpReverter",
        "FlipBooleanCmp",
        "LoopConditionMSERewriter",
        "InlinedStringTransformationSimplifier",
        "X87StatusWordSimplifier",
        "InlinedStrlenSimplifier",
        "RepStringSimplifier",
        "MemsetLoopSimplifier",
        "DefortifyCalls",
        "X87FpremLoopSimplifier",
        "ExclusiveAccessLoopSimplifier",
        "FpNegation",
        "KnownPatternOutliner",
        "PatternOutliner",
        "CallStatementRewriter",
        "SwitchReusedEntryRewriter",
        "ConditionConstantPropagation",
        "DetermineLoadSizes",
        "PostStructuringPeepholeOptimizationPass",
        "CmpFValueLowering",
        "EagerStdStringConcatenationPass",
        "IRegReplacer",
        "InsertExtractReverter",
        "StringObfType3Rewriter",
        "EquivalenceAwareCodeMotionOptimization",
        "InlinedGlobalStrcpySimplifier",
        "InlinedGlobalWcscpySimplifier",
    ],
    "malware": [
        "StackSelectLoadFolder",
        "VMLockWordCollector",
        "VMContextGlobalForwarder",
        "VMContextStackSlotPromoter",
        "RegisterSaveAreaSimplifier",
        "StackCanarySimplifier",
        "WinStackCanarySimplifier",
        "RegisterSaveAreaSimplifierAdvanced",
        "BasePointerSaveSimplifier",
        "ConstantDereferencesSimplifier",
        "ITERegionConverter",
        "ITEExprConverter",
        "ExprOpSwapper",
        "NaNGuardRemover",
        "ReturnDuplicatorHigh",
        "DeadblockRemover",
        "SwitchDefaultCaseDuplicator",
        "SwitchReusedEntryRewriter",
        "LoweredSwitchSimplifier",
        "ReturnDuplicatorLow",
        "ReturnDeduplicator",
        "DuplicateBranchMerger",
        "FlipBooleanCmp",
        "LoopConditionMSERewriter",
        "InlinedStringTransformationSimplifier",
        "X87StatusWordSimplifier",
        "InlinedStrlenSimplifier",
        "RepStringSimplifier",
        "MemsetLoopSimplifier",
        "DefortifyCalls",
        "X87FpremLoopSimplifier",
        "ExclusiveAccessLoopSimplifier",
        "KnownPatternOutliner",
        "PatternOutliner",
        "CallStatementRewriter",
        "ConditionConstantPropagation",
        "DetermineLoadSizes",
        "PostStructuringPeepholeOptimizationPass",
        "CmpFValueLowering",
        "EagerStdStringConcatenationPass",
        "EagerStdStringEvalPass",
        "StaticVVarRewriter",
        "EquivalenceAwareCodeMotionOptimization",
        "InlinedGlobalStrcpySimplifier",
        "InlinedGlobalWcscpySimplifier",
    ],
    "basic": [
        "StackSelectLoadFolder",
        "VMLockWordCollector",
        "VMContextGlobalForwarder",
        "VMContextStackSlotPromoter",
        "RegisterSaveAreaSimplifier",
        "StackCanarySimplifier",
        "WinStackCanarySimplifier",
        "BasePointerSaveSimplifier",
        "ConstantDereferencesSimplifier",
        "RegisterSaveAreaSimplifierAdvanced",
        "X87StatusWordSimplifier",
        "CallStatementRewriter",
        "SwitchReusedEntryRewriter",
        "PostStructuringPeepholeOptimizationPass",
        "CmpFValueLowering",
        "IRegReplacer",
        "InsertExtractReverter",
        "FpNegation",
        "EquivalenceAwareCodeMotionOptimization",
        "InlinedGlobalStrcpySimplifier",
        "InlinedGlobalWcscpySimplifier",
    ],
}


class TestVMOptimizationPassOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cls.cfg = cls.project.analyses.CFGFast(normalize=True)

    def _passes(self, preset: str | DecompilationPreset, vm_deobfuscation: bool) -> list[str]:
        dec = self.project.analyses.Decompiler(
            self.cfg.functions[0], cfg=self.cfg.model, preset=preset, vm_deobfuscation=vm_deobfuscation, decompile=False
        )
        return [pass_.__name__ for pass_ in dec._optimization_passes]

    def test_vm_runs_keep_their_pass_order(self):
        for preset, expected in VM_PASSES.items():
            assert self._passes(preset, True) == expected, preset
        assert self._passes("default", True) == VM_PASSES["fast"]

    def test_vm_preset_is_the_default_preset_of_vm_runs(self):
        assert self._passes("vm", False) == VM_PASSES["fast"]
        assert self._passes("vm", True) == VM_PASSES["fast"]
        for preset, expected in VM_PASSES.items():
            assert self._passes(vm_preset(DECOMPILATION_PRESETS[preset]), False) == expected, preset

    def test_vm_preset_follows_passes_registered_later(self):
        base = DecompilationPreset("base", [ReturnDeduplicator])
        derived = vm_preset(base)
        assert vm_preset(derived) is derived
        base.opt_passes.append(InlinedStrlenSimplifier)
        assert derived.opt_passes == [
            *VM_FIRST_OPTIMIZATION_PASSES,
            ReturnDeduplicator,
            DuplicateBranchMerger,
            InlinedStrlenSimplifier,
            *VM_OPTIMIZATION_PASSES,
        ]

    def test_stack_select_loads_are_folded_first_after_stack_ssa(self):
        calls = []

        def analyze(pass_, cache=None):  # pylint:disable=unused-argument
            calls.append(type(pass_).__name__)

        with mock.patch.object(StackSelectLoadFolder, "_analyze", analyze):
            for kwargs in ({"vm_deobfuscation": True}, {"preset": "vm"}, {}):
                del calls[:]
                dec = self.project.analyses.Decompiler(
                    self.cfg.functions[0], cfg=self.cfg.model, use_cache=False, **kwargs
                )
                assert dec.codegen is not None
                assert calls == (["StackSelectLoadFolder"] if kwargs else []), kwargs
                stage = [p for p in dec._optimization_passes if p.STAGE == StackSelectLoadFolder.STAGE]
                assert (stage[:1] == [StackSelectLoadFolder]) == bool(kwargs)
        assert not hasattr(Clinic, "_vm_fold_stack_select_loads")

    def test_required_passes_join_lists_that_do_not_come_from_the_preset(self):
        explicit = [ReturnDeduplicator]
        for kwargs in ({"vm_deobfuscation": True}, {"preset": DECOMPILATION_PRESETS["vm"]}):
            dec = self.project.analyses.Decompiler(
                self.cfg.functions[0], cfg=self.cfg.model, decompile=False, optimization_passes=explicit, **kwargs
            )
            assert dec._preset.with_required_passes(explicit) == [*VM_FIRST_OPTIMIZATION_PASSES, ReturnDeduplicator]
        dec = self.project.analyses.Decompiler(
            self.cfg.functions[0],
            cfg=self.cfg.model,
            decompile=False,
            vm_deobfuscation=True,
            optimization_passes=explicit,
        )
        assert dec._optimization_passes == [*VM_FIRST_OPTIMIZATION_PASSES, ReturnDeduplicator]
        dec = self.project.analyses.Decompiler(
            self.cfg.functions[0], cfg=self.cfg.model, decompile=False, optimization_passes=explicit
        )
        assert dec._optimization_passes is explicit
        for name, preset in DECOMPILATION_PRESETS.items():
            if name != "vm":
                assert preset.with_required_passes(explicit) is explicit, name

    def test_basic_preset_retry_keeps_the_required_passes(self):
        calls = []

        def analyze(pass_, cache=None):  # pylint:disable=unused-argument
            calls.append(type(pass_).__name__)
            if len(calls) == 1:
                raise ValueError("fail the first decompilation")

        with mock.patch.object(StackSelectLoadFolder, "_analyze", analyze):
            dec = self.project.analyses.Decompiler(
                self.cfg.functions[0], cfg=self.cfg.model, use_cache=False, vm_deobfuscation=True, fail_fast=False
            )
        assert calls == ["StackSelectLoadFolder", "StackSelectLoadFolder"]
        assert dec.codegen is not None
        basic = DECOMPILATION_PRESETS["basic"].get_optimization_passes(self.project.arch, self.project.simos.name)
        assert dec._optimization_passes == [*VM_FIRST_OPTIMIZATION_PASSES, *basic]

    def test_stock_runs_do_not_merge_duplicate_branches(self):
        assert DuplicateBranchMerger not in ALL_OPTIMIZATION_PASSES
        for name, preset in DECOMPILATION_PRESETS.items():
            if name == "vm":
                continue
            assert DuplicateBranchMerger not in preset.opt_passes, name
            assert "DuplicateBranchMerger" not in self._passes(name, False), name


if __name__ == "__main__":
    unittest.main()
