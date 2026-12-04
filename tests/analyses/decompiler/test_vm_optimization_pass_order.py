#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.analyses.decompiler.optimization_passes import (
    ALL_OPTIMIZATION_PASSES,
    VM_OPTIMIZATION_PASSES,
    DuplicateBranchMerger,
    InlinedStrlenSimplifier,
    ReturnDeduplicator,
)
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS, DecompilationPreset
from angr.analyses.decompiler.presets.vm import vm_preset

# the optimization passes of a VM deobfuscation run on AMD64, in order
VM_PASSES = {
    "fast": [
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
        "InlinedStrlenSimplifier",
        "X87FpremLoopSimplifier",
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
        "InlinedStrlenSimplifier",
        "X87FpremLoopSimplifier",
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
        "InlinedStrlenSimplifier",
        "X87FpremLoopSimplifier",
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
        "RegisterSaveAreaSimplifier",
        "StackCanarySimplifier",
        "WinStackCanarySimplifier",
        "BasePointerSaveSimplifier",
        "ConstantDereferencesSimplifier",
        "RegisterSaveAreaSimplifierAdvanced",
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
            ReturnDeduplicator,
            DuplicateBranchMerger,
            InlinedStrlenSimplifier,
            *VM_OPTIMIZATION_PASSES,
        ]

    def test_stock_runs_do_not_merge_duplicate_branches(self):
        assert DuplicateBranchMerger not in ALL_OPTIMIZATION_PASSES
        for name, preset in DECOMPILATION_PRESETS.items():
            if name == "vm":
                continue
            assert DuplicateBranchMerger not in preset.opt_passes, name
            assert "DuplicateBranchMerger" not in self._passes(name, False), name


if __name__ == "__main__":
    unittest.main()
