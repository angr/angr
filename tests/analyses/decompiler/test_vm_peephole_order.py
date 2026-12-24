#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.manager import Manager
from angr.analyses.decompiler.block_simplifier import PeepholeOptimizationBundle
from angr.analyses.decompiler.optimization_passes import ReturnDeduplicator
from angr.analyses.decompiler.peephole_optimizations import (
    ALL_PEEPHOLE_OPTS,
    VM_PEEPHOLE_OPTS,
    BoolScaledMask,
    FlagsWordBitThroughVVar,
    MaskedBoolOrCmpZero,
    ScaledCmpZero,
    ShiftedCmpZero,
    vm_pass_peephole_optimizations,
    vm_peephole_optimizations,
)
from angr.analyses.decompiler.peephole_optimizations.base import (
    PeepholeOptimizationExprBase,
    PeepholeOptimizationMultiStmtBase,
    PeepholeOptimizationStmtBase,
)
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS

# the peepholes of a VM deobfuscation run, in order
VM_PEEPHOLES = [
    "RemoveFptagNanITE",
    "ADivConstAddAMulNDivConst",
    "AMulConstDivShrConst",
    "AShlConstSubA",
    "AMulConstSubA",
    "ASubADiv",
    "ModuloSimplifier",
    "ASubAShrConstShrConst",
    "AndMaskPruning",
    "ARMCmpF",
    "X87FpLogicFold",
    "Bswap",
    "BTRflagsMergeBitExtraction",
    "CASIntrinsics",
    "CoalesceSameCascadingIfs",
    "ConcatSimplifier",
    "ReadOnlyConstantDereferences",
    "MagicDivisionSimplifier",
    "OptimizedDivisionSimplifier",
    "ExtendedByteAndMask",
    "RemoveEmptyIfBody",
    "RemoveRedundantITEBranches",
    "SignedModPow2",
    "SingleBitXor",
    "ASubASubN",
    "ConvASub0ShrAnd",
    "EagerEvaluation",
    "OneSubBool",
    "BoolExprXor1",
    "BitwiseOrToLogicalOr",
    "RemoveConstInsert",
    "RemoveRedundantBitmasks",
    "RemoveRedundantDerefs",
    "RemoveRedundantNots",
    "RemoveRedundantReinterprets",
    "RemoveReinterpretsAtStores",
    "FloatConstBits",
    "FloatCompareConstBits",
    "RemoveRedundantShifts",
    "RemoveRedundantShiftsAroundComparators",
    "SimplifyBitwiseInserts",
    "SimplifyMaskedInsert",
    "SimplifyPcRelativeLoads",
    "BasePointerOffsetAddN",
    "RemoveRedundantConversionsOfProvenWidths",
    "RemoveCascadingConversions",
    "ConvShlShr",
    "RewriteMipsGpLoads",
    "RemoveNoopConversions",
    "RewriteBitExtractions",
    "RemoveRedundantITEComparisons",
    "SignBitTest",
    "SingleBitCondToBoolExpr",
    "BoolScaledMask",
    "MaskedBoolOrCmpZero",
    "FlagsWordBitThroughVVar",
    "ScaledCmpZero",
    "SarToSignedDiv",
    "TidyStackAddrExactAlignment",
    "InvertNegatedLogicalConjunctionsAndDisjunctions",
    "RolRorRewriter",
    "VectorRolRorRewriter",
    "CmpFFlagTests",
    "CmpORDRewriter",
    "ShiftedCmpZero",
    "CmpMaskedShift",
    "CmpSubConst",
    "CoalesceAdjacentShiftRights",
    "ShlToMul",
    "RecombineSplitHalves",
    "RewriteCxxOperatorCalls",
    "RemoveCxxDestructorCalls",
    "KnownPatternCallInfo",
    "RewriteConvMul",
    "EvaluateConstConversions",
    "RemoveRedundantInsert",
    "RemoveIntFPIntRoundTrip",
    "X87NarrowingStore",
    "NarrowFPOperations",
    "FPExactIdentities",
    "SSEScalarLowering",
    "SSEVectorConvertLowering",
    "SSEVectorLaneLowering",
    "SSEBitwiseSelect",
    "SSEMoveMask",
    "SbbMaskToITE",
    "RemoveRedundantAnds",
    "NegPlusConstToSub",
    "BinaryOpCanonicalization",
    "ConvLoad",
    "DivModDivisorSize",
    "RedundantITE",
    "RemoveIdFlag",
    "RemoveRedunCondJump",
    "RemoveRedunCondJumpKeepCalls",
    "RemoveRedundantNegations",
    "RemoveUnusedNdeps",
    "TwoSubToAdd",
    "VMPSubAsNot",
    "XorSimplifications",
    "DisjointAddToOr",
    "MulPow2ShrCancel",
    "BoolMulXor",
    "BoolPlusConstToITE",
    "ITEConstArms",
    "SingleBoolToITE",
    "VMInsertSimplifier",
    "KnownBitsAndMask",
    "KnownBitsOrUnderMask",
    "KnownBitsITECondition",
    "ExpandMaskedFlagsWord",
    "AffineVVarCancel",
    "ConstBswap",
    "ConstFlagHelper",
    "CarryOfConstAdd",
    "ConstRotate",
    "ExpCmpNEToCmpNE",
    "ConstBitwiseNeg",
    "XorAllOnes",
    "SingleBitZeroTest",
    "ScaledBitTest",
    "BitMinusOneToITE",
    "OneLiveBitZeroTest",
    "SignOverflowCompareOfCopies",
    "AndOfCopy",
    "BitTestOfRootVariable",
    "XorFromAndOr",
    "XorAbsorb",
    "BorrowlessSub",
    "LowBitOfSum",
    "SignedRemainderFixup",
    "BitToMask",
    "InnerMaskUnderMask",
    "OrOfMasks",
    "SignOverflowCompare",
    "OrderedOrEqual",
    "ComplementCompare",
    "APIObfType1PeepholeOptimizer",
    "APIObfType3PeepholeOptimizer",
    "StringObfType1PeepholeOptimizer",
]

# the peepholes that a VM deobfuscation run uses when a caller does not pass any, in order
VM_DEFAULT_EXPR_PEEPHOLES = [
    "RemoveFptagNanITE",
    "ADivConstAddAMulNDivConst",
    "AMulConstDivShrConst",
    "AShlConstSubA",
    "AMulConstSubA",
    "ASubADiv",
    "ModuloSimplifier",
    "ASubAShrConstShrConst",
    "ARMCmpF",
    "X87FpLogicFold",
    "Bswap",
    "BTRflagsMergeBitExtraction",
    "ConcatSimplifier",
    "ConstantDereferences",
    "MagicDivisionSimplifier",
    "OptimizedDivisionSimplifier",
    "ExtendedByteAndMask",
    "RemoveRedundantITEBranches",
    "SignedModPow2",
    "SingleBitXor",
    "ASubASubN",
    "ConvASub0ShrAnd",
    "EagerEvaluation",
    "OneSubBool",
    "BoolExprXor1",
    "BitwiseOrToLogicalOr",
    "RemoveConstInsert",
    "RemoveRedundantBitmasks",
    "RemoveRedundantDerefs",
    "RemoveRedundantNots",
    "RemoveRedundantReinterprets",
    "FloatConstBits",
    "FloatCompareConstBits",
    "RemoveRedundantShifts",
    "RemoveRedundantShiftsAroundComparators",
    "SimplifyBitwiseInserts",
    "SimplifyMaskedInsert",
    "SimplifyPcRelativeLoads",
    "BasePointerOffsetAddN",
    "BasePointerOffsetAndMask",
    "RemoveRedundantConversionsOfProvenWidths",
    "RemoveCascadingConversions",
    "ConvShlShr",
    "RewriteMipsGpLoads",
    "RemoveNoopConversions",
    "RewriteBitExtractions",
    "RemoveRedundantITEComparisons",
    "SignBitTest",
    "SingleBitCondToBoolExpr",
    "BoolScaledMask",
    "MaskedBoolOrCmpZero",
    "FlagsWordBitThroughVVar",
    "ScaledCmpZero",
    "SarToSignedDiv",
    "TidyStackAddr",
    "InvertNegatedLogicalConjunctionsAndDisjunctions",
    "VectorRolRorRewriter",
    "CmpFFlagTests",
    "ShiftedCmpZero",
    "CmpMaskedShift",
    "CmpSubConst",
    "CoalesceAdjacentShiftRights",
    "ShlToMul",
    "RecombineSplitHalves",
    "KnownPatternCallInfo",
    "RewriteConvMul",
    "EvaluateConstConversions",
    "RemoveRedundantInsert",
    "RemoveIntFPIntRoundTrip",
    "NarrowFPOperations",
    "FPExactIdentities",
    "SSEScalarLowering",
    "SSEVectorConvertLowering",
    "SSEVectorLaneLowering",
    "SSEBitwiseSelect",
    "SSEMoveMask",
    "SbbMaskToITE",
    "APIObfType1PeepholeOptimizer",
    "APIObfType3PeepholeOptimizer",
    "StringObfType1PeepholeOptimizer",
]

VM_DEFAULT_STMT_PEEPHOLES = [
    "CoalesceSameCascadingIfs",
    "RemoveEmptyIfBody",
    "RemoveReinterpretsAtStores",
    "RolRorRewriter",
    "CmpORDRewriter",
    "RewriteCxxOperatorCalls",
    "RemoveCxxDestructorCalls",
    "X87NarrowingStore",
]

VM_DEFAULT_MULTI_STMT_PEEPHOLES = [
    "CASIntrinsics",
]

# PeepholeOptimizationBundle drops the optimizers that do not support the architecture of the project
OTHER_ARCH_PEEPHOLES = ("ARMCmpF", "RewriteMipsGpLoads")
FLAGS_WORD_PEEPHOLES = (BoolScaledMask, MaskedBoolOrCmpZero, FlagsWordBitThroughVVar, ScaledCmpZero, ShiftedCmpZero)


def _names(objs) -> list[str]:
    return [obj.__name__ if isinstance(obj, type) else type(obj).__name__ for obj in objs]


class TestVMPeepholeOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = angr.load_shellcode(b"\xc3", "AMD64")

    def _bundle(self, **kwargs) -> PeepholeOptimizationBundle:
        return PeepholeOptimizationBundle(self.project, self.project.kb, Manager(), 0, **kwargs)

    def test_vm_runs_keep_their_peephole_order(self):
        assert _names(vm_peephole_optimizations()) == VM_PEEPHOLES

    def test_vm_preset_provides_the_peepholes(self):
        cfg = self.project.analyses.CFGFast(normalize=True)

        def peepholes(**kwargs):
            dec = self.project.analyses.Decompiler(cfg.functions[0], cfg=cfg.model, decompile=False, **kwargs)
            return dec._peephole_optimizations  # pylint:disable=protected-access

        assert _names(peepholes(vm_deobfuscation=True)) == VM_PEEPHOLES
        assert _names(peepholes(preset="vm")) == VM_PEEPHOLES
        assert _names(peepholes(vm_deobfuscation=True, preset="full")) == VM_PEEPHOLES
        assert _names(peepholes(vm_deobfuscation=True, optimization_passes=[ReturnDeduplicator])) == VM_PEEPHOLES
        assert peepholes(preset="vm", peephole_optimizations=[ShiftedCmpZero]) == [ShiftedCmpZero]

    def test_vm_preset_provides_the_peepholes_of_passes(self):
        cfg = self.project.analyses.CFGFast(normalize=True)
        expected = [*VM_DEFAULT_EXPR_PEEPHOLES, *VM_DEFAULT_STMT_PEEPHOLES, *VM_DEFAULT_MULTI_STMT_PEEPHOLES]
        assert _names(DECOMPILATION_PRESETS["vm"].get_pass_peephole_optimizations()) == expected
        for kwargs in ({"vm_deobfuscation": True}, {"preset": "vm"}):
            dec = self.project.analyses.Decompiler(cfg.functions[0], cfg=cfg.model, **kwargs)
            assert _names(dec.clinic._pass_peephole_optimizations) == expected  # pylint:disable=protected-access
        dec = self.project.analyses.Decompiler(cfg.functions[0], cfg=cfg.model)
        assert dec.clinic._pass_peephole_optimizations is None  # pylint:disable=protected-access

    def test_stock_presets_use_the_default_peepholes(self):
        cfg = self.project.analyses.CFGFast(normalize=True)
        for name, preset in DECOMPILATION_PRESETS.items():
            if name == "vm":
                continue
            assert preset.get_peephole_optimizations() is None, name
            assert preset.get_pass_peephole_optimizations() is None, name
            dec = self.project.analyses.Decompiler(cfg.functions[0], cfg=cfg.model, decompile=False, preset=name)
            assert dec._peephole_optimizations is None, name  # pylint:disable=protected-access
        dec = self.project.analyses.Decompiler(
            cfg.functions[0], cfg=cfg.model, decompile=False, optimization_passes=[ReturnDeduplicator]
        )
        assert dec._peephole_optimizations is None  # pylint:disable=protected-access

    def test_vm_runs_keep_their_peephole_order_of_each_kind(self):
        bundle = self._bundle(peephole_optimizations=vm_peephole_optimizations())
        opts = vm_peephole_optimizations()
        for kind, instances in (
            (PeepholeOptimizationExprBase, bundle.expr_opts),
            (PeepholeOptimizationStmtBase, bundle.stmt_opts),
            (PeepholeOptimizationMultiStmtBase, bundle.multistmt_opts),
        ):
            expected = [
                name
                for name, opt in zip(VM_PEEPHOLES, opts, strict=True)
                if issubclass(opt, kind) and name not in OTHER_ARCH_PEEPHOLES
            ]
            assert _names(instances) == expected, kind

    def test_vm_runs_keep_their_default_peephole_order(self):
        bundle = self._bundle(peephole_optimizations=vm_pass_peephole_optimizations())
        assert _names(bundle.expr_opts) == [n for n in VM_DEFAULT_EXPR_PEEPHOLES if n not in OTHER_ARCH_PEEPHOLES]
        assert _names(bundle.stmt_opts) == VM_DEFAULT_STMT_PEEPHOLES
        assert _names(bundle.multistmt_opts) == VM_DEFAULT_MULTI_STMT_PEEPHOLES

    def test_stock_runs_do_not_test_flags_word_bits(self):
        stock = _names(self._bundle().expr_opts)
        for opt in FLAGS_WORD_PEEPHOLES:
            assert opt not in ALL_PEEPHOLE_OPTS
            assert opt in VM_PEEPHOLE_OPTS
            assert opt.__name__ not in stock
        vm = [name.replace("OfProvenWidths", "") for name in VM_DEFAULT_EXPR_PEEPHOLES]
        assert stock == [name for name in vm if name not in (*_names(FLAGS_WORD_PEEPHOLES), *OTHER_ARCH_PEEPHOLES)]


if __name__ == "__main__":
    unittest.main()
