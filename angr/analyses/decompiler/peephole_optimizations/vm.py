"""
The peepholes for devirtualized VM bodies, which only run under `vm_deobfuscation`.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from . import ALL_PEEPHOLE_OPTS, EXPR_OPTS, MULTI_STMT_OPTS, STMT_OPTS
from .a_div_mod_divisor_size import DivModDivisorSize
from .a_sub_a_shr_const_shr_const import ASubAShrConstShrConst
from .a_two_sub_to_add import TwoSubToAdd
from .and_mask_pruning import AndMaskPruning
from .basepointeroffset_and_mask import BasePointerOffsetAndMask
from .binary_op_canonicalization import BinaryOpCanonicalization
from .bool_scaled_mask import BoolScaledMask
from .cmp_masked_shift import CmpMaskedShift
from .constant_derefs import ConstantDereferences
from .conv_load_64_to_32 import ConvLoad
from .flags_word_bit import FlagsWordBitThroughVVar
from .known_bits import KnownBitsAndMask, KnownBitsITECondition, KnownBitsOrUnderMask
from .masked_bool_or import MaskedBoolOrCmpZero
from .neg_plus_const import NegPlusConstToSub
from .remove_id_ac_d_flags import RemoveIdFlag
from .remove_redundant_and import RemoveRedundantAnds
from .remove_redundant_conditional_jump import RemoveRedunCondJump, RemoveRedunCondJumpKeepCalls
from .remove_redundant_conversions import RemoveRedundantConversions
from .remove_redundant_ite import RedundantITE
from .remove_redundant_negations import RemoveRedundantNegations
from .remove_unused_ndep import RemoveUnusedNdeps
from .sar_to_signed_div import SarToSignedDiv
from .scaled_cmp_zero import ScaledCmpZero
from .shifted_cmp_zero import ShiftedCmpZero
from .sign_overflow_compare import ComplementCompare, OrderedOrEqual, SignOverflowCompare, SignOverflowCompareOfCopies
from .tidy_stack_addr import TidyStackAddr
from .vm_affine_cancel import AffineVVarCancel
from .vm_and_of_copy import AndOfCopy
from .vm_bit_mask import BitToMask, InnerMaskUnderMask, OrOfMasks
from .vm_bit_test import BitMinusOneToITE, OneLiveBitZeroTest, ScaledBitTest, SingleBitZeroTest
from .vm_bit_test_root import BitTestOfRootVariable
from .vm_bool_function import SingleBoolToITE
from .vm_bool_mba import XorAbsorb, XorFromAndOr
from .vm_bool_select import BoolMulXor, BoolPlusConstToITE, DisjointAddToOr, ITEConstArms, MulPow2ShrCancel
from .vm_borrowless_sub import BorrowlessSub
from .vm_const_intrinsics import (
    CarryOfConstAdd,
    ConstBitwiseNeg,
    ConstBswap,
    ConstFlagHelper,
    ConstRotate,
    ExpCmpNEToCmpNE,
    XorAllOnes,
)
from .vm_constant_derefs import ReadOnlyConstantDereferences
from .vm_flags_word import ExpandMaskedFlagsWord
from .vm_insert_simplifier import VMInsertSimplifier
from .vm_low_bit_sum import LowBitOfSum
from .vm_protect_sub_as_not import VMPSubAsNot
from .vm_remainder_fixup import SignedRemainderFixup
from .vm_remove_redundant_conversions import RemoveRedundantConversionsOfProvenWidths
from .vm_tidy_stack_addr import TidyStackAddrExactAlignment
from .xor_simplifications import XorSimplifications

# peepholes for devirtualized VM bodies, which only run under `vm_deobfuscation`
VM_PEEPHOLE_OPTS: list[Any] = [
    AndMaskPruning,
    RemoveRedundantAnds,
    NegPlusConstToSub,
    BinaryOpCanonicalization,
    ConvLoad,
    DivModDivisorSize,
    RedundantITE,
    RemoveIdFlag,
    RemoveRedunCondJump,
    RemoveRedunCondJumpKeepCalls,
    RemoveRedundantNegations,
    RemoveUnusedNdeps,
    TwoSubToAdd,
    VMPSubAsNot,
    XorSimplifications,
    # the flag-merge and branch-select idiom of VMProtect
    DisjointAddToOr,
    MulPow2ShrCancel,
    BoolMulXor,
    BoolPlusConstToITE,
    ITEConstArms,
    SingleBoolToITE,
    # partial-register merges
    VMInsertSimplifier,
    KnownBitsAndMask,
    KnownBitsOrUnderMask,
    KnownBitsITECondition,
    ExpandMaskedFlagsWord,
    AffineVVarCancel,
    ConstBswap,
    ConstFlagHelper,
    CarryOfConstAdd,
    ConstRotate,
    ExpCmpNEToCmpNE,
    ConstBitwiseNeg,
    XorAllOnes,
    SingleBitZeroTest,
    ScaledBitTest,
    BitMinusOneToITE,
    OneLiveBitZeroTest,
    SignOverflowCompareOfCopies,
    AndOfCopy,
    BitTestOfRootVariable,
    XorFromAndOr,
    XorAbsorb,
    BorrowlessSub,
    LowBitOfSum,
    SignedRemainderFixup,
    BitToMask,
    InnerMaskUnderMask,
    OrOfMasks,
    SignOverflowCompare,
    OrderedOrEqual,
    ComplementCompare,
    # tests of the bits of a flags word
    BoolScaledMask,
    MaskedBoolOrCmpZero,
    FlagsWordBitThroughVVar,
    ScaledCmpZero,
    ShiftedCmpZero,
]

# VM peepholes that run in the middle of the default peepholes. Each list runs right before the default peephole that
# it is paired with.
VM_PEEPHOLES_BEFORE: dict[Any, list[Any]] = {
    SarToSignedDiv: [BoolScaledMask, MaskedBoolOrCmpZero, FlagsWordBitThroughVVar, ScaledCmpZero],
    CmpMaskedShift: [ShiftedCmpZero],
}


def with_vm_peepholes(opts: Iterable[Any]) -> list[Any]:
    """
    Return default peepholes together with the VM peepholes of `VM_PEEPHOLES_BEFORE`.
    """
    r = []
    for opt in opts:
        r += VM_PEEPHOLES_BEFORE.get(opt, ())
        r.append(opt)
    return r


def vm_pass_peephole_optimizations() -> list[Any]:
    """
    Return the peepholes that the optimization passes of a Clinic use in the VM deobfuscation pipeline.
    """
    opts = [*with_vm_peepholes(EXPR_OPTS), *STMT_OPTS, *MULTI_STMT_OPTS]
    opts[opts.index(RemoveRedundantConversions)] = RemoveRedundantConversionsOfProvenWidths
    return opts


def vm_peephole_optimizations() -> list[Any]:
    """
    Return the default peepholes and VM_PEEPHOLE_OPTS in the order that the VM deobfuscation pipeline uses.
    """
    opts = with_vm_peepholes(ALL_PEEPHOLE_OPTS)
    # PUSHAN only dereferences read-only sections because the memory dump of the VM is a writable blob
    opts[opts.index(ConstantDereferences)] = ReadOnlyConstantDereferences
    # we apply stack alignment masks exactly, using the sp that the body was explored with
    opts.remove(BasePointerOffsetAndMask)
    opts[opts.index(TidyStackAddr)] = TidyStackAddrExactAlignment
    opts[opts.index(RemoveRedundantConversions)] = RemoveRedundantConversionsOfProvenWidths
    opts.insert(opts.index(ASubAShrConstShrConst) + 1, AndMaskPruning)
    opts += [v for v in VM_PEEPHOLE_OPTS if v not in opts]
    # optimizers that other modules appended to the default lists at import time
    replaced = (ConstantDereferences, BasePointerOffsetAndMask, TidyStackAddr, RemoveRedundantConversions)
    opts += [v for v in (*MULTI_STMT_OPTS, *STMT_OPTS, *EXPR_OPTS) if v not in opts and v not in replaced]
    return opts


__all__ = (
    "VM_PEEPHOLES_BEFORE",
    "VM_PEEPHOLE_OPTS",
    "AffineVVarCancel",
    "AndMaskPruning",
    "AndOfCopy",
    "BinaryOpCanonicalization",
    "BitMinusOneToITE",
    "BitTestOfRootVariable",
    "BitToMask",
    "BoolMulXor",
    "BoolPlusConstToITE",
    "BoolScaledMask",
    "BorrowlessSub",
    "CarryOfConstAdd",
    "ComplementCompare",
    "ConstBitwiseNeg",
    "ConstBswap",
    "ConstFlagHelper",
    "ConstRotate",
    "ConvLoad",
    "DisjointAddToOr",
    "DivModDivisorSize",
    "ExpCmpNEToCmpNE",
    "ExpandMaskedFlagsWord",
    "FlagsWordBitThroughVVar",
    "ITEConstArms",
    "InnerMaskUnderMask",
    "KnownBitsAndMask",
    "KnownBitsITECondition",
    "KnownBitsOrUnderMask",
    "LowBitOfSum",
    "MaskedBoolOrCmpZero",
    "MulPow2ShrCancel",
    "NegPlusConstToSub",
    "OneLiveBitZeroTest",
    "OrOfMasks",
    "OrderedOrEqual",
    "ReadOnlyConstantDereferences",
    "RedundantITE",
    "RemoveIdFlag",
    "RemoveRedunCondJump",
    "RemoveRedunCondJumpKeepCalls",
    "RemoveRedundantAnds",
    "RemoveRedundantConversionsOfProvenWidths",
    "RemoveRedundantNegations",
    "RemoveUnusedNdeps",
    "ScaledBitTest",
    "ScaledCmpZero",
    "ShiftedCmpZero",
    "SignOverflowCompare",
    "SignOverflowCompareOfCopies",
    "SignedRemainderFixup",
    "SingleBitZeroTest",
    "SingleBoolToITE",
    "TidyStackAddrExactAlignment",
    "TwoSubToAdd",
    "VMInsertSimplifier",
    "VMPSubAsNot",
    "XorAbsorb",
    "XorAllOnes",
    "XorFromAndOr",
    "XorSimplifications",
    "vm_pass_peephole_optimizations",
    "vm_peephole_optimizations",
    "with_vm_peepholes",
)
