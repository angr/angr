from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .a_div_const_add_a_mul_n_div_const import ADivConstAddAMulNDivConst
from .a_div_mod_divisor_size import DivModDivisorSize
from .a_mul_const_div_shr_const import AMulConstDivShrConst
from .a_mul_const_sub_a import AMulConstSubA
from .a_shl_const_sub_a import AShlConstSubA
from .a_sub_a_div import ASubADiv
from .a_sub_a_shr_const_shr_const import ASubAShrConstShrConst
from .a_sub_a_sub_n import ASubASubN
from .a_two_sub_to_add import TwoSubToAdd
from .and_mask_pruning import AndMaskPruning
from .arm_cmpf import ARMCmpF
from .base import PeepholeOptimizationExprBase, PeepholeOptimizationMultiStmtBase, PeepholeOptimizationStmtBase
from .basepointeroffset_add_n import BasePointerOffsetAddN
from .basepointeroffset_and_mask import BasePointerOffsetAndMask
from .binary_op_canonicalization import BinaryOpCanonicalization
from .bitwise_inserts import SimplifyBitwiseInserts
from .bitwise_or_to_logical_or import BitwiseOrToLogicalOr
from .bool_expr_xor_1 import BoolExprXor1
from .bool_scaled_mask import BoolScaledMask
from .bswap import Bswap
from .bt_rflags_merge import BTRflagsMergeBitExtraction
from .cas_intrinsics import CASIntrinsics
from .cmp_masked_shift import CmpMaskedShift
from .cmp_sub_const import CmpSubConst
from .cmpf_flag_tests import CmpFFlagTests
from .cmpord_rewriter import CmpORDRewriter
from .coalesce_adjacent_shrs import CoalesceAdjacentShiftRights
from .coalesce_same_cascading_ifs import CoalesceSameCascadingIfs
from .concat_simplifier import ConcatSimplifier
from .constant_derefs import ConstantDereferences, ReadOnlyConstantDereferences
from .conv_a_sub0_shr_and import ConvASub0ShrAnd
from .conv_load_64_to_32 import ConvLoad
from .conv_shl_shr import ConvShlShr
from .eager_eval import EagerEvaluation
from .evaluate_const_conversions import EvaluateConstConversions
from .extended_byte_and_mask import ExtendedByteAndMask
from .flags_word_bit import FlagsWordBitThroughVVar
from .float_const_bits import FloatCompareConstBits, FloatConstBits
from .fp_exact_identities import FPExactIdentities
from .invert_negated_logical_conjuction_disjunction import InvertNegatedLogicalConjunctionsAndDisjunctions
from .known_bits import KnownBitsAndMask, KnownBitsITECondition
from .known_pattern_call_info import KnownPatternCallInfo
from .magic_div_simplifier import MagicDivisionSimplifier
from .masked_bool_or import MaskedBoolOrCmpZero
from .masked_insert import SimplifyMaskedInsert
from .modulo_simplifier import ModuloSimplifier
from .narrow_fp_ops import NarrowFPOperations
from .neg_plus_const import NegPlusConstToSub
from .one_sub_bool import OneSubBool
from .optimized_div_simplifier import OptimizedDivisionSimplifier
from .recombine_split_halves import RecombineSplitHalves
from .remove_cascading_conversions import RemoveCascadingConversions
from .remove_const_insert import RemoveConstInsert
from .remove_cxx_destructor_calls import RemoveCxxDestructorCalls
from .remove_empty_if_body import RemoveEmptyIfBody
from .remove_fptag_nan_ite import RemoveFptagNanITE
from .remove_id_ac_d_flags import RemoveIdFlag
from .remove_int_fp_int_roundtrip import RemoveIntFPIntRoundTrip
from .remove_noop_conversions import RemoveNoopConversions
from .remove_redundant_and import RemoveRedundantAnds
from .remove_redundant_bitmasks import RemoveRedundantBitmasks
from .remove_redundant_conditional_jump import RemoveRedunCondJump, RemoveRedunCondJumpKeepCalls
from .remove_redundant_conversions import RemoveRedundantConversions
from .remove_redundant_derefs import RemoveRedundantDerefs
from .remove_redundant_insert import RemoveRedundantInsert
from .remove_redundant_ite import RedundantITE
from .remove_redundant_ite_branch import RemoveRedundantITEBranches
from .remove_redundant_ite_comparisons import RemoveRedundantITEComparisons
from .remove_redundant_negations import RemoveRedundantNegations
from .remove_redundant_nots import RemoveRedundantNots
from .remove_redundant_reinterprets import RemoveRedundantReinterprets
from .remove_redundant_shifts import RemoveRedundantShifts
from .remove_redundant_shifts_around_comparators import RemoveRedundantShiftsAroundComparators
from .remove_reinterprets_at_stores import RemoveReinterpretsAtStores
from .remove_unused_ndep import RemoveUnusedNdeps
from .rewrite_bit_extractions import RewriteBitExtractions
from .rewrite_conv_mul import RewriteConvMul
from .rewrite_cxx_operator_calls import RewriteCxxOperatorCalls
from .rewrite_mips_gp_loads import RewriteMipsGpLoads
from .rol_ror import RolRorRewriter
from .sar_to_signed_div import SarToSignedDiv
from .sbb_mask_to_ite import SbbMaskToITE
from .scaled_cmp_zero import ScaledCmpZero
from .shifted_cmp_zero import ShiftedCmpZero
from .shl_to_mul import ShlToMul
from .sign_bit_test import SignBitTest
from .sign_overflow_compare import ComplementCompare, OrderedOrEqual, SignOverflowCompare, SignOverflowCompareOfCopies
from .signed_mod_pow2 import SignedModPow2
from .simplify_pc_relative_loads import SimplifyPcRelativeLoads
from .single_bit_cond_to_boolexpr import SingleBitCondToBoolExpr
from .single_bit_xor import SingleBitXor
from .sse_bitwise_select import SSEBitwiseSelect
from .sse_movemask import SSEMoveMask
from .sse_scalar_lowering import SSEScalarLowering, SSEVectorConvertLowering
from .sse_vector_lane_lowering import SSEVectorLaneLowering
from .tidy_stack_addr import TidyStackAddr, TidyStackAddrExactAlignment
from .vector_rol_ror import VectorRolRorRewriter
from .vm_affine_cancel import AffineVVarCancel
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
from .vm_flags_word import ExpandMaskedFlagsWord
from .vm_insert_simplifier import VMInsertSimplifier
from .vm_low_bit_sum import LowBitOfSum
from .vm_protect_sub_as_not import VMPSubAsNot
from .vm_remainder_fixup import SignedRemainderFixup
from .x87_fp_logic_fold import X87FpLogicFold
from .x87_narrowing_store import X87NarrowingStore
from .xor_simplifications import XorSimplifications

ALL_PEEPHOLE_OPTS: list[Any] = [
    RemoveFptagNanITE,
    ADivConstAddAMulNDivConst,
    AMulConstDivShrConst,
    AShlConstSubA,
    AMulConstSubA,
    ASubADiv,
    ModuloSimplifier,
    ASubAShrConstShrConst,
    ARMCmpF,
    X87FpLogicFold,
    Bswap,
    BTRflagsMergeBitExtraction,
    CASIntrinsics,
    CoalesceSameCascadingIfs,
    ConcatSimplifier,
    ConstantDereferences,
    MagicDivisionSimplifier,
    OptimizedDivisionSimplifier,
    ExtendedByteAndMask,
    RemoveEmptyIfBody,
    RemoveRedundantITEBranches,
    SignedModPow2,
    SingleBitXor,
    ASubASubN,
    ConvASub0ShrAnd,
    EagerEvaluation,
    OneSubBool,
    BoolExprXor1,
    BitwiseOrToLogicalOr,
    RemoveConstInsert,
    RemoveRedundantBitmasks,
    RemoveRedundantDerefs,
    RemoveRedundantNots,
    RemoveRedundantReinterprets,
    RemoveReinterpretsAtStores,
    FloatConstBits,
    FloatCompareConstBits,
    RemoveRedundantShifts,
    RemoveRedundantShiftsAroundComparators,
    SimplifyBitwiseInserts,
    SimplifyMaskedInsert,
    SimplifyPcRelativeLoads,
    BasePointerOffsetAddN,
    BasePointerOffsetAndMask,
    RemoveRedundantConversions,
    RemoveCascadingConversions,
    ConvShlShr,
    RewriteMipsGpLoads,
    RemoveNoopConversions,
    RewriteBitExtractions,
    RemoveRedundantITEComparisons,
    SignBitTest,
    SingleBitCondToBoolExpr,
    SarToSignedDiv,
    TidyStackAddr,
    InvertNegatedLogicalConjunctionsAndDisjunctions,
    RolRorRewriter,
    VectorRolRorRewriter,
    CmpFFlagTests,
    CmpORDRewriter,
    CmpMaskedShift,
    CmpSubConst,
    CoalesceAdjacentShiftRights,
    ShlToMul,
    RecombineSplitHalves,
    RewriteCxxOperatorCalls,
    RemoveCxxDestructorCalls,
    KnownPatternCallInfo,
    RewriteConvMul,
    EvaluateConstConversions,
    RemoveRedundantInsert,
    RemoveIntFPIntRoundTrip,
    X87NarrowingStore,
    NarrowFPOperations,
    FPExactIdentities,
    SSEScalarLowering,
    SSEVectorConvertLowering,
    SSEVectorLaneLowering,
    SSEBitwiseSelect,
    SSEMoveMask,
    SbbMaskToITE,
]

MULTI_STMT_OPTS: list[type[PeepholeOptimizationMultiStmtBase]] = [
    v for v in ALL_PEEPHOLE_OPTS if issubclass(v, PeepholeOptimizationMultiStmtBase)
]
STMT_OPTS: list[type[PeepholeOptimizationStmtBase]] = [
    v for v in ALL_PEEPHOLE_OPTS if issubclass(v, PeepholeOptimizationStmtBase)
]
EXPR_OPTS: list[type[PeepholeOptimizationExprBase]] = [
    v for v in ALL_PEEPHOLE_OPTS if issubclass(v, PeepholeOptimizationExprBase)
]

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
    opts.insert(opts.index(ASubAShrConstShrConst) + 1, AndMaskPruning)
    opts += [v for v in VM_PEEPHOLE_OPTS if v not in opts]
    # optimizers that other modules appended to the default lists at import time
    replaced = (ConstantDereferences, BasePointerOffsetAndMask, TidyStackAddr)
    opts += [v for v in (*MULTI_STMT_OPTS, *STMT_OPTS, *EXPR_OPTS) if v not in opts and v not in replaced]
    return opts

__all__ = (
    "EXPR_OPTS",
    "MULTI_STMT_OPTS",
    "STMT_OPTS",
    "VM_PEEPHOLE_OPTS",
    "vm_peephole_optimizations",
    "with_vm_peepholes",
)
