from __future__ import annotations

from . import deobfuscator
from .analysis import AnalysesHub, Analysis, register_analysis
from .backward_slice import BackwardSlice
from .binary_optimizer import BinaryOptimizer
from .bindiff import BinDiff
from .boyscout import BoyScout
from .callee_cleanup_finder import CalleeCleanupFinder
from .calling_convention import CallingConventionAnalysis, FactCollector
from .cdg import CDG
from .cfg import (
    CFG,
    CFGArchOptions,
    CFGConcreteExecution,
    CFGEmulated,
    CFGFast,
    CFGFastSoot,
    CFGVMDeobfuscation,
    EmulatedStackPointerTracker,
)
from .class_identifier import ClassIdentifier
from .code_tagging import CodeTagging
from .codecave import CodeCaveAnalysis
from .complete_calling_conventions import CompleteCallingConventionsAnalysis
from .congruency_check import CongruencyCheck
from .data_dep import DataDependencyGraphAnalysis
from .ddg import DDG
from .decompiler import BinaryDecompiler, Decompiler
from .disassembly import Disassembly
from .dominance_frontier import DominanceFrontier
from .fcp import FastConstantPropagation
from .find_objects_static import StaticObjectFinder
from .flirt import FlirtAnalysis
from .forward_analysis import ForwardAnalysis, visitors
from .identifier import Identifier
from .init_finder import InitializationFinder
from .language_detector import LanguageDetector
from .loop_analysis import LoopAnalysis
from .loop_unroller import LoopUnroller
from .loopfinder import LoopFinder
from .patchfinder import PatchFinderAnalysis
from .pathfinder import Pathfinder
from .propagator import PropagatorAnalysis
from .propagator_emulated import PropagatorEmulatedAnalysis
from .proximity_graph import ProximityGraphAnalysis
from .reaching_definitions import ReachingDefinitionsAnalysis
from .reassembler import Reassembler
from .s_liveness import SLivenessAnalysis
from .s_propagator import SPropagator, SPropagatorAnalysis
from .s_reaching_definitions import SReachingDefinitions, SReachingDefinitionsAnalysis
from .smc import SelfModifyingCodeAnalysis
from .soot_class_hierarchy import SootClassHierarchy
from .stack_pointer_tracker import StackPointerTracker
from .static_hooker import StaticHooker
from .symbolizer import Symbolizer
from .typehoon import Typehoon
from .unpacker import PackingDetector
from .variable_recovery import VariableRecovery, VariableRecoveryFast, VariableRecoverySSA
from .veritesting import Veritesting
from .vfg import VFG
from .vm_deobfuscation import VMDeobfuscation
from .vm_protected_functions import VMProtectedFunctionsAnalysis
from .vsa_ddg import VSA_DDG
from .vtable import VtableFinder
from .xrefs import XRefsAnalysis

__all__ = (
    "CDG",
    "CFG",
    "DDG",
    "VFG",
    "VMDeobfuscation",
    "VMProtectedFunctionsAnalysis",
    "VSA_DDG",
    "AnalysesHub",
    "Analysis",
    "BackwardSlice",
    "BinDiff",
    "BinaryDecompiler",
    "BinaryOptimizer",
    "BoyScout",
    "CFGArchOptions",
    "CFGConcreteExecution",
    "CFGEmulated",
    "CFGFast",
    "CFGFastSoot",
    "CFGVMDeobfuscation",
    "EmulatedStackPointerTracker",
    "CalleeCleanupFinder",
    "CallingConventionAnalysis",
    "ClassIdentifier",
    "CodeCaveAnalysis",
    "CodeTagging",
    "CompleteCallingConventionsAnalysis",
    "CongruencyCheck",
    "DataDependencyGraphAnalysis",
    "Decompiler",
    "Disassembly",
    "DominanceFrontier",
    "FactCollector",
    "FastConstantPropagation",
    "FlirtAnalysis",
    "ForwardAnalysis",
    "Identifier",
    "InitializationFinder",
    "LanguageDetector",
    "LoopAnalysis",
    "LoopFinder",
    "LoopUnroller",
    "PackingDetector",
    "PatchFinderAnalysis",
    "Pathfinder",
    "PropagatorAnalysis",
    "PropagatorEmulatedAnalysis",
    "ProximityGraphAnalysis",
    "ReachingDefinitionsAnalysis",
    "Reassembler",
    "SLivenessAnalysis",
    "SPropagator",
    "SPropagatorAnalysis",
    "SReachingDefinitions",
    "SReachingDefinitionsAnalysis",
    "SelfModifyingCodeAnalysis",
    "SootClassHierarchy",
    "StackPointerTracker",
    "StaticHooker",
    "StaticObjectFinder",
    "Symbolizer",
    "Typehoon",
    "VariableRecovery",
    "VariableRecoveryFast",
    "VariableRecoverySSA",
    "Veritesting",
    "VtableFinder",
    "XRefsAnalysis",
    "deobfuscator",
    "register_analysis",
    "visitors",
)
