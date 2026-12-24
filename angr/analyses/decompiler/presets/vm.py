"""
The decompilation preset for devirtualized VM bodies.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from angr.analyses.decompiler.optimization_passes import (
    VM_FIRST_OPTIMIZATION_PASSES,
    VM_OPTIMIZATION_PASSES,
    DuplicateBranchMerger,
    InlinedMemcpySimplifier,
    InlinedMemcpySimplifierLate,
    InlinedMemsetSimplifier,
    InlinedMemsetSimplifierLate,
    InlinedStrcpySimplifier,
    InlinedStrcpySimplifierLate,
    InlinedWcscpySimplifier,
    InlinedWcscpySimplifierLate,
    ReturnDeduplicator,
)
from angr.analyses.decompiler.optimization_passes.optimization_pass import BaseOptimizationPass
from angr.analyses.decompiler.peephole_optimizations.vm import (
    vm_pass_peephole_optimizations,
    vm_peephole_optimizations,
)
from angr.analyses.decompiler.simplification_options import SimplificationOptions
from angr.engines.vm_deobfuscation.context import vm_entry_sp_alignment

from .fast import preset_fast
from .preset import DecompilationPreset

# Each pass runs right after the preset pass that it is paired with.
VM_PRESET_OPTIMIZATION_PASSES = {
    DuplicateBranchMerger: ReturnDeduplicator,
}

# A devirtualized body stores VM constants to its frame. We do not turn these stores into string or memory calls,
# because the calls outlive stack dead-store elimination.
VM_SKIPPED_OPTIMIZATION_PASSES = (
    InlinedMemcpySimplifier,
    InlinedMemcpySimplifierLate,
    InlinedMemsetSimplifier,
    InlinedMemsetSimplifierLate,
    InlinedStrcpySimplifier,
    InlinedStrcpySimplifierLate,
    InlinedWcscpySimplifier,
    InlinedWcscpySimplifierLate,
)

# VM handlers copy the stack pointer into scratch registers and compute the stack pointer from them again
VM_SP_TRACKER_EXTRA_REGS = {
    "AMD64": ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
    "X86": ("eax", "ebx", "ecx", "edx", "esi", "edi"),
}

VM_SIMPLIFICATION_OPTIONS = (
    "propagate_stack_addresses",
    "keep_referenced_arg_copies",
    "propagate_flag_bits",
    "computed_frame_reads",
    "keep_flags_thunk_operands",
    "returns_read_globals",
    "rewrite_flags_all",
    "refine_dead_cycles",
)


class VMDecompilationPreset(DecompilationPreset):
    """
    The preset that a VM deobfuscation run uses in place of a stock preset.
    """

    def __init__(self, name: str, base: DecompilationPreset):  # pylint:disable=super-init-not-called
        self.name = name
        self.base = base

    @property
    def opt_passes(self) -> list[type[BaseOptimizationPass]]:
        # other modules append passes to the stock presets at import time, so we derive the list on each use
        passes = list(self.base.opt_passes)
        # a preset that lacks the pass a VM pass is paired with does not gain the VM pass
        for vm_pass, after in VM_PRESET_OPTIMIZATION_PASSES.items():
            if vm_pass not in passes and after in passes:
                passes.insert(passes.index(after) + 1, vm_pass)
        passes = [p for p in passes if p not in VM_SKIPPED_OPTIMIZATION_PASSES]
        passes += [p for p in VM_OPTIMIZATION_PASSES if p not in passes]
        passes = [*VM_FIRST_OPTIMIZATION_PASSES, *(p for p in passes if p not in VM_FIRST_OPTIMIZATION_PASSES)]
        return passes

    def with_required_passes(self, passes: list[type[BaseOptimizationPass]]) -> list[type[BaseOptimizationPass]]:
        return [*VM_FIRST_OPTIMIZATION_PASSES, *(p for p in passes if p not in VM_FIRST_OPTIMIZATION_PASSES)]

    def get_late_ssa_hook(self) -> Callable[[Any], None] | None:
        from angr.analyses.decompiler.vm_deobfuscation_simplifier import (  # pylint:disable=import-outside-toplevel
            vm_deobfuscation_stage,
        )

        return vm_deobfuscation_stage

    def get_default_options(self, project) -> list[tuple[str, Any]]:
        return [
            ("vm_deobfuscation", True),
            # a devirtualized VM body has many dead stack stores that the deobfuscator could not remove at the VEX level
            ("remove_dead_memdefs", True),
            # frame slots that the VM accesses through its own stack pointer never become stack variables
            ("stack_dead_store_elimination", True),
            # devirtualized VM code accesses its frame beyond the bounds of any C object
            ("frame_store_reach", "side"),
            ("dephi_sized_copies", True),
            *((param, True) for param in VM_SIMPLIFICATION_OPTIONS),
            ("retarget_stale_jumps", True),
            ("seed_initial_values", True),
            ("widen_narrow_stack_types", True),
            ("one_array_type_per_stack_variable", True),
            ("entry_sp_alignment", vm_entry_sp_alignment(project)),
            ("sp_tracker_extra_regs", VM_SP_TRACKER_EXTRA_REGS.get(project.arch.name, ())),
            ("flatten_guard_chains", True),
        ]

    def get_peephole_optimizations(self) -> list[type] | None:
        return vm_peephole_optimizations()

    def get_pass_peephole_optimizations(self) -> list[type] | None:
        return vm_pass_peephole_optimizations()


def vm_preset(preset: DecompilationPreset) -> DecompilationPreset:
    """
    Return the preset that a VM deobfuscation run uses in place of `preset`.
    """
    if isinstance(preset, VMDecompilationPreset):
        return preset
    return VMDecompilationPreset(preset.name, preset)


preset_vm = VMDecompilationPreset("vm", preset_fast)


def vm_simplification_options() -> SimplificationOptions:
    """
    Return the simplification options of VM deobfuscation runs.
    """
    return SimplificationOptions(**dict.fromkeys(VM_SIMPLIFICATION_OPTIONS, True), flatten_guard_chains=True)


__all__ = (
    "VM_PRESET_OPTIMIZATION_PASSES",
    "VMDecompilationPreset",
    "preset_vm",
    "vm_preset",
    "vm_simplification_options",
)
