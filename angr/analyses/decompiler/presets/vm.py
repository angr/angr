"""
The decompilation preset for devirtualized VM bodies.
"""

from __future__ import annotations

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


__all__ = ("VM_PRESET_OPTIMIZATION_PASSES", "VMDecompilationPreset", "preset_vm", "vm_preset")
