"""
The optimization passes that the stock presets gain under `vm_deobfuscation`.
"""

from __future__ import annotations

from .optimization_passes import DuplicateBranchMerger, ReturnDeduplicator
from .presets import DecompilationPreset

# Each pass runs right after the preset pass that it is paired with.
VM_PRESET_OPTIMIZATION_PASSES = {
    DuplicateBranchMerger: ReturnDeduplicator,
}


def vm_preset(preset: DecompilationPreset) -> DecompilationPreset:
    """
    Return the preset that a VM deobfuscation run uses in place of `preset`.

    A preset that lacks the pass a VM pass is paired with does not gain the VM pass.
    """
    passes = list(preset.opt_passes)
    for vm_pass, after in VM_PRESET_OPTIMIZATION_PASSES.items():
        if vm_pass not in passes and after in passes:
            passes.insert(passes.index(after) + 1, vm_pass)
    if passes == preset.opt_passes:
        return preset
    return DecompilationPreset(preset.name, passes)
