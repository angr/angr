"""
The optimization passes that the stock presets gain under `vm_deobfuscation`.
"""

from __future__ import annotations

from .presets.vm import VM_PRESET_OPTIMIZATION_PASSES, vm_preset

__all__ = ("VM_PRESET_OPTIMIZATION_PASSES", "vm_preset")
