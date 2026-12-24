from __future__ import annotations

from .basic import preset_basic
from .fast import preset_fast
from .full import preset_full
from .malware import preset_malware
from .preset import DecompilationPreset
from .vm import preset_vm

DECOMPILATION_PRESETS = {
    "fast": preset_fast,
    "full": preset_full,
    "basic": preset_basic,
    "malware": preset_malware,
    "vm": preset_vm,
    "default": preset_fast,
}


__all__ = (
    "DECOMPILATION_PRESETS",
    "DecompilationPreset",
)
