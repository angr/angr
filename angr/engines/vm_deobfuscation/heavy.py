from __future__ import annotations

from angr.engines.vex.heavy.heavy import HeavyVEXMixin, SimStateStorageMixin


class VMStateStorageMixin(SimStateStorageMixin):
    """
    An engine mixin that adjusts the memory loads and stores of the state for VM deobfuscation.
    """


class VMHeavyMixin(HeavyVEXMixin):
    """
    An engine mixin that adjusts block lifting and dirty calls for VM deobfuscation.
    """
