from __future__ import annotations

from angr.engines.vex.light import VEXMixin


class VMPointerTrackingMixin(VEXMixin):
    """
    An engine mixin that tracks the virtual instruction pointer of a virtual machine during execution.
    """
