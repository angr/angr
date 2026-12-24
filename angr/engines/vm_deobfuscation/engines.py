from __future__ import annotations

from angr.engines import UberEngine

from .heavy import VMHeavyMixin, VMStateStorageMixin
from .vip_finder import VMPointerTrackingMixin


class PushanUberEngine(UberEngine, VMHeavyMixin, VMStateStorageMixin, VMPointerTrackingMixin):  # pylint:disable=abstract-method
    """
    The default execution engine of angr with the VM deobfuscation mixins.
    """
