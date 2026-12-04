from __future__ import annotations

from angr.engines.vm_deobfuscation.context import existing_vm_context

from .constant_derefs import ConstantDereferences


class ReadOnlyConstantDereferences(ConstantDereferences):
    """
    This optimization only dereferences constant memory loads from read-only sections and the byte code regions of the
    VM. A blob may be a snapshot of writable memory, such as the process dump that a devirtualized VM body is
    decompiled from.
    """

    __slots__ = ()

    DEREF_BLOBS = False

    def _is_constant_memory(self, sec, addr: int, size: int) -> bool:
        # The byte code of a VM is in a writable section. The byte code is constant on the image pages that the
        # devirtualized function never stores to.
        ctx = existing_vm_context(self.project)
        regions = (ctx.byte_code_regions or ()) if ctx is not None else ()
        written = ctx.vm_written_image_pages if ctx is not None else None
        if (
            written is not None
            and any(lo <= addr and addr + size <= hi for lo, hi in regions)
            and not any(page in written for page in range(addr & ~0xFFF, addr + size, 0x1000))
        ):
            return True
        return super()._is_constant_memory(sec, addr, size)
