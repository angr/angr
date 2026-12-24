from __future__ import annotations

from .remove_redundant_conversions import RemoveRedundantConversions


class RemoveRedundantConversionsOfProvenWidths(RemoveRedundantConversions):
    """
    RemoveRedundantConversions for devirtualized VM bodies.
    We do not fold a zero-extension of an operation on narrowed operands unless the operands are known to be small,
    because VM handlers add 16-bit halves of unrelated values.
    """

    __slots__ = ()

    FOLD_UNPROVEN_ZERO_EXTENSIONS = False
