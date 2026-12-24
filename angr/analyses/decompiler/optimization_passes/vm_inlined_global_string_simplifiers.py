"""
The inlined string copy simplifiers that run on devirtualized VM bodies.
"""

from __future__ import annotations

from .inlined_strcpy_simplifier import InlinedStrcpySimplifier
from .inlined_wcscpy_simplifier import InlinedWcscpySimplifier


class InlinedGlobalStrcpySimplifier(InlinedStrcpySimplifier):
    """
    InlinedStrcpySimplifier that only handles concrete destination addresses.
    We use it on devirtualized code, where frame stores hold VM constants.
    """

    ONLY_GLOBAL_DESTINATIONS = True
    _fold_global_stores = True
    NAME = "Simplify inlined strcpy to globals"


class InlinedGlobalWcscpySimplifier(InlinedWcscpySimplifier):
    """
    InlinedWcscpySimplifier that only handles concrete destination addresses.
    We use it on devirtualized code, where frame stores hold VM constants.
    """

    ONLY_GLOBAL_DESTINATIONS = True
    _fold_global_stores = True
    NAME = "Simplify inlined wcscpy to globals"
