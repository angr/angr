"""
Range checks for the addresses that the native stores of knowledge base plugins use as keys.
"""

from __future__ import annotations

from typing import TypeGuard

# The native stores use u64 addresses as keys
MAX_ADDR = (1 << 64) - 1


def is_native_addr(addr: object) -> TypeGuard[int]:
    """
    Check whether an address is an int in the u64 range of the native stores.
    """
    return isinstance(addr, int) and 0 <= addr <= MAX_ADDR


def addr_overflow(addr: object) -> int:
    """
    Check whether an address is outside the u64 range of the native stores.

    :return: -1 if `addr` is a negative int. 1 if `addr` is an int above `MAX_ADDR`. 0 otherwise.
    """
    if isinstance(addr, int):
        if addr < 0:
            return -1
        if addr > MAX_ADDR:
            return 1
    return 0


def clamp_irange(
    minimum, maximum, inclusive: tuple[bool, bool]
) -> tuple[int | None, int | None, tuple[bool, bool]] | None:
    """
    Restrict the bounds of `SortedDict.irange` to the u64 range of the native stores.

    :return: The restricted bounds, or None if the bounds do not include any address in the u64 range.
    """
    lo, hi = addr_overflow(minimum), addr_overflow(maximum)
    if lo > 0 or hi < 0:
        return None
    if lo:
        minimum, inclusive = None, (True, inclusive[1])
    if hi:
        maximum, inclusive = None, (inclusive[0], True)
    return minimum, maximum, inclusive


__all__ = ("MAX_ADDR", "addr_overflow", "clamp_irange", "is_native_addr")
