"""Shared parser for supported native printf directives."""

from __future__ import annotations

import re
from dataclasses import dataclass

_SPEC = re.compile(r"%([-+ #0]*)([0-9]*)(?:\.([0-9]*))?(hh|ll|[hljztL])?([diuoxXfFeEgGsc])")


@dataclass(frozen=True)
class Field:
    """One printf conversion with its flags, width, precision, and length modifier."""

    flags: str
    width: str
    precision: int | None
    length: str
    kind: str


def parse_format(text):
    """Parse complete C formats with fixed field widths and precisions."""
    parts = []
    offset = 0
    while offset < len(text):
        end = text.find("%", offset)
        if end < 0:
            parts.append(text[offset:])
            break
        if end > offset:
            parts.append(text[offset:end])
        if text.startswith("%%", end):
            parts.append("%")
            offset = end + 2
            continue
        match = _SPEC.match(text, end)
        if match is None:
            return None
        flags, width, precision, length, kind = match.groups()
        if len(width) > 6 or (precision is not None and len(precision) > 6):
            return None
        precision = int(precision or "0") if precision is not None else None
        length = length or ""
        if kind in "diuoxX":
            if length == "L" or ("#" in flags and kind not in "oxX"):
                return None
            if kind in "uoxX" and any(flag in flags for flag in "+ "):
                return None
        elif kind in "sc":
            if length or any(flag != "-" for flag in flags) or (kind == "c" and precision is not None):
                return None
        elif length not in {"", "l"}:
            return None
        parts.append(Field(flags, width, precision, length, kind))
        offset = match.end()
    return parts
