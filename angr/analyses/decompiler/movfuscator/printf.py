"""The subset of i386 printf directives with a single word per argument."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from .tables import Unsupported

_SPEC = re.compile(r"%([-+ #0]*)([0-9]{0,6})(?:\.([0-9]{0,6}))?([lzt]?)([diuoxXsc])")


@dataclass(frozen=True, slots=True)
class Field:
    """One supported conversion consuming a single i386 stack slot."""

    kind: str
    flags: str = ""
    width: str = ""
    precision: int | None = None

    def formatted_value(self, value: str) -> ast.FormattedValue:
        """Format a pure expression using a validated, literal directive."""
        spec = "<" if "-" in self.flags else ">" if self.kind in "sc" and self.width else ""
        specs: list[ast.expr]
        if self.kind in "sc":
            precision = f".{self.precision}" if self.precision is not None else ""
            specs = [ast.Constant(spec + self.width + precision)]
        elif self.kind in "diu" and not self.flags and not self.width:
            specs = []
        else:
            spec += "+" if "+" in self.flags else " " if " " in self.flags else ""
            specs = [ast.Constant(spec)]
            # C suppresses an alternate hex prefix on zero.
            if "#" in self.flags:
                prefix = ast.parse(f"'#' if {value} else ''", mode="eval").body
                specs.append(ast.FormattedValue(prefix, -1))
            padding = "0" if "0" in self.flags and "-" not in self.flags else ""
            specs.append(ast.Constant(padding + self.width + ("d" if self.kind in "diu" else self.kind)))
        fmt = ast.JoinedStr(specs) if any(not isinstance(s, ast.Constant) or s.value for s in specs) else None
        return ast.FormattedValue(ast.parse(value, mode="eval").body, -1, fmt)


def parse_format(text: str) -> tuple[str | Field, ...]:
    """Reject the entire call if the layout or conversion is unsupported."""
    parts: list[str | Field] = []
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
            raise Unsupported("unsupported printf format")
        flags, width, precision, length, kind = match.groups()
        if int(width or 0) > 4096 or int(precision or 0) > 4096:
            raise Unsupported("excessive printf field width or precision")
        if kind in "sc":
            if length or flags.strip("-") or (kind == "c" and precision is not None):
                raise Unsupported("unsupported character or string directive")
        elif (
            precision is not None
            or ("#" in flags and kind not in "xX")
            or (kind in "uoxX" and any(flag in flags for flag in "+ "))
        ):
            raise Unsupported("unsupported integer directive")
        parts.append(Field(kind, flags, width, int(precision or "0") if precision is not None else None))
        offset = match.end()
    return tuple(parts)
