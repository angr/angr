"""Static recovery of the entry point of table-driven i386 MOV programs."""

from __future__ import annotations

from capstone import CsError

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.decompiler.structured_codegen.base import InstructionMapping, PositionMapping

from .codegen import render
from .lifter import Lifter
from .tables import Unsupported


class MovfuscatorDecompiler(Analysis):
    """
    Recover approximate Python for a MOVfuscator program from its ELF entry point.

    This analysis follows the original instruction stream without running the executable.
    It does not require a CFG. Unsupported operations and exhausted budgets produce a
    diagnostic instead of a partial program.

    :param max_instructions: Maximum number of instructions interpreted across all paths.
    :ivar text:             Python source for the complete recovered program, or None on failure.
    :ivar reason:           Explanation if recovery failed, or None on success.
    :ivar map_addr_to_pos:  Native instruction addresses to source offsets, when successful.
    :ivar map_pos_to_addr:  Generated lines to their originating instruction addresses.
    """

    def __init__(self, *, max_instructions: int = 1_000_000):
        if not isinstance(max_instructions, int) or max_instructions < 1:
            raise ValueError("max_instructions must be positive")
        self.text: str | None = None
        self.reason: str | None = None
        self.map_addr_to_pos: InstructionMapping | None = None
        self.map_pos_to_addr: PositionMapping | None = None
        try:
            body = Lifter(self.project, max_instructions=max_instructions).lift()
            self.text, self.map_addr_to_pos, self.map_pos_to_addr = render(body, self.project.entry)
        except Unsupported as exc:
            self.reason = str(exc)
        except KeyError as exc:
            self.reason = f"unresolved memory or control flow at {exc}"
        except (CsError, UnicodeDecodeError, SyntaxError, RecursionError) as exc:
            self.reason = f"cannot represent the entry point: {exc}"


AnalysesHub.register_default("MovfuscatorDecompiler", MovfuscatorDecompiler)
