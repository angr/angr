"""
The p-code languages of angr.

The SLEIGH files of the languages are in the `pcode/processors` directory of the angr-data package, which has the layout
of `pypcode/processors`.
"""

from __future__ import annotations

import angr_data
import pypcode

X86_LDEFS = angr_data.get_path("pcode", "processors", "x86", "data", "languages", "x86.ldefs")


def x86_language(bits: int) -> pypcode.ArchLanguage:
    """
    Return the x86 language of angr for 32-bit or 64-bit code.

    pypcode cannot lift code with the language, because angr-data does not ship the compiled .sla files.
    """
    language_id = f"x86:LE:{bits}:angr"
    for language in pypcode.Arch("x86", X86_LDEFS).languages:
        if language.id == language_id:
            return language
    raise ValueError(f"angr does not have an x86 language for {bits} bits")
