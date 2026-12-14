"""Static MOVfuscator recovery using angr's native C backend."""

from __future__ import annotations

import networkx

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.decompiler.notes import DecompilationNote
from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator
from angr.analyses.decompiler.structurer_nodes import SequenceNode
from angr.analyses.decompiler.variable_map import VariableMap
from angr.enums import Flavors

from . import DEFAULT_MAX_INSTRUCTIONS
from .ail import AILBuilder
from .graph import to_graph
from .lifter import Program, lift_entry
from .tables import Unsupported


class MovfuscatorDecompiler(Analysis):
    """
    Recover C pseudocode from a table-driven i386 ELF entry without running CFGFast.

    :param max_instructions: Shared limit on interpreted instructions across all paths.
    :param codegen_options:  Display options for the regular C code generator.
    :ivar seq_node:          Structured AIL for the recovered program, if successful.
    :ivar ail_graph:         AIL control-flow graph, with jumps and explicit loop back edges.
    :ivar codegen:           Normal C code generator, including native address mappings.
    :ivar reason:            Diagnostic when a complete program could not be recovered.
    """

    def __init__(self, *, max_instructions: int = DEFAULT_MAX_INSTRUCTIONS, codegen_options: dict | None = None):
        if type(max_instructions) is not int or max_instructions < 1:
            raise ValueError("max_instructions must be a positive integer")
        self.codegen: CStructuredCodeGenerator | None = None
        self.seq_node: SequenceNode | None = None
        self.ail_graph: networkx.DiGraph | None = None
        self.variable_map: VariableMap | None = None
        self.program: Program | None = None
        self.reason: str | None = None
        try:
            program = lift_entry(self.project, max_instructions=max_instructions)
            builder = AILBuilder(self.project)
            func, args, seq = builder.lower(program)
            graph = to_graph(seq, builder.ids)
        except (Unsupported, RecursionError) as exc:
            self.reason = str(exc)
            return

        options = dict(codegen_options or {})
        formats = builder.const_formats
        formats.update(options.pop("const_formats", None) or {})
        note = DecompilationNote(
            "movfuscator",
            "MOVfuscator",
            "Approximate entry behavior. Short reads and uninitialized bytes are simplified.",
        )
        self.codegen = self.project.analyses[CStructuredCodeGenerator].prep(kb=builder.kb, fail_fast=True)(
            func,
            seq,
            func_args=args,
            ail_graph=graph,
            flavor=Flavors.DEFAULT_FLAVOR,
            variable_map=builder.variable_map,
            const_formats=formats,
            notes={note.key: note},
            **options,
        )
        self.seq_node = seq
        self.ail_graph = graph
        self.variable_map = builder.variable_map
        self.program = program

    @property
    def text(self) -> str | None:
        """The current C pseudocode, or None if recovery was incomplete."""
        return self.codegen.text if self.codegen is not None else None


AnalysesHub.register_default("MovfuscatorDecompiler", MovfuscatorDecompiler)
