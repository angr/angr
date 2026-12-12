from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SimplificationOptions:
    """
    Options that Clinic, AILSimplifier and optimization passes share.

    :ivar propagate_stack_addresses:    Propagate stack addresses to their uses.
    :ivar keep_referenced_arg_copies:   Keep a stack copy of an argument register when the address of the stack copy
                                        is taken.
    :ivar propagate_flag_bits:          Propagate single bits of flags words into the conditions of conditional jumps.
    :ivar computed_frame_reads:         Treat reads through computed frame addresses as uses of stack variables.
    :ivar keep_flags_thunk_operands:    Keep a call result that a flags thunk reads as a variable.
    :ivar returns_read_globals:         Treat a return as a read of every global variable.
    :ivar rewrite_flags_all:            Rewrite the ccalls that compute a whole flags word.
    :ivar refine_dead_cycles:           Follow cycles of dead definitions through temporaries. Keep the cycles that pass
                                        through calls, dirty helpers with side effects, or frame reads.
    :ivar flatten_guard_chains:         Structure a chain of guards that jump to the same target as consecutive if
                                        statements when an optimization pass structures the graph.
    """

    propagate_stack_addresses: bool = False
    keep_referenced_arg_copies: bool = False
    propagate_flag_bits: bool = False
    computed_frame_reads: bool = False
    keep_flags_thunk_operands: bool = False
    returns_read_globals: bool = False
    rewrite_flags_all: bool = False
    refine_dead_cycles: bool = False
    flatten_guard_chains: bool = False


DEFAULT_SIMPLIFICATION_OPTIONS = SimplificationOptions()
