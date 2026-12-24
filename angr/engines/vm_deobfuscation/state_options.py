"""
The state options of VM deobfuscation.

Every state that VM deobfuscation creates or receives gets `VM_DEOBFUSCATION_STATE_OPTIONS`.
New state options of VM deobfuscation go into these sets.
"""

from __future__ import annotations

from angr import sim_options as o

from .context import knob

# the state options that a state only has while the analysis runs
VM_RUN_STATE_OPTIONS = frozenset({o.DROP_FALSE_CONSTRAINTS, o.NO_CALLSTACK_MANAGEMENT})

# the state options that change how a state is executed
VM_EXECUTION_STATE_OPTIONS = VM_RUN_STATE_OPTIONS | {o.SYMBOLIZE_FLAGS_ON_SYMBOLIC_CC_OP}

VM_DEOBFUSCATION_STATE_OPTIONS = VM_EXECUTION_STATE_OPTIONS | {
    o.REPLACEMENT_SOLVER_IGNORE_ANNOTATIONS,
    o.FRESH_SOLVER_FOR_SINGLE_EVAL,
    o.PACKED_BATCH_EVAL,
}

_KEPT_ON_MODE_CHANGE = VM_EXECUTION_STATE_OPTIONS | {o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS}


def vm_deobfuscation_state_options(project) -> frozenset[str]:
    """
    Get the state options of the states that VM deobfuscation creates for `project`.
    """
    if knob(project, "vm_deob_clobber_volatile"):
        return VM_DEOBFUSCATION_STATE_OPTIONS | {o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS}
    return VM_DEOBFUSCATION_STATE_OPTIONS


def set_state_mode(state, mode: str) -> None:
    """
    Set the mode of a state. `SimState.set_mode` resets the options of the state, so we add the execution options of
    VM deobfuscation back.
    """
    kept = [option for option in _KEPT_ON_MODE_CHANGE if option in state.options]
    state.set_mode(mode)
    state.options.update(kept)
