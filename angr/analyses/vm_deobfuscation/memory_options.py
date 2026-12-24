"""
The state options that select the memory classes of VM deobfuscation.

A state with a `TOP_LIST_*` option gets `TopListPagesMemory` as its memory or its register file. The TOP function
of the plugin comes from the analysis that the option names.
"""

from __future__ import annotations

from angr import sim_options as o
from angr.analyses.propagator_emulated.propagator_emulated import PropagatorState as ConstantPropagationState
from angr.analyses.symbolizer.symbolizer import PropagatorState as SymbolizerState
from angr.engines.vm_deobfuscation.memory import TopListPagesMemory
from angr.sim_state import SimState

SimState.register_default("top_list_memory", TopListPagesMemory)

# the constant propagation options take precedence over the symbolizer options, so we register them first
SimState.register_memory_option(
    o.TOP_LIST_MEMORY_CONSTANT_PROP, "top_list_memory", top_func=ConstantPropagationState.top
)
SimState.register_memory_option(o.TOP_LIST_MEMORY_SYMBOLIZER, "top_list_memory", top_func=SymbolizerState.top)
SimState.register_memory_option(
    o.TOP_LIST_REGISTERS_CONSTANT_PROP, "top_list_memory", registers=True, top_func=ConstantPropagationState.top
)
SimState.register_memory_option(
    o.TOP_LIST_REGISTERS_SYMBOLIZER, "top_list_memory", registers=True, top_func=SymbolizerState.top
)
