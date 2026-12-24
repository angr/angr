"""
Semantic verification of a simplified VEX graph.

Semantic verification executes the simplified VEX graph of a devirtualized function on one concrete input, so that
a caller can compare the final state against a reference run of the original function.
Semantic verification covers the VEX graph before decompilation. It does not cover the AIL graph or the decompiled
code.

The caller must supply the simplified graph, the node where execution starts, and a concrete state at this node as
the `input_state` of the node. The exits of each block must carry the block IDs of their targets, which is the case
for the graphs that VMDeobfuscation builds. Semantic verification does not compare anything.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from angr.analyses.cfg.cfg_vm_deobfuscation import DataSensitiveEngine
from angr.errors import AngrAnalysisError

if TYPE_CHECKING:
    import networkx

    from angr.analyses.cfg.vm_cfg_node import VMCFGENode
    from angr.project import Project
    from angr.sim_state import SimState


def walk_simplified_graph(
    project: Project, graph: networkx.DiGraph, start_node: VMCFGENode, opt_level: int = 1
) -> SimState:
    """
    Execute the blocks of a simplified VEX graph from `start_node` until the state leaves the graph. Each executed
    node keeps its last input state in `input_state` and its last successor states in `final_states`.

    :param project:     The project of the graph.
    :param graph:       The simplified VEX graph.
    :param start_node:  The node where execution starts. Its `input_state` is the state to execute.
    :param opt_level:   The VEX optimization level of the engine.
    :return:            The state after the last executed node.
    """
    engine = DataSensitiveEngine(project=project)
    node = start_node
    state = node.input_state
    state.globals["cur_block_id"] = node.block_id

    while node is not None:
        node.input_state = state
        jumpkind = node.irsb.jumpkind if node.irsb else "Ijk_Boring"
        successors = engine.process(state, opt_level=opt_level, jumpkind=jumpkind, irsb=node.irsb).successors
        if len(successors) != 1:
            raise AngrAnalysisError(f"Expected one successor state of {node!r}, got {len(successors)}.")
        state = successors[0]
        node.final_states = successors

        # The engine takes the block ID of the next node from the exit. We prefer a successor node at the address
        # of the state, because the block ID of an indirect exit may be wrong.
        for succ_node in graph.successors(node):
            if succ_node.addr == state.addr:
                state.globals["cur_block_id"] = succ_node.block_id
        block_id = state.globals["cur_block_id"]
        node = next((succ_node for succ_node in graph.successors(node) if succ_node.block_id == block_id), None)

    return state
