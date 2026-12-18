# pylint:disable=too-many-boolean-expressions
from __future__ import annotations

import logging
from itertools import count

from angr.ailment.block import Block
from angr.ailment.expression import Const
from angr.ailment.statement import Jump
from angr.analyses.decompiler.utils import update_jump_target_idx
from angr.knowledge_plugins.cfg import IndirectJumpType

from .optimization_pass import OptimizationPass, OptimizationPassStage

_l = logging.getLogger(name=__name__)


class SwitchReusedEntryRewriter(OptimizationPass):
    """
    For each switch-case construct (identified by jump tables), rewrite the entry into a goto block when we detect
    situations where an entry node is reused by edges in switch-case constructs that are not the current one. This code
    reuse is usually caused by compiler code deduplication.

    The `max_entry_reuse_count` parameter controls the maximum number of times an entry can be reused in different jump
    tables in the same function; exceeding this threshold probably indicates that the jump table recovery is incorrect
    and thus creating jump tables with too many duplicate entries.

    The `max_reused_entries` parameter controls the maximum number of reused entries that can be found in a function
    before aborting this optimization.
    """

    ARCHES = None
    PLATFORMS = None
    # the goto nodes have no edge to the entry node, so data-flow passes running after this rewrite would treat
    # whatever a head computes for the entry as dead
    STAGE = OptimizationPassStage.BEFORE_REGION_IDENTIFICATION
    NAME = "Rewrite switch-case entry nodes with multiple predecessors into goto statements."
    DESCRIPTION = (__doc__ or "").strip()

    def __init__(self, *args, max_entry_reuse_count: int = 10, max_reused_entries: int = 20, **kwargs):
        super().__init__(*args, **kwargs)

        self.node_idx = count(start=self._scratch.get("node_idx", 1))
        self.max_entry_reuse_count = max_entry_reuse_count
        self.max_reused_entries = max_reused_entries

        self.analyze()

        self._scratch["node_idx"] = next(self.node_idx)

    def _check(self):
        jumptables = self.kb.cfgs.get_most_accurate().jump_tables
        switch_jump_block_addrs = {
            jumptable.addr
            for jumptable in jumptables.values()
            if jumptable.type
            in {IndirectJumpType.Jumptable_AddressComputed, IndirectJumpType.Jumptable_AddressLoadedFromMemory}
        }
        jump_node_addrs = self._func.block_addrs_set.intersection(switch_jump_block_addrs)
        if not jump_node_addrs:
            return False, None

        def dispatches(node: Block) -> bool:
            # earlier passes may have folded a jump-table block's jump into a direct jump; it no longer dispatches
            last = node.statements[-1] if node.statements else None
            return node.addr in switch_jump_block_addrs and not (
                isinstance(last, Jump) and isinstance(last.target, Const)
            )

        # ensure each jump table entry node has only one predecessor
        reused_entries: dict[Block, set[Block]] = {}
        for jumptable in jumptables.values():
            for entry_addr in sorted(set(jumptable.jumptable_entries)):
                entry_nodes = self._get_blocks(entry_addr)
                for entry_node in entry_nodes:
                    if entry_node not in self._graph:
                        # an earlier pass of this stage, such as DeadblockRemover, removed it
                        continue
                    preds = list(self._graph.predecessors(entry_node))
                    if len(preds) > 1:
                        non_current_jumptable_preds = [pred for pred in preds if pred.addr != jumptable.addr]
                        if any(dispatches(p) for p in non_current_jumptable_preds):
                            reused_entries[entry_node] = {pred for pred in preds if dispatches(pred)}

        if not reused_entries:
            return False, None

        # check if the number of reused entries exceeds the maximum allowed
        if len(reused_entries) > self.max_reused_entries:
            _l.debug(
                "The number of reused entries (%d) exceeds the maximum allowed count of %d. Give up on this function.",
                len(reused_entries),
                self.max_reused_entries,
            )
            return False, None
        # check if any entry is reused more than the maximum allowed
        for entry_node, pred_nodes in reused_entries.items():
            if len(pred_nodes) > self.max_entry_reuse_count:
                _l.debug(
                    "Entry node %s is reused more than the maximum allowed count of %d. Give up on this function.",
                    entry_node,
                    self.max_entry_reuse_count,
                )
                return False, None

        cache = {"reused_entries": reused_entries}
        return True, cache

    def _analyze(self, cache=None):
        reused_entries: dict[Block, set[Block]] = cache["reused_entries"]
        out_graph = None

        for entry_node, pred_nodes in reused_entries.items():
            # we assign the entry node to the predecessor with the lowest address
            sorted_pred_nodes = sorted(pred_nodes, key=lambda x: (x.addr, x.idx))

            # earlier passes may have copied blocks at this address already
            used_idx = {node.idx for node in self._graph if node.addr == entry_node.addr}
            for head_node in sorted_pred_nodes[1:]:
                # create the new goto node
                goto_stmt = Jump(
                    self.manager.next_atom(),
                    Const(
                        self.manager.next_atom(),
                        entry_node.addr,
                        self.project.arch.bits,
                        ins_addr=entry_node.addr,
                    ),
                    target_idx=entry_node.idx,
                    ins_addr=entry_node.addr,
                )
                goto_idx = next(self.node_idx)
                while goto_idx in used_idx:
                    goto_idx = next(self.node_idx)
                goto_node = Block(
                    entry_node.addr,
                    0,
                    statements=[goto_stmt],
                    idx=goto_idx,
                )

                if out_graph is None:
                    out_graph = self._graph
                out_graph.remove_edge(head_node, entry_node)
                out_graph.add_edge(head_node, goto_node)
                update_jump_target_idx(head_node, entry_node.addr, entry_node.idx, goto_node.idx)
                # we are virtualizing these edges, so we don't need to add the edge from goto_node to the entry_node.
                # head_node still reaches entry_node through goto_node, so it stays a source of entry_node's phis

        self.out_graph = out_graph
