from __future__ import annotations

import itertools
import logging
from collections import defaultdict
from typing import TYPE_CHECKING

from angr.analyses.analysis import Analysis, register_analysis
from angr.analyses.decompiler.condition_processor import ConditionProcessor
from angr.analyses.decompiler.empty_node_remover import EmptyNodeRemover
from angr.analyses.decompiler.jump_target_collector import JumpTargetCollector
from angr.analyses.decompiler.jumptable_entry_condition_rewriter import JumpTableEntryConditionRewriter
from angr.analyses.decompiler.redundant_label_remover import RedundantLabelRemover
from angr.analyses.decompiler.region_overlay import RegionOverlay
from angr.analyses.decompiler.structurer_nodes import BaseNode
from angr.analyses.decompiler.utils import switch_jump_tables
from angr.utils.graph import GraphUtils

from .dream import DreamStructurer
from .structurer_base import StructurerBase

if TYPE_CHECKING:
    from angr.ailment.manager import Manager
    from angr.knowledge_plugins.functions import Function


_l = logging.getLogger(__name__)


class RecursiveStructurer(Analysis):
    """
    Recursively structure a region and all of its subregions.
    """

    def __init__(
        self,
        region,
        cond_proc=None,
        func: Function | None = None,
        structurer_cls: type | None = None,
        *,
        ail_manager: Manager,
        **kwargs,
    ):
        self._region = region
        self.function = func
        self.structurer_cls = structurer_cls if structurer_cls is not None else DreamStructurer
        self.structurer_options = kwargs
        self.ail_manager = ail_manager
        self.cond_proc = cond_proc if cond_proc is not None else ConditionProcessor(self.project.arch, self.ail_manager)

        self.result: BaseNode | None = None
        self.result_incomplete: bool = False
        # addresses of the top-level regions whose structuring failed; their output misses code blocks
        self.structuring_failures: list[int] = []
        # The sums of the performance counters of all structurers
        self.perf_counters: defaultdict[str, int] = defaultdict(int)

        self._analyze()

    def _analyze(self):
        self._jump_tables = switch_jump_tables(self.kb.cfgs["CFGFast"].jump_tables, self._region.manager.graph)
        self._case_entry_to_switch_head: dict[int, int] = self._get_switch_case_entries()
        self.result_incomplete = False
        self.structuring_failures = []

        assert isinstance(self._region, RegionOverlay), "RecursiveStructurer requires a RegionOverlay region"
        self._structure_overlay_tree()
        self._post_process_result()

    @staticmethod
    def _child_regions_for_stack(region: RegionOverlay) -> list[RegionOverlay]:
        """Return every direct child region in the order in which it should be appended to the work stack."""
        graph = region.graph
        reachable_postorder = list(GraphUtils.dfs_postorder_nodes_deterministic(graph, region.head))
        reachable_nodes = set(reachable_postorder)
        reachable_children = [node for node in reachable_postorder if isinstance(node, RegionOverlay)]

        # The explicit overlay tree, not reachability from the region head, defines which subregions must be
        # structured. Preserve the historical postorder for head-reachable children, and separately postorder the
        # remaining components so dependencies between head-unreachable children are respected as well.
        head_unreachable_children = [child for child in region.children if child not in reachable_nodes]
        if not head_unreachable_children:
            return reachable_children

        remaining_graph = graph.subgraph(set(graph) - reachable_nodes)
        head_unreachable_children_set = set(head_unreachable_children)
        head_unreachable_postorder = GraphUtils.dfs_postorder_nodes_deterministic_multi(
            remaining_graph, head_unreachable_children
        )
        return [
            *(node for node in head_unreachable_postorder if node in head_unreachable_children_set),
            *reachable_children,
        ]

    def _structure_overlay_tree(self):
        """
        Structure an overlay tree natively and destructively: structuring algorithms mutate the complete graph
        through the region overlay, so a structured region becomes a single node of its parent without any
        region replacement step (and a failed region simply dissolves into its parent). The whole complete graph
        and the overlay tree are restored from the undo log afterwards, keeping the region identifier's result
        intact for later consumers.
        """
        root: RegionOverlay = self._region
        manager = root.manager
        checkpoint = manager.checkpoint()

        try:
            parent_map = {}
            stack: list[RegionOverlay] = [root]

            while stack:
                current_region = stack[-1]

                has_region = False
                for node in self._child_regions_for_stack(current_region):
                    if node in stack:
                        stack.remove(node)
                    stack.append(node)
                    parent_map[node] = current_region
                    has_region = True

                if not has_region:
                    # pop this region from the stack
                    stack.pop()

                    parent_region = parent_map.get(current_region)
                    # capture the region's successors before structuring mutates the complete graph, so finalize can
                    # re-establish the region-to-successor edges that refinement/virtualization removes
                    succ_snapshot = current_region.snapshot_successors()
                    # structure this region
                    st: StructurerBase = self.project.analyses[self.structurer_cls].prep(
                        kb=self.kb, fail_fast=self._fail_fast
                    )(
                        current_region,
                        parent_map=parent_map,
                        condition_processor=self.cond_proc,
                        case_entry_to_switch_head=self._case_entry_to_switch_head,
                        func=self.function,
                        parent_region=parent_region,
                        jump_tables=self._jump_tables,
                        ail_manager=self.ail_manager,
                        **self.structurer_options,
                    )
                    for counter_name, count in st.perf_counters.items():
                        self.perf_counters[counter_name] += count
                    if not parent_region:
                        # this is the top-level region. we are done!
                        if st.result is None:
                            # take the partial result out of the graph
                            _l.warning(
                                "Structuring failed to complete (most likely due to bugs in structuring). The "
                                "output will miss code blocks."
                            )
                            self.result = self._pick_incomplete_result_from_region(current_region)
                            self.result_incomplete = True
                            self.structuring_failures.append(current_region.addr)
                        else:
                            self.result = st.result
                        break

                    if st.result is None:
                        current_region.dissolve()
                    elif st.result in current_region.members:
                        # the structurer destructively reduced the region to a single member node (e.g. Phoenix):
                        # that node is the result and takes the region's place in the parent
                        current_region.finalize(st.result, succ_snapshot=succ_snapshot)
                    else:
                        # the structurer produced an external result without reducing the complete graph (e.g. Dream):
                        # collapse all member nodes onto the result node
                        current_region.collapse_to(st.result)
        finally:
            # restore the complete graph and the overlay tree for post-structuring consumers of the region tree
            manager.rollback(checkpoint)
            manager.commit(checkpoint)
            manager.drop_view_caches()

    def _post_process_result(self):
        if self.result is None:
            return

        if self.structurer_cls is DreamStructurer:
            # rewrite conditions in the result to remove all jump table entry conditions
            rewriter = JumpTableEntryConditionRewriter(set(itertools.chain(*self.cond_proc.jump_table_conds.values())))
            rewriter.walk(self.result)  # update SequenceNodes in-place

            # remove all goto statements
            # TODO: Properly implement support for multi-entry regions
            StructurerBase._remove_all_jumps(self.result)

        else:
            StructurerBase.remove_redundant_jumps(self.result, self.ail_manager)

        # remove redundant labels
        jtc = JumpTargetCollector(self.result)
        self.result = RedundantLabelRemover(self.result, jtc.jump_targets).result

        # remove empty nodes (if any)
        self.result = EmptyNodeRemover(self.result, self.ail_manager).result

        if self.structurer_cls is DreamStructurer:
            # remove conditional jumps
            StructurerBase._remove_conditional_jumps(self.result)

        self.result = self.cond_proc.remove_claripy_bool_asts(self.result)

    def _get_switch_case_entries(self) -> dict[int, int]:
        if self.function is None:
            return {}

        entries = {}
        func_block_addrs = self.function.block_addrs_set

        for jump_table_head_addr, jumptable in self._jump_tables.items():
            if jump_table_head_addr not in func_block_addrs:
                continue
            assert jumptable.jumptable_entries is not None
            for entry_addr in jumptable.jumptable_entries:
                entries[entry_addr] = jump_table_head_addr

        return entries

    def _pick_incomplete_result_from_region(self, region):
        """
        Parse the region graph and get (a) the node with address equal to the function address, or (b) the node with
        the lowest address.
        """

        min_node = None
        for node in region.graph.nodes:
            if not isinstance(node, BaseNode):
                continue
            if self.function is not None and node.addr == self.function.addr:
                return node
            if min_node is None or (min_node.addr is not None and node.addr is not None and min_node.addr < node.addr):
                min_node = node

        return min_node


register_analysis(RecursiveStructurer, "RecursiveStructurer")
