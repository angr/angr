from __future__ import annotations

import networkx

from angr.ailment import Block
from angr.ailment.expression import Const, Phi, VirtualVariable
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label
from angr.analyses.decompiler.mixins import CFAMixin, CFGTransformationMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.rust.utils.ail import has_call
from angr.utils.ail import is_phi_assignment
from angr.utils.ssa import VVarUsesCollector


class RedundantBlockRemover(OptimizationPass, CFAMixin, CFGTransformationMixin):
    """Remove redundant blocks that have no effect on functionality."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_REGION_IDENTIFICATION
    NAME = "Remove redundant blocks that have no effect on functionality"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)

        CFAMixin.__init__(self, self._graph, self.project)
        CFGTransformationMixin.__init__(self, self._graph)

        self.analyze()

    def _check(self):
        return self.project.is_rust_binary, None

    def _phi_feeds_successor_phis_only(self, block: Block, stmt: Assignment, uses) -> bool:
        """
        Test if a phi variable is only used by phi statements in the successors of its block. Removing the block then
        merges the phi statement into the phi statements of the successors.

        :param block:   The block of the phi statement.
        :param stmt:    The phi statement.
        :param uses:    A dict of vvar IDs -> the uses of the vvars.
        :return:        True if every use is a phi statement in a successor that takes the phi variable from the
                        block. False otherwise.
        """
        assert isinstance(stmt.dst, VirtualVariable) and isinstance(stmt.src, Phi)
        varid = stmt.dst.varid
        block_key = block.addr, block.idx
        phi_srcs = dict(stmt.src.src_and_vvars)
        succ_keys = {(succ.addr, succ.idx) for succ in self._graph.successors(block)}
        for _, codeloc in uses[varid]:
            use_key = codeloc.block_addr, codeloc.block_idx
            if use_key == block_key:
                continue
            if use_key not in succ_keys or codeloc.stmt_idx is None:
                return False
            use_stmt = self._block_by_addr_and_idx[use_key].statements[codeloc.stmt_idx]
            if not is_phi_assignment(use_stmt):
                return False
            for src, vvar in use_stmt.src.src_and_vvars:
                if src == block_key:
                    if vvar is None or vvar.varid != varid:
                        return False
                elif vvar is not None and vvar.varid == varid:
                    return False
                elif src in phi_srcs:
                    # a predecessor of the block also jumps to the successor, and the two edges become one edge
                    merged = phi_srcs[src]
                    if (merged is None) != (vvar is None) or (
                        merged is not None and vvar is not None and merged.varid != vvar.varid
                    ):
                        return False
        return True

    def _move_phis_to_successor(self, block: Block, phis: list[Assignment]) -> bool:
        """
        Move phi statements into the only successor of their block, so that we can remove the block.

        Each moved phi statement gets one source for every other predecessor of the successor. The source is the phi
        variable itself when the successor dominates the predecessor, and None when the successor cannot reach the
        predecessor.

        :param block:   The block of the phi statements.
        :param phis:    The phi statements to move.
        :return:        True if the phi statements are moved. False otherwise.
        """
        succs = list(self._graph.successors(block))
        if len(succs) != 1 or succs[0] is block:
            return False
        succ = succs[0]
        preds = set(self._graph.predecessors(block))
        other_preds = [pred for pred in self._graph.predecessors(succ) if pred is not block]
        if preds.intersection(other_preds):
            return False

        self_fed: set[tuple[int, int]] = set()
        undefined: set[tuple[int, int]] = set()
        if other_preds:
            entry = next((b for b in self._graph.nodes if self._graph.in_degree(b) == 0), None)
            if entry is None:
                return False
            idoms = networkx.immediate_dominators(self._graph, entry)
            for pred in other_preds:
                if self._dominates(idoms, succ, pred):
                    self_fed.add((pred.addr, pred.idx))
                elif networkx.has_path(self._graph, succ, pred):
                    return False
                else:
                    undefined.add((pred.addr, pred.idx))

        moved = []
        for phi in phis:
            assert isinstance(phi.dst, VirtualVariable) and isinstance(phi.src, Phi)
            src_and_vvars: list[tuple[tuple[int, int] | None, VirtualVariable | None]] = list(phi.src.src_and_vvars)
            src_and_vvars += [(src, phi.dst) for src in sorted(self_fed)]
            src_and_vvars += [(src, None) for src in sorted(undefined)]
            new_phi = Phi(phi.src.idx, phi.src.bits, src_and_vvars, **phi.src.tags)
            moved.append(Assignment(phi.idx, phi.dst, new_phi, **phi.tags))
        succ.statements = moved + list(succ.statements)
        return True

    @staticmethod
    def _dominates(idoms: dict[Block, Block], dominator: Block, block: Block) -> bool:
        while True:
            if block is dominator:
                return True
            idom = idoms.get(block)
            if idom is None or idom is block:
                return False
            block = idom

    def _is_redundant(self, block: Block, uses) -> tuple[bool, list[Assignment]]:
        """
        Test if a block has no effect on functionality.

        :param block:   The block to test.
        :param uses:    A dict of vvar IDs -> the uses of the vvars.
        :return:        A tuple of whether the block is redundant and the phi statements that we must move into the
                        successor before removing the block.
        """
        phis_to_move: list[Assignment] = []
        for stmt in block.statements:
            if has_call(stmt, include_macro=True):
                return False, []
            if isinstance(stmt, Label):
                continue
            # an indirect jump has successors we may not know about
            if isinstance(stmt, Jump) and isinstance(stmt.target, Const):
                continue
            if (
                isinstance(stmt, ConditionalJump)
                and isinstance(stmt.true_target, Const)
                and isinstance(stmt.false_target, Const)
            ):
                continue
            if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)):
                return False, []
            if all(
                codeloc.block_addr == block.addr and codeloc.block_idx == block.idx
                for _, codeloc in uses[stmt.dst.varid]
            ):
                continue
            if not isinstance(stmt.src, Phi):
                return False, []
            if not self._phi_feeds_successor_phis_only(block, stmt, uses):
                phis_to_move.append(stmt)
        return True, phis_to_move

    def _remove_redundant_blocks(self):
        removed = True
        while removed:
            removed = False
            collector = VVarUsesCollector()
            for block in self._graph.nodes:
                collector.walk(block)
            uses = collector.vvar_and_uselocs
            blocks_to_remove: dict[Block, list[Assignment]] = {}
            for block in self._graph.nodes:
                if block.addr == self._func.addr:
                    continue
                redundant, phis_to_move = self._is_redundant(block, uses)
                if redundant:
                    blocks_to_remove[block] = phis_to_move
            for block, phis_to_move in blocks_to_remove.items():
                if phis_to_move and not (block in self._graph and self._move_phis_to_successor(block, phis_to_move)):
                    continue
                removed = self.remove_block(block) or removed

    def _analyze(self, cache=None):
        self._remove_redundant_blocks()
        self.out_graph = self._graph
