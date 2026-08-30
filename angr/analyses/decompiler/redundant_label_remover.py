# pylint:disable=unused-argument
from __future__ import annotations

from angr import ailment

from .sequence_walker import SequenceWalker
from .structurer_nodes import SequenceNode
from .utils import first_nonlabel_nonphi_statement


class RedundantLabelRemover:
    """
    Remove redundant labels.

    This optimization pass contains two separate passes. The first pass (self._walker0) finds all redundant labels
    (e.g., two or more labels for the same location) and records the replacement label for redundant labels in
    self._new_jump_target. The second pass (self._walker1) removes all redundant labels that (a) are not referenced
    anywhere (determined by jump_targets), or (b) are deemed replaceable by the first pass.
    """

    def __init__(self, node, jump_targets: set[tuple[int, int]]):
        self.root = node
        self._jump_targets = jump_targets

        self._labels_to_remove: set[ailment.Stmt.Label] = set()
        self._new_jump_target: dict[tuple[int, int], tuple[int, int]] = {}

        handlers0 = {
            SequenceNode: self._walk_Sequence,
        }
        self._walker0 = SequenceWalker(handlers=handlers0)
        self._walker0.walk(self.root)

        # update jump targets
        self._update_jump_targets()

        handlers1 = {
            ailment.Block: self._handle_Block,
        }
        self._walker1 = SequenceWalker(handlers=handlers1)
        self._walker1.walk(self.root)
        self.result = self.root
        # We drop the walkers, whose handlers reference this object, to avoid reference cycles
        del self._walker0, self._walker1

    def _update_jump_targets(self) -> None:
        """
        Update self._jump_targets after the first pass fills in self._new_jump_target.
        """

        if self._new_jump_target:
            jump_targets = set()
            for jt in self._jump_targets:
                if jt in self._new_jump_target:
                    jump_targets.add(self._new_jump_target[jt])
                else:
                    jump_targets.add(jt)
            self._jump_targets = jump_targets

    #
    # Handlers
    #

    def _walk_Sequence(self, node: SequenceNode, **kwargs):
        # merge consecutive labels
        last_label_addr: tuple[int, int] | None = None
        for node_ in node.nodes:
            if isinstance(node_, ailment.Block):
                if node_.statements:
                    for stmt in node_.statements:
                        if isinstance(stmt, ailment.Stmt.Label) and "ins_addr" in stmt.tags:
                            if last_label_addr is None:
                                # record the label address
                                last_label_addr = stmt.tags["ins_addr"], stmt.tags.get("block_idx")
                            else:
                                # this label is useless - we should replace this label with the last label
                                self._labels_to_remove.add(stmt)
                                self._new_jump_target[(stmt.tags["ins_addr"], stmt.tags.get("block_idx"))] = (
                                    last_label_addr
                                )
                        else:
                            last_label_addr = None
                            break
            else:
                last_label_addr = None

        return (yield from self._walker0._walk_Sequence(node, **kwargs))

    def _handle_Block(self, block: ailment.Block, **kwargs):
        if block.statements:
            # fixed point remove all labels with no edges in
            while True:
                for idx, stmt in enumerate(block.statements):
                    if (
                        isinstance(stmt, ailment.Stmt.Label)
                        and "ins_addr" in stmt.tags
                        and (
                            (stmt.tags["ins_addr"], stmt.tags.get("block_idx")) not in self._jump_targets
                            or stmt in self._labels_to_remove
                        )
                    ):
                        # useless label - update the block in-place
                        block.statements = block.statements[:idx] + block.statements[idx + 1 :]
                        break
                else:
                    break

            # statement objects are shared between a block and its copies (and so between a structuring probe and
            # the graph it probed), so a retargeted jump is a new statement written into this block only
            first_stmt = first_nonlabel_nonphi_statement(block)
            if isinstance(first_stmt, ailment.Stmt.ConditionalJump):
                new_first_stmt = None
                if isinstance(first_stmt.true_target, ailment.Expr.Const):
                    tpl = first_stmt.true_target.value, first_stmt.true_target_idx
                    if tpl in self._new_jump_target:
                        new_first_stmt = first_stmt.copy_with(
                            true_target=ailment.Expr.Const(
                                first_stmt.true_target.idx,
                                self._new_jump_target[tpl][0],
                                first_stmt.true_target.bits,
                                **first_stmt.true_target.tags,
                            )
                        )
                if isinstance(first_stmt.false_target, ailment.Expr.Const):
                    tpl = first_stmt.false_target.value, first_stmt.false_target_idx
                    if tpl in self._new_jump_target:
                        new_first_stmt = (new_first_stmt or first_stmt).copy_with(
                            false_target=ailment.Expr.Const(
                                first_stmt.false_target.idx,
                                self._new_jump_target[tpl][0],
                                first_stmt.false_target.bits,
                                **first_stmt.false_target.tags,
                            )
                        )
                if new_first_stmt is not None:
                    stmts = list(block.statements)
                    stmts[next(i for i, stmt in enumerate(stmts) if stmt is first_stmt)] = new_first_stmt
                    block.statements = stmts

            if block.statements:
                last_stmt = block.statements[-1]
                if isinstance(last_stmt, ailment.Stmt.Jump) and isinstance(last_stmt.target, ailment.Expr.Const):
                    tpl = last_stmt.target.value, last_stmt.target_idx
                    if tpl in self._new_jump_target:
                        new_last_stmt = last_stmt.copy_with(
                            target=ailment.Expr.Const(
                                last_stmt.target.idx,
                                self._new_jump_target[tpl][0],
                                last_stmt.target.bits,
                                **last_stmt.target.tags,
                            ),
                            target_idx=self._new_jump_target[tpl][1],
                        )
                        block.statements = [*block.statements[:-1], new_last_stmt]
