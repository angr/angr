# pylint:disable=arguments-renamed,unused-argument
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from angr import ailment
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Expression,
    MultiStatementExpression,
    UnaryOp,
    UnaryOpKind,
    negate,
)
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import (
    ConditionalBreakNode,
    ConditionNode,
    ContinueNode,
    LoopNode,
    SequenceNode,
)

from .optimization_pass import OptimizationPassStage, SequenceOptimizationPass

if TYPE_CHECKING:
    from angr.ailment import Manager
    from angr.ailment.statement import Statement


class _MultiStatementExpressionFinder(AILBlockViewer):
    """
    Find out if an expression contains a multi-statement expression.
    """

    def __init__(self):
        super().__init__()
        self.found = False

    def _handle_MultiStatementExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.found = True


def has_multistmtexpr(expr: Expression) -> bool:
    finder = _MultiStatementExpressionFinder()
    finder.walk_expression(expr)
    return finder.found


class _ContinueFinder(SequenceWalker):
    """
    Find continue nodes that belong to the loop that we are walking.
    """

    def __init__(self):
        super().__init__(handlers={ContinueNode: self._handle_Continue, LoopNode: self._handle_Noop})
        self.found = False

    def _handle_Continue(self, node: ContinueNode, **kwargs):
        self.found = True


@dataclass
class _Guard:
    """
    A check that leaves the loop when `condition` evaluates to `break_on`.
    """

    condition: Expression
    break_on: bool


_GuardItem = ailment.Block | ConditionNode | _Guard


class LoopConditionMSEWalker(SequenceWalker):
    """
    Rewrite every loop whose condition contains a multi-statement expression.
    """

    def __init__(self, manager: Manager):
        super().__init__(handlers={LoopNode: self._handle_Loop})
        self.manager = manager
        self.changed = False

    def _handle_Loop(self, node: LoopNode, **kwargs) -> LoopNode | None:
        new_node = super()._handle_Loop(node, **kwargs)
        loop = node if new_node is None else new_node
        if self._rewrite_loop(loop):
            self.changed = True
            return loop
        return new_node

    def _rewrite_loop(self, loop: LoopNode) -> bool:
        cond = loop.condition
        if cond is None or not has_multistmtexpr(cond):
            return False

        if loop.sort == "do-while":
            return self._rewrite_dowhile(loop, cond)
        if loop.sort in {"while", "for"}:
            return self._rewrite_while(loop, cond)
        return False

    def _rewrite_dowhile(self, loop: LoopNode, cond: Expression) -> bool:
        # A continue statement in a do-while loop jumps to the loop condition and would skip the statements that we
        # move to the end of the loop body, so we do not rewrite such a loop.
        if loop.sequence_node is not None:
            finder = _ContinueFinder()
            finder.walk(loop.sequence_node)
            if finder.found:
                return False

        items = self._guard(cond, loop.addr, False)
        if items is None:
            return False

        last = items[-1]
        if isinstance(last, _Guard):
            items = items[:-1]
            loop.condition = negate(last.condition, self.manager) if last.break_on else last.condition
        else:
            loop.sort = "while"
            loop.condition = None
        self._body(loop).nodes.extend(self._materialize(items, loop.addr))
        return True

    def _rewrite_while(self, loop: LoopNode, cond: Expression) -> bool:
        # We keep the left operand of a conjunction in the loop condition when it has no multi-statement expression.
        kept: Expression | None = None
        rest = cond
        if (
            isinstance(cond, BinaryOp)
            and cond.op == BinaryOpKind.LogicalAnd
            and not has_multistmtexpr(cond.operands[0])
        ):
            kept, rest = cond.operands

        items = self._guard(rest, loop.addr, False)
        if items is None:
            return False

        loop.condition = kept
        self._body(loop).nodes[0:0] = self._materialize(items, loop.addr)
        return True

    @staticmethod
    def _body(loop: LoopNode) -> SequenceNode:
        body = loop.sequence_node
        if body is None:
            loop.sequence_node = SequenceNode(loop.addr, nodes=[])
        elif not isinstance(body, SequenceNode):
            loop.sequence_node = SequenceNode(loop.addr, nodes=[body])
        return loop.sequence_node

    def _guard(self, cond: Expression, addr: int, break_on: bool) -> list[_GuardItem] | None:
        """
        Convert a loop condition into nodes that leave the loop when the condition evaluates to `break_on`, and fall
        through otherwise.

        :return:    The nodes, or None if we do not support the condition.
        """

        stmts, cond = self._split_leading_statements(cond)
        items: list[_GuardItem] = []
        if stmts:
            items.append(ailment.Block(stmts[0].tags.get("ins_addr", addr), 0, statements=stmts))

        if not has_multistmtexpr(cond):
            items.append(_Guard(cond, break_on))
            return items

        if isinstance(cond, UnaryOp) and cond.op == UnaryOpKind.Not:
            inner = self._guard(cond.operand, addr, not break_on)
            return None if inner is None else items + inner

        if isinstance(cond, BinaryOp) and cond.op in {BinaryOpKind.LogicalAnd, BinaryOpKind.LogicalOr}:
            lhs, rhs = cond.operands
            short_circuit_value = cond.op == BinaryOpKind.LogicalOr
            if short_circuit_value == break_on:
                lhs_items = self._guard(lhs, addr, break_on)
                rhs_items = self._guard(rhs, addr, break_on)
                if lhs_items is None or rhs_items is None:
                    return None
                return items + lhs_items + rhs_items

            # The loop continues when the left operand decides the result, so we only check the right operand inside
            # an if statement.
            if has_multistmtexpr(lhs):
                return None
            rhs_items = self._guard(rhs, addr, break_on)
            if rhs_items is None:
                return None
            node_addr = cond.tags.get("ins_addr", addr)
            node_cond = lhs if cond.op == BinaryOpKind.LogicalAnd else negate(lhs, self.manager)
            body = SequenceNode(node_addr, nodes=self._materialize(rhs_items, addr))
            items.append(ConditionNode(node_addr, None, node_cond, body))
            return items

        return None

    def _split_leading_statements(self, cond: Expression) -> tuple[list[Statement], Expression]:
        """
        Take out the statements of the multi-statement expressions that are always evaluated first in a condition.
        """

        if isinstance(cond, MultiStatementExpression):
            stmts, inner = self._split_leading_statements(cond.expr)
            return list(cond.stmts) + stmts, inner
        if isinstance(cond, UnaryOp) and cond.op == UnaryOpKind.Not:
            stmts, inner = self._split_leading_statements(cond.operand)
            if not stmts:
                return [], cond
            return stmts, UnaryOp(cond.idx, UnaryOpKind.Not, inner, **dict(cond.tags))
        if isinstance(cond, BinaryOp) and cond.op in {BinaryOpKind.LogicalAnd, BinaryOpKind.LogicalOr}:
            stmts, inner = self._split_leading_statements(cond.operands[0])
            if not stmts:
                return [], cond
            return stmts, BinaryOp(
                cond.idx, cond.op, [inner, cond.operands[1]], signed=cond.signed, bits=cond.bits, **dict(cond.tags)
            )
        return [], cond

    def _materialize(self, items: list[_GuardItem], addr: int) -> list[ailment.Block | ConditionNode]:
        nodes = []
        for item in items:
            if isinstance(item, _Guard):
                break_cond = item.condition if item.break_on else negate(item.condition, self.manager)
                nodes.append(ConditionalBreakNode(item.condition.tags.get("ins_addr", addr), break_cond, None))
            else:
                nodes.append(item)
        return nodes


class LoopConditionMSERewriter(SequenceOptimizationPass):
    """
    Move the statements of multi-statement expressions from loop conditions into loop bodies to improve the
    readability of loops. We do not rewrite do-while loops with continue statements to avoid duplicating code
    in loop bodies.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_STRUCTURING
    NAME = "Rewrite loop conditions with multi-statement expressions"
    DESCRIPTION = (__doc__ or "").strip()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.analyze()

    def _check(self):
        return self.seq is not None, None

    def _analyze(self, cache=None):
        walker = LoopConditionMSEWalker(self.manager)
        walker.walk(self.seq)
        if walker.changed:
            self.out_seq = self.seq
