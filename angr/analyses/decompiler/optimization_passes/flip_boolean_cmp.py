# pylint:disable=arguments-renamed,too-many-boolean-expressions
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from angr import ailment
from angr.ailment.expression import Op
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import (
    BreakNode,
    CodeNode,
    ConditionalBreakNode,
    ConditionNode,
    ContinueNode,
    MultiNode,
    SequenceNode,
)
from angr.analyses.decompiler.utils import (
    is_statement_terminating,
    sequence_to_blocks,
    structured_node_has_multi_predecessors,
    structured_node_is_simple_return,
    structured_node_is_simple_return_strict,
)

from .optimization_pass import OptimizationPassStage, SequenceOptimizationPass

if TYPE_CHECKING:
    from angr.ailment import Manager


class FlipBooleanWalker(SequenceWalker):
    """
    Walks a SequenceNode and handles every sequence.
    Uses the flip_size to determine when to flip the condition on large if-statement bodies.
    `functions` lets a call to a function that never returns count as the end of a flipped body.
    """

    def __init__(self, graph, manager: Manager, flip_size=9, last_node=None, functions=None):
        super().__init__()
        self._graph = graph
        self.manager = manager
        self._last_node = last_node
        self._flip_size = flip_size
        self._functions = functions

    def _handle_Sequence(self, seq_node, **kwargs):
        # Type 1:
        # if (cond) { ... }  else  { return; }   -->   if (!cond) { return; } else { ... }
        #
        # Type 2:
        # if (cond) { ... } return;    -->    if (!cond) return; ...; return;
        # the return after `...` is left out when `...` can never fall through to it (e.g., it ends with a return)
        type1_condition_nodes = [node for node in seq_node.nodes if isinstance(node, ConditionNode) and node.false_node]
        type2_condition_nodes: list[tuple[int, ConditionNode, Any]] = []

        if len(seq_node.nodes) >= 2:
            idx = len(seq_node.nodes) - 2
            node = seq_node.nodes[idx]
            if (
                isinstance(node, ConditionNode)
                and node.true_node is not None
                and node.false_node is None
                and idx < len(seq_node.nodes) - 1
                and structured_node_is_simple_return_strict(seq_node.nodes[idx + 1])
                and node not in type1_condition_nodes
            ):
                # Type 2: Special Filter:
                # consider code that looks like the following:
                # {if (cond) {LABEL: ... } return;}; goto LABEL;
                #
                # if we were to do the normal flip, this happens:
                # {if (!cond) return; LABEL: ...}; goto LABEL;
                #
                # This is incorrect because we've now created an infinite loop in the event that cond is false,
                # which is not what the original code was. The gist here is that you can't ever flip these cases
                # in the presence of more than one incoming edge to `...` region.
                #
                # To eliminate this illegal case, we simply need to find all the condition nodes of the above structure
                # that have multiple incoming edges to the `...` region.
                illegal_flip = structured_node_has_multi_predecessors(node.true_node, self._graph)
                if not illegal_flip:
                    type2_condition_nodes.append((idx, node, seq_node.nodes[idx + 1]))

        for node in type1_condition_nodes:
            if isinstance(node.condition, Op) and structured_node_is_simple_return(node.false_node, self._graph):
                node.condition = ailment.expression.negate(node.condition, self.manager)
                node.true_node, node.false_node = node.false_node, node.true_node

        for idx, cond_node, successor in type2_condition_nodes:
            # there are two possibilities when you might want to flip the condition and move the return statement:
            # 1. This if-stmt if found somewhere in the middle of the function
            # 2. This if-stmt is pretty large, but still ends in a return outside of the if-stmt
            if (successor is not self._last_node) or (
                sum(
                    not isinstance(stmt, ailment.Stmt.Jump)
                    for block in sequence_to_blocks(cond_node.true_node)
                    for stmt in block.statements
                )
                >= self._flip_size
            ):
                true_node = cond_node.true_node
                cond_node.condition = ailment.expression.negate(cond_node.condition, self.manager)
                seq_node.nodes[idx + 1] = true_node
                cond_node.true_node = successor
                if self._may_fall_through(true_node):
                    seq_node.nodes.insert(idx + 2, successor)

        return super()._handle_Sequence(seq_node, **kwargs)

    def _may_fall_through(self, node) -> bool:
        """
        Check if the execution of a structured node may continue with the node after it. Only says False when the node
        provably ends with a continue, an unconditional break, a return, or a call to a function that never returns.
        """
        if isinstance(node, CodeNode):
            # a reaching condition makes the node optional, so execution falls through whenever the condition is false
            return node.reaching_condition is not None or self._may_fall_through(node.node)
        if isinstance(node, (SequenceNode, MultiNode)):
            return not node.nodes or self._may_fall_through(node.nodes[-1])
        if isinstance(node, ConditionNode):
            return (
                node.true_node is None
                or node.false_node is None
                or self._may_fall_through(node.true_node)
                or self._may_fall_through(node.false_node)
            )
        if isinstance(node, ConditionalBreakNode):
            # `if (cond) break;` falls through when cond is false
            return True
        if isinstance(node, (BreakNode, ContinueNode)):
            return False
        if isinstance(node, ailment.Block):
            if not node.statements:
                return True
            # the last statement, even a label: a label after a return is a jump target that falls through
            last_stmt = node.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.Return):
                return False
            return self._functions is None or not is_statement_terminating(last_stmt, self._functions)
        return True


class FlipBooleanCmp(SequenceOptimizationPass):
    """
    In the scenario in which a false node has no apparent successors, flip the condition on that if-stmt.
    This is only useful when StructuredCodeGenerator has simplify_else_scopes enabled, as this will allow the
    flipped if-stmt to remove the redundant else.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_STRUCTURING
    NAME = "Flip small ret booleans"
    DESCRIPTION = "When false node has no successors, flip condition so else scope can be simplified later"

    def __init__(self, *args, flip_size=9, **kwargs):
        super().__init__(*args, **kwargs)
        self._graph = kwargs.get("graph")
        self._flip_size = flip_size
        self.analyze()

    def _check(self):
        return bool(self.seq.nodes), None

    def _analyze(self, cache=None):
        # without a function (as in some tests) a call never counts as the end of a flipped body
        func = self._func
        functions = func.project.kb.functions if func is not None and func.project is not None else None
        walker = FlipBooleanWalker(
            self._graph,
            self.manager,
            last_node=self.seq.nodes[-1],
            flip_size=self._flip_size,
            functions=functions,
        )
        walker.walk(self.seq)
        self.out_seq = self.seq
