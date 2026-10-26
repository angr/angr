# pylint:disable=unused-argument,useless-return
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from types import MethodType
from typing import Any

from angr import ailment
from angr.errors import UnsupportedNodeTypeError
from angr.rust.structuring.structurer_nodes import IfLetNode, PatternMatchNode

from .structurer_nodes import (
    CascadingConditionNode,
    CodeNode,
    ConditionalBreakNode,
    ConditionNode,
    IncompleteSwitchCaseNode,
    LoopNode,
    MultiNode,
    SequenceNode,
    SwitchCaseNode,
)

_DEFAULT_HANDLER_NAMES: dict[type, str] = {
    # Structurer nodes
    CodeNode: "_handle_Code",
    SequenceNode: "_handle_Sequence",
    ConditionNode: "_handle_Condition",
    CascadingConditionNode: "_handle_CascadingCondition",
    SwitchCaseNode: "_handle_SwitchCase",
    PatternMatchNode: "_handle_PatternMatch",
    IfLetNode: "_handle_IfLet",
    IncompleteSwitchCaseNode: "_handle_IncompleteSwitchCase",
    LoopNode: "_handle_Loop",
    MultiNode: "_handle_MultiNode",
    ConditionalBreakNode: "_handle_ConditionalBreak",
    ailment.Block: "_handle_Noop",
}
_default_handler_cache: dict[type, dict[type, Callable[..., Any]]] = {}


def _default_handlers(cls: type) -> dict[type, Callable[..., Any]]:
    """
    Return the default handler table of a SequenceWalker subclass. Each handler is a plain function that takes the
    walker as the first argument.
    """
    handlers = _default_handler_cache.get(cls)
    if handlers is None:
        handlers = {node_type: getattr(cls, name) for node_type, name in _DEFAULT_HANDLER_NAMES.items()}
        _default_handler_cache[cls] = handlers
    return handlers


def _call_without_walker(handler: Callable[..., Any]) -> Callable[..., Any]:
    return lambda _walker, node, **kwargs: handler(node, **kwargs)


class SequenceWalker:
    """
    Walks a SequenceNode and all its nodes, recursively.
    """

    def __init__(
        self,
        handlers=None,
        exception_on_unsupported=False,
        update_seqnode_in_place=True,
        force_forward_scan: bool = False,
    ):
        self._update_seqnode_in_place = update_seqnode_in_place
        self._exception_on_unsupported = exception_on_unsupported
        self._force_forward_scan = force_forward_scan

        if self._force_forward_scan and self._update_seqnode_in_place:
            raise TypeError("force_forward_scan and update_seqnode_in_place cannot be enabled at the same time")

        self._handlers: dict[type, Callable[..., Any]] = _default_handlers(type(self))
        if handlers:
            self._handlers = dict(self._handlers)
            for node_type, handler in handlers.items():
                if isinstance(handler, MethodType) and handler.__self__ is self:
                    # A bound method of this walker would make the walker a reference cycle
                    self._handlers[node_type] = handler.__func__
                else:
                    self._handlers[node_type] = _call_without_walker(handler)

    def walk(self, sequence):
        return self._handle(sequence)

    #
    # Handlers
    #

    def _handle(self, node, **kwargs):
        handler = self._handlers.get(node.__class__, None)
        if handler is not None:
            return handler(self, node, **kwargs)
        if self._exception_on_unsupported:
            raise UnsupportedNodeTypeError(f"Node type {type(node)} is not supported yet.")
        return None

    def _handle_Code(self, node: CodeNode, **kwargs):
        new_inner_node = self._handle(node.node, parent=node, index=0)
        if new_inner_node is None:
            return None
        return CodeNode(new_inner_node, node.reaching_condition)

    def _handle_Sequence(self, node, **kwargs):
        nodes_copy = list(node.nodes)
        changed = False

        if self._force_forward_scan:
            for i, node_ in enumerate(nodes_copy):
                new_node = self._handle(node_, parent=node, index=i)
                if new_node is not None:
                    changed = True
                    nodes_copy[i] = new_node
        else:
            # we iterate backwards because users of this function may invoke insert_node() directly to insert nodes
            # to the parent node, either before the current node or after the current node. iterating backwards allows
            # us to ensure `i` always points to the right index in node.nodes, even after custom insertions.
            i = len(nodes_copy) - 1
            while i > -1:
                node_ = nodes_copy[i]
                new_node = self._handle(node_, parent=node, index=i)
                if new_node is not None:
                    changed = True
                    if self._update_seqnode_in_place:
                        node.nodes[i] = new_node
                    else:
                        nodes_copy[i] = new_node
                i -= 1

        if not changed:
            return None
        if self._update_seqnode_in_place:
            return node
        return SequenceNode(node.addr, nodes=nodes_copy)

    def _handle_MultiNode(self, node, **kwargs):
        # a MultiNode holds AIL blocks only. its blocks are walked as the children of a SequenceNode, so a structurer
        # node that a handler inserts next to a block (see insert_node()) or returns in place of one lands in that
        # SequenceNode, which then replaces the MultiNode. an in-place walk puts that SequenceNode into the MultiNode's
        # parent, so it must not start at a MultiNode. the base _handle_Sequence() is called directly so that a subclass
        # overriding it for real sequences does not change how MultiNodes are walked.
        seq = SequenceNode(node.addr, nodes=list(node.nodes))
        new_seq = SequenceWalker._handle_Sequence(self, seq)
        nodes = seq.nodes if new_seq is None else new_seq.nodes
        if not all(isinstance(nn, ailment.Block) for nn in nodes):
            new_node = SequenceNode(node.addr, nodes=nodes)
            if self._update_seqnode_in_place and kwargs.get("parent") is not None:
                self._replace_child(kwargs["parent"], node, new_node)
            return new_node
        if len(nodes) == len(node.nodes) and all(a is b for a, b in zip(nodes, node.nodes)):
            return None
        if self._update_seqnode_in_place:
            node.nodes = nodes
            return node if new_seq is not None else None
        return MultiNode(nodes, addr=node.addr, idx=node.idx)

    @staticmethod
    def _replace_child(parent, old, new) -> None:
        """
        Replace the child `old` of `parent` with `new`, in place. Parents of other types, such as PatternMatchNode and
        IfLetNode, are left unchanged.
        """
        if isinstance(parent, (SequenceNode, IncompleteSwitchCaseNode)):
            children = parent.nodes if isinstance(parent, SequenceNode) else parent.cases
            for i, child in enumerate(children):
                if child is old:
                    children[i] = new
            if isinstance(parent, IncompleteSwitchCaseNode) and parent.head is old:
                parent.head = new
        elif isinstance(parent, CodeNode):
            parent.node = new
        elif isinstance(parent, ConditionNode):
            if parent.true_node is old:
                parent.true_node = new
            if parent.false_node is old:
                parent.false_node = new
        elif isinstance(parent, CascadingConditionNode):
            for i, (cond, child) in enumerate(parent.condition_and_nodes):
                if child is old:
                    parent.condition_and_nodes[i] = (cond, new)
            if parent.else_node is old:
                parent.else_node = new
        elif isinstance(parent, LoopNode):
            if parent.sequence_node is old:
                parent.sequence_node = new
        elif isinstance(parent, SwitchCaseNode):
            for case_id, case in list(parent.cases.items()):
                if case is old:
                    parent.cases[case_id] = new
            if parent.default_node is old:
                parent.default_node = new

    def _handle_SwitchCase(self, node, **kwargs):
        self._handle(node.switch_expr, parent=node, label="switch_expr")

        changed = False
        new_cases = OrderedDict()
        for idx in list(node.cases.keys()):
            case = node.cases[idx]
            new_case = self._handle(case, parent=node, index=idx, label="case")
            if new_case is not None:
                changed = True
                new_cases[idx] = new_case
            else:
                new_cases[idx] = case

        new_default_node = None
        if node.default_node is not None:
            new_default_node = self._handle(node.default_node, parent=node, index=0, label="default")
            if new_default_node is not None:
                changed = True
            else:
                new_default_node = node.default_node

        if changed:
            return SwitchCaseNode(node.switch_expr, new_cases, new_default_node, addr=node.addr)

        return None

    def _handle_PatternMatch(self, node: PatternMatchNode, **kwargs):
        self._handle(node.scrutinee, parent=node, label="scrutinee")

        changed = False
        new_arms = OrderedDict()
        for key, arm in node.arms.items():
            new_arm = self._handle(arm, parent=node, label="arm")
            if new_arm is not None:
                changed = True
                new_arms[key] = new_arm
            else:
                new_arms[key] = arm

        new_default_node = None
        if node.default_node is not None:
            new_default_node = self._handle(node.default_node, parent=node, index=0, label="default")
            if new_default_node is not None:
                changed = True
            else:
                new_default_node = node.default_node

        if changed:
            return PatternMatchNode(node.scrutinee, new_arms, new_default_node, addr=node.addr)

        return None

    def _handle_IfLet(self, node: IfLetNode, **kwargs):
        changed = False

        new_scrutinee = self._handle(node.scrutinee, parent=node, label="scrutinee")
        if new_scrutinee is not None:
            changed = True
        else:
            new_scrutinee = node.scrutinee

        variant, bound_vars = node.pattern
        new_bound_vars = []
        for bound_var in bound_vars:
            new_bound_var = self._handle(bound_var, parent=node, label="bound_var")
            new_bound_vars.append(new_bound_var if new_bound_var is not None else bound_var)
            if new_bound_var is not None:
                changed = True
        new_pattern = (variant, new_bound_vars)

        new_true_node = self._handle(node.true_node, parent=node, label="true_node")
        if new_true_node is not None:
            changed = True
        else:
            new_true_node = node.true_node

        new_false_node = None
        if node.false_node is not None:
            new_false_node = self._handle(node.false_node, parent=node, label="false_node")
            if new_false_node is not None:
                changed = True
            else:
                new_false_node = node.false_node

        if changed:
            return IfLetNode(new_pattern, new_scrutinee, new_true_node, new_false_node, addr=node.addr)

        return None

    def _handle_IncompleteSwitchCase(self, node: IncompleteSwitchCaseNode, **kwargs):
        changed = False
        new_cases = []
        for idx, case in enumerate(node.cases):
            new_case = self._handle(case, parent=node, index=idx, label="case")
            if new_case is not None:
                changed = True
                new_cases.append(new_case)
            else:
                new_cases.append(case)

        new_head = None
        if node.head is not None:
            new_head = self._handle(node.head, parent=node, index=0, label="default")
            if new_head is not None:
                changed = True
            else:
                new_head = node.head

        if changed:
            return IncompleteSwitchCaseNode(node.addr, new_head, new_cases)

        return None

    def _handle_Loop(self, node: LoopNode, **kwargs) -> LoopNode | None:
        new_initializer = self._handle(node.initializer) if node.initializer is not None else None
        new_iterator = self._handle(node.iterator) if node.iterator is not None else None
        new_condition = (
            self._handle(node.condition, parent=node, label="condition") if node.condition is not None else None
        )

        # note that initializer and iterator are both statements, so they can return empty tuples
        # TODO: Handle the case where multiple statements are returned
        if new_initializer == ():
            new_initializer = None
        if new_iterator == ():
            new_iterator = None

        seq_node = self._handle(node.sequence_node, parent=node, label="body", index=0)
        if seq_node is not None or new_initializer is not None or new_iterator is not None or new_condition is not None:
            return LoopNode(
                node.sort,
                new_condition if new_condition is not None else node.condition,
                seq_node if seq_node is not None else node.sequence_node,
                addr=node.addr,
                continue_addr=node.continue_addr,
                initializer=new_initializer if new_initializer is not None else node.initializer,
                iterator=new_iterator if new_iterator is not None else node.iterator,
            )
        return None

    def _handle_Condition(self, node, **kwargs):
        new_true_node = self._handle(node.true_node, parent=node, index=0) if node.true_node is not None else None

        new_false_node = self._handle(node.false_node, parent=node, index=1) if node.false_node is not None else None

        new_condition = (
            self._handle(node.condition, parent=node, label="condition") if node.condition is not None else None
        )

        if new_true_node is None and new_false_node is None and new_condition is None:
            return None

        return ConditionNode(
            node.addr,
            node.reaching_condition,
            node.condition if new_condition is None else new_condition,
            node.true_node if new_true_node is None else new_true_node,
            false_node=node.false_node if new_false_node is None else new_false_node,
        )

    def _handle_CascadingCondition(self, node: CascadingConditionNode, **kwargs):
        cond_nodes_changed = False
        new_condition_and_nodes = []
        for index, (cond, child_node) in enumerate(node.condition_and_nodes):
            new_child = self._handle(child_node, parent=node, index=index)
            if new_child is not None:
                cond_nodes_changed = True
                new_condition_and_nodes.append((cond, new_child))
            else:
                new_condition_and_nodes.append((cond, child_node))

        new_else = None
        if node.else_node is not None:
            new_else = self._handle(node.else_node, parent=node, index=-1)

        if cond_nodes_changed or new_else is not None:
            return CascadingConditionNode(
                node.addr,
                new_condition_and_nodes if cond_nodes_changed else node.condition_and_nodes,
                else_node=new_else if new_else is not None else node.else_node,
            )
        return None

    def _handle_ConditionalBreak(self, node: ConditionalBreakNode, **kwargs):  # pylint:disable=no-self-use
        return None

    def _handle_Noop(self, *args, **kwargs):  # pylint:disable=no-self-use
        return None
