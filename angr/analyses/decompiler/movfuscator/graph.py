"""Reify the structured MOV entry as basic blocks for AIL consumers."""

from __future__ import annotations

from itertools import count

import networkx

from angr import ailment
from angr.ailment import Expr, Stmt
from angr.analyses.decompiler.structurer_nodes import CascadingConditionNode, ConditionNode, LoopNode, SequenceNode

from .tables import Unsupported


def to_graph(seq: SequenceNode, ids: count) -> networkx.DiGraph:
    """Connect structured AIL to its continuation, retaining distinct visits to a native address.

    The code generator still needs a tree with implicit fallthrough. Copy its
    basic blocks before adding jumps and keep the statement/expression tags.
    """
    graph = networkx.DiGraph()

    def block(addr, *stmts):
        return ailment.Block(addr, 0, statements=list(stmts), idx=next(ids))

    def connect(src, dst, condition=None, other=None):
        if dst is None:
            raise Unsupported("unterminated recovered path")
        target = Expr.Const(next(ids), dst.addr, 32, ins_addr=src.addr)
        if condition is None:
            jump = Stmt.Jump(next(ids), target, target_idx=dst.idx, ins_addr=src.addr)
        else:
            if other is None:
                raise Unsupported("unterminated recovered branch")
            jump = Stmt.ConditionalJump(
                next(ids),
                condition,
                target,
                Expr.Const(next(ids), other.addr, 32, ins_addr=src.addr),
                true_target_idx=dst.idx,
                false_target_idx=other.idx,
                ins_addr=src.addr,
            )
        src.statements = [*src.statements, jump]
        graph.add_edge(src, dst)
        if other is not None:
            graph.add_edge(src, other)
        return src

    def emit(node, after):
        if node is None:
            return after
        if isinstance(node, ailment.Block):
            if node.statements and isinstance(node.statements[-1], Stmt.Return):
                graph.add_node(node)
                return node
            return connect(node.copy(), after)
        if isinstance(node, SequenceNode):
            for child in reversed(node.nodes):
                after = emit(child, after)
            return after
        if isinstance(node, ConditionNode):
            return connect(block(node.addr), emit(node.true_node, after), node.condition, emit(node.false_node, after))
        if isinstance(node, CascadingConditionNode):
            alternative = emit(node.else_node, after)
            for cond, child in reversed(node.condition_and_nodes):
                alternative = connect(block(cond.tags["ins_addr"]), emit(child, after), cond, alternative)
            return alternative
        if isinstance(node, LoopNode) and node.sort == "for":
            test = block(node.addr)
            step = connect(block(node.addr, node.iterator), test)
            connect(test, emit(node.sequence_node, step), node.condition, after)
            return connect(block(node.addr, node.initializer), test)
        raise Unsupported("unexpected structured MOV node")

    first = emit(seq, None)
    if first is None or first.addr != seq.addr:
        connect(block(seq.addr), first)
    return graph
