# pylint:disable=unused-argument,arguments-differ
from __future__ import annotations

from typing import TYPE_CHECKING

from angr import ailment
from angr.ailment.expression import ITE, Convert, Expression, Load, VirtualVariable, negate
from angr.ailment.statement import Assignment, Statement, Store
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import ConditionNode, SequenceNode

if TYPE_CHECKING:
    from angr.ailment import Manager


class ConditionalUpdateUnfolder(SequenceWalker):
    """
    Rewrite `v = c ? x : v;` into `if (c) v = x;` and `*p = c ? x : *p;` into `if (c) *p = x;`.
    """

    def __init__(self, node, manager: Manager):
        super().__init__({ailment.Block: self._handle_Block})
        self.manager = manager
        self.walk(node)

    def _conditional_update(self, stmt: Statement) -> tuple[Expression, Statement] | None:
        """
        :return: The condition and the statement that only runs when the condition holds.
        """
        if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and isinstance(stmt.src, ITE):
            ite = stmt.src
            if ite.iffalse.likes(stmt.dst):
                value = self._value_under(ite.cond, True, ite.iftrue)
                return ite.cond, Assignment(stmt.idx, stmt.dst, value, **stmt.tags)
            if ite.iftrue.likes(stmt.dst):
                value = self._value_under(ite.cond, False, ite.iffalse)
                return negate(ite.cond, self.manager), Assignment(stmt.idx, stmt.dst, value, **stmt.tags)
        elif isinstance(stmt, Store) and isinstance(stmt.data, ITE) and stmt.guard is None:
            ite = stmt.data
            if self._loads_stored_location(ite.iffalse, stmt):
                value = self._value_under(ite.cond, True, ite.iftrue)
                return ite.cond, Store(stmt.idx, stmt.addr, value, stmt.size, stmt.endness, **stmt.tags)
            if self._loads_stored_location(ite.iftrue, stmt):
                value = self._value_under(ite.cond, False, ite.iffalse)
                return (
                    negate(ite.cond, self.manager),
                    Store(stmt.idx, stmt.addr, value, stmt.size, stmt.endness, **stmt.tags),
                )
        return None

    def _value_under(self, cond: Expression, holds: bool, value: Expression) -> Expression:
        """
        Simplify a value that is only evaluated when the condition holds or when the condition fails.
        """
        if isinstance(value, ITE) and value.cond.likes(cond):
            return self._value_under(cond, holds, value.iftrue if holds else value.iffalse)
        if isinstance(value, Convert):
            operand = self._value_under(cond, holds, value.operand)
            if operand is not value.operand:
                return Convert(value.idx, value.from_bits, value.to_bits, value.is_signed, operand, **value.tags)
        return value

    @staticmethod
    def _loads_stored_location(expr: Expression, stmt: Store) -> bool:
        return isinstance(expr, Load) and expr.size == stmt.size and expr.addr.likes(stmt.addr)

    def _handle_Block(self, node: ailment.Block, **kwargs):
        nodes: list[ailment.Block | ConditionNode] = []
        pending: list[Statement] = []
        for stmt in node.statements:
            update = self._conditional_update(stmt)
            if update is None:
                pending.append(stmt)
                continue
            cond, new_stmt = update
            if pending:
                nodes.append(ailment.Block(node.addr, 0, statements=pending, idx=node.idx))
                pending = []
            ins_addr = stmt.tags.get("ins_addr", node.addr)
            body = ailment.Block(ins_addr, 0, statements=[new_stmt], idx=node.idx)
            nodes.append(ConditionNode(ins_addr, None, cond, body))
        if not any(isinstance(n, ConditionNode) for n in nodes):
            return None
        if pending:
            nodes.append(ailment.Block(node.addr, 0, statements=pending, idx=node.idx))
        return SequenceNode(node.addr, nodes=nodes)
