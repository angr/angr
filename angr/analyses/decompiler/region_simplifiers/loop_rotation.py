from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from angr.ailment import AILBlockRewriter, AILBlockViewer, BinaryOpKind, Block
from angr.ailment.block_walker import _ExprHandled
from angr.ailment.expression import BinaryOp, Const, Expression, MultiStatementExpression, Phi, VirtualVariable, negate
from angr.ailment.statement import (
    Assignment,
    ConditionalJump,
    Jump,
    Label,
    Return,
    SideEffectStatement,
    Statement,
    Store,
)
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import (
    BaseNode,
    BreakNode,
    CascadingConditionNode,
    CodeNode,
    ConditionalBreakNode,
    ConditionNode,
    ContinueNode,
    IncompleteSwitchCaseNode,
    LoopNode,
    MultiNode,
    SequenceNode,
    SwitchCaseNode,
)
from angr.analyses.decompiler.utils import (
    is_pure,
    is_statement_terminating,
    sequence_to_blocks,
)
from angr.errors import UnsupportedNodeTypeError

if TYPE_CHECKING:
    from angr.ailment import Manager
    from angr.analyses.decompiler.variable_map import VariableMap
    from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
    from angr.sim_variable import SimVariable

_SWAPPED_RELATIONS = {BinaryOpKind.CmpLT: BinaryOpKind.CmpGT, BinaryOpKind.CmpLE: BinaryOpKind.CmpGE}
_RELATIONS = {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE}


class VVarCollector(AILBlockViewer):
    """
    Collect the virtual variables of blocks, statements and expressions.
    """

    def __init__(self):
        super().__init__()
        self.vvars: dict[int, VirtualVariable] = {}
        self.occurrences: dict[int, int] = {}

    def _handle_VirtualVariable(self, expr_idx, expr: VirtualVariable, stmt_idx, stmt, block):
        self.vvars.setdefault(expr.varid, expr)
        self.occurrences[expr.varid] = self.occurrences.get(expr.varid, 0) + 1


class _NodeVVarWalker(SequenceWalker):
    """
    Feed every block, statement and expression under a structured node to a VVarCollector.
    """

    def __init__(self, collector: VVarCollector):
        super().__init__(update_seqnode_in_place=False, force_forward_scan=True)
        self._collector = collector

    def _handle(self, node, **kwargs):
        if isinstance(node, Block):
            self._collector.walk(node)
        elif isinstance(node, Expression):
            self._collector.walk_expression(node)
        elif isinstance(node, Statement):
            self._collector.walk_statement(node)
        else:
            super()._handle(node, **kwargs)

    def _handle_CascadingCondition(self, node: CascadingConditionNode, **kwargs):
        for cond, _ in node.condition_and_nodes:
            self._handle(cond)
        return super()._handle_CascadingCondition(node, **kwargs)

    def _handle_ConditionalBreak(self, node: ConditionalBreakNode, **kwargs):
        self._handle(node.condition)


def collect_vvars(node: BaseNode | Block) -> VVarCollector:
    """
    Collect the virtual variables under a structured node.
    """
    collector = VVarCollector()
    _NodeVVarWalker(collector).walk(node)
    return collector


def _has_jump(body: SequenceNode, *jump_types: type) -> bool:
    """
    Whether a loop body has a break or continue of the given types, not counting nested loops.
    """
    found = []
    handlers = dict.fromkeys(jump_types, lambda node, **_: found.append(node))
    handlers[LoopNode] = lambda *_, **__: None
    SequenceWalker(handlers=handlers).walk(body)
    return bool(found)


def _plain_blocks(nodes: list) -> list[Block] | None:
    """
    The blocks of nodes that are all blocks or multi-nodes; None if there are other nodes.
    """
    if not all(isinstance(node, (Block, MultiNode)) for node in nodes):
        return None
    return [block for node in nodes for block in (node.nodes if isinstance(node, MultiNode) else [node])]


class _Substitution(AILBlockRewriter):
    """
    Replace virtual variables, and expressions that equal the definition of a virtual variable, with loop variables.
    """

    def __init__(
        self, vvars: dict[int, VirtualVariable] | dict[int, Const], patterns: list[tuple[Expression, Expression]]
    ):
        super().__init__(update_block=False)
        self.vvars = vvars
        self.patterns = patterns

    def _enter_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        for pattern, replacement in self.patterns:
            if expr.bits == replacement.bits and expr.likes(pattern):
                return _ExprHandled(replacement)
        return expr

    def _handle_VirtualVariable(self, expr_idx, expr: VirtualVariable, stmt_idx, stmt, block):  # type: ignore
        replacement = self.vvars.get(expr.varid)
        return replacement if replacement is not None and replacement.bits == expr.bits else expr

    def expr(self, expr: Expression) -> Expression:
        new = self.walk_expression(expr)
        return expr if new is None else new

    def stmt(self, stmt: Statement) -> Statement:
        new = self.walk_statement(stmt)
        return stmt if new is None else new


def _canonical_test(expr: Expression) -> tuple[BinaryOpKind, Expression, Expression | int, bool] | bool | None:
    """
    A comparison as (op, lhs, rhs, signed) with `<` and `<=` swapped and an unsigned `x > 0` or `x >= 1` as `x != 0`;
    its value if both sides are constants.
    """
    if not isinstance(expr, BinaryOp):
        return None
    op = expr.op
    lhs, rhs = expr.operands
    if op in _SWAPPED_RELATIONS:
        op = _SWAPPED_RELATIONS[op]
        lhs, rhs = rhs, lhs
    if op not in _RELATIONS or lhs.bits != rhs.bits:
        return None
    signed = expr.signed and op in (BinaryOpKind.CmpGT, BinaryOpKind.CmpGE)
    if isinstance(lhs, Const) and not isinstance(rhs, Const) and op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
        lhs, rhs = rhs, lhs
    if not isinstance(rhs, Const):
        return op, lhs, rhs, signed
    if not isinstance(rhs.value, int):
        return None
    mask = (1 << rhs.bits) - 1
    sign = 1 << (rhs.bits - 1)

    def _value(const: Const) -> int:
        value = const.value & mask
        return value - (mask + 1) if signed and value & sign else value

    b = _value(rhs)
    if isinstance(lhs, Const):
        if not isinstance(lhs.value, int):
            return None
        a = _value(lhs)
        if op == BinaryOpKind.CmpEQ:
            return a == b
        if op == BinaryOpKind.CmpNE:
            return a != b
        return a > b if op == BinaryOpKind.CmpGT else a >= b
    if not signed and ((op == BinaryOpKind.CmpGT and b == 0) or (op == BinaryOpKind.CmpGE and b == 1)):
        return BinaryOpKind.CmpNE, lhs, 0, False
    return op, lhs, b, signed


def _same_test(a: Expression, b: Expression) -> bool:
    """
    Whether two comparisons are the same test.
    """
    test_a = _canonical_test(a)
    test_b = _canonical_test(b)
    if test_a is None or test_b is None or isinstance(test_a, bool) or isinstance(test_b, bool):
        return False
    if test_a[0] != test_b[0] or test_a[3] != test_b[3] or not test_a[1].likes(test_b[1]):
        return False
    rhs_a, rhs_b = test_a[2], test_b[2]
    if isinstance(rhs_a, int) or isinstance(rhs_b, int):
        return rhs_a == rhs_b
    return rhs_a.likes(rhs_b)


def _conjuncts(cond: Expression) -> list[Expression]:
    if isinstance(cond, BinaryOp) and cond.op == BinaryOpKind.LogicalAnd:
        return [c for operand in cond.operands for c in _conjuncts(operand)]
    return [cond]


def _single_block(node) -> Block | None:
    while True:
        if isinstance(node, CodeNode):
            node = node.node
        elif isinstance(node, (SequenceNode, MultiNode)) and len(node.nodes) == 1:
            node = node.nodes[0]
        else:
            return node if isinstance(node, Block) else None


def _has_side_effect(stmt: Statement) -> bool:
    if isinstance(stmt, (Store, SideEffectStatement)):
        return True
    if isinstance(stmt, Assignment):
        return not is_pure(stmt.src, True)
    return not isinstance(stmt, Label)


def _definition_patterns(
    blocks: list[Block], mapping: dict[int, VirtualVariable]
) -> list[tuple[Expression, VirtualVariable]]:
    """
    For `v = e` at the end of the blocks with `v` in the mapping, `e` equals `v` at the point right after the blocks.
    """
    patterns = []
    clobbered = False
    for block in reversed(blocks):
        for stmt in reversed(block.statements):
            if (
                isinstance(stmt, Assignment)
                and isinstance(stmt.dst, VirtualVariable)
                and stmt.dst.varid in mapping
                and not isinstance(stmt.src, (Const, Phi))
                and is_pure(stmt.src, not clobbered)
            ):
                patterns.append((stmt.src, mapping[stmt.dst.varid]))
            if _has_side_effect(stmt):
                clobbered = True
    return patterns


def _terminal_statements(node) -> list[Statement] | None:
    """
    The statements of a node that is only blocks and ends with a return.
    """
    stmts: list[Statement] = []
    nodes = [node]
    while nodes:
        node = nodes.pop()
        if isinstance(node, Block):
            stmts += node.statements
        elif isinstance(node, (SequenceNode, MultiNode)):
            nodes += reversed(node.nodes)
        elif isinstance(node, CodeNode):
            nodes.append(node.node)
        else:
            return None
    if not stmts or not isinstance(stmts[-1], Return):
        return None
    return stmts


class _ExitReplacer(SequenceWalker):
    """
    Replace the branches of a loop body that are the exit code of the loop with breaks.
    """

    def __init__(self, is_exit: Callable[[list[Statement]], bool]):
        # a break in a nested loop or switch leaves only that node
        super().__init__(
            handlers=dict.fromkeys((LoopNode, SwitchCaseNode, IncompleteSwitchCaseNode), self._handle_Noop)
        )
        self._is_exit = is_exit

    def _break_for(self, branch):
        stmts = _terminal_statements(branch)
        return BreakNode(branch.addr, None) if stmts is not None and self._is_exit(stmts) else branch

    def _handle_Condition(self, node: ConditionNode, **kwargs):
        node.true_node = self._break_for(node.true_node)
        node.false_node = self._break_for(node.false_node)
        return super()._handle_Condition(node, **kwargs)


class _GotoFinder(SequenceWalker):
    """
    For each goto to a label, collect the conditions that hold when it jumps. Raises UnsupportedNodeTypeError on unknown
    nodes, which may hide a goto.
    """

    def __init__(self, target: int, target_idx: int | None):
        super().__init__(
            handlers={Block: self._handle_Block, BreakNode: self._handle_Noop, ContinueNode: self._handle_Noop},
            exception_on_unsupported=True,
        )
        self._target = target
        self._target_idx = target_idx
        self.sites: list[list[Expression]] = []
        self.has_indirect_jump = False

    def _is_target(self, expr: Expression | None, idx: int | None) -> bool:
        return isinstance(expr, Const) and expr.value == self._target and idx == self._target_idx

    def _handle(self, node, **kwargs):
        return None if isinstance(node, (Expression, Statement)) else super()._handle(node, **kwargs)

    def _handle_Block(self, node: Block, facts: list[Expression] | None = None, **kwargs):
        for stmt in node.statements:
            if isinstance(stmt, Jump):
                if not isinstance(stmt.target, Const):
                    self.has_indirect_jump = True
                elif self._is_target(stmt.target, stmt.target_idx):
                    self.sites.append(facts if facts is not None and len(node.statements) == 1 else [])
            elif isinstance(stmt, ConditionalJump) and (
                self._is_target(stmt.true_target, stmt.true_target_idx)
                or self._is_target(stmt.false_target, stmt.false_target_idx)
            ):
                self.sites.append([])

    def _handle_Condition(self, node: ConditionNode, **kwargs):
        block = _single_block(node.true_node)
        if block is None or not is_pure(node.condition, True):
            return super()._handle_Condition(node, **kwargs)
        self._handle_Block(block, facts=_conjuncts(node.condition))
        if node.false_node is not None:
            self._handle(node.false_node, parent=node, index=1)
        return None


@dataclass
class _LoopVariables:
    """
    The loop-carried variables of a loop: each phi variable of the loop head, and how it is set on entry and by
    iterations.
    """

    # vvar ID of an entry value / of a value from an iteration -> phi variable
    entry: dict[int, VirtualVariable] = field(default_factory=dict)
    latch: dict[int, VirtualVariable] = field(default_factory=dict)
    # phi variable ID -> vvar IDs it takes from iterations
    latch_sources: dict[int, set[int]] = field(default_factory=dict)
    # vvar ID -> defining statement in the loop body
    defs: dict[int, Statement] = field(default_factory=dict)
    # copies of phi variables
    aliases: dict[int, int] = field(default_factory=dict)


class RotatedLoopSimplifier(SequenceWalker):
    """
    Undo loop rotation. Compilers turn `while (c) body` into a guard and a bottom-tested loop:

        if (c) { do { body } while (c); }       ==>  while (c) { body }
        if (!c) return x; while (1) { body; if (!c) return x; }   ==>  while (c) { body } return x;

    The rewrite happens when the guard is the loop condition at the entry values of the loop variables, or when both
    bound a counter that steps by one. A bottom-tested loop also becomes a while loop, with the guard kept, when its
    condition at the entry values is one of the conditions of the enclosing guard.
    """

    def __init__(
        self,
        region,
        ail_manager: Manager,
        functions,
        variable_manager: VariableManagerInternal | None,
        variable_map: VariableMap,
    ):
        # the handlers change nodes in place and never return new ones
        super().__init__(update_seqnode_in_place=False, force_forward_scan=True)
        self._region = region
        self._manager = ail_manager
        self._functions = functions
        self._variable_manager = variable_manager
        self._variable_map = variable_map
        self.walk(region)

    #
    # Traversal
    #

    def _handle_Sequence(self, node: SequenceNode, **kwargs):
        super()._handle_Sequence(node, **kwargs)
        i = 0
        while i < len(node.nodes):
            if self._derotate_at(node, i):
                continue
            child = node.nodes[i]
            if isinstance(child, ConditionNode):
                # the guard stays, so we only rewrite the loop in its branch
                self._derotate_in_branch(child)
            i += 1

    def _handle_Condition(self, node: ConditionNode, parent=None, **kwargs):
        super()._handle_Condition(node, **kwargs)
        # _handle_Sequence() first tries to remove the guard
        if not isinstance(parent, SequenceNode):
            self._derotate_in_branch(node)

    def _derotate_at(self, seq: SequenceNode, i: int) -> bool:
        node = seq.nodes[i]
        pre = (_plain_blocks(seq.nodes[i - 1 : i]) or [])[-1:] if i > 0 else []
        if not isinstance(node, ConditionNode) or node.true_node is None:
            return False
        if node.false_node is None:
            if self._derotate_wrapped(seq, i, node, pre):
                return True
            # if (!g) return x; init; while (1) { .. }
            j = i + 1
            while j < len(seq.nodes) and isinstance(seq.nodes[j], (Block, MultiNode)):
                j += 1
            if j != len(seq.nodes) - 1:
                return False
            inits = _plain_blocks(seq.nodes[i + 1 : j])
            assert inits is not None
            new_nodes = self._derotate_endless(
                negate(node.condition, self._manager), node.true_node, inits, seq.nodes[j], pre
            )
            if new_nodes is None:
                return False
            seq.nodes[i:] = new_nodes
            return True
        # if (g) { init; while (1) { .. } } else return x;
        for negated, body, exit_node in (
            (False, node.true_node, node.false_node),
            (True, node.false_node, node.true_node),
        ):
            inits, loop = self._inits_and_loop(body)
            if loop is None:
                continue
            cond = negate(node.condition, self._manager) if negated else node.condition
            new_nodes = self._derotate_endless(cond, exit_node, inits, loop, pre)
            if new_nodes is not None:
                seq.nodes[i : i + 1] = new_nodes
                return True
        return False

    #
    # Shapes
    #

    @staticmethod
    def _inits_and_loop(node) -> tuple[list[Block], LoopNode | None]:
        while isinstance(node, CodeNode):
            node = node.node
        if isinstance(node, LoopNode):
            return [], node
        if isinstance(node, SequenceNode) and node.nodes and isinstance(node.nodes[-1], LoopNode):
            inits = _plain_blocks(node.nodes[:-1])
            if inits is not None:
                return inits, node.nodes[-1]
        return [], None

    def _bottom_test(self, loop: LoopNode) -> tuple[Expression, list[Block], Block | None] | None:
        """
        The condition of a do-while loop, the blocks that run right before it, and the block to append to the body
        when the condition carries statements.
        """
        if loop.sort != "do-while" or loop.condition is None:
            return None
        cond = loop.condition
        if not isinstance(cond, MultiStatementExpression):
            return cond, self._last_block(loop.sequence_node), None
        # copies made for leaving SSA; they can end the body unless a continue would skip them
        if not all(
            isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and is_pure(stmt.src, False)
            for stmt in cond.stmts
        ) or _has_jump(loop.sequence_node, ContinueNode):
            return None
        block = Block(cond.stmts[0].tags["ins_addr"], 0, statements=list(cond.stmts))
        return cond.expr, [block], block

    def _derotate_wrapped(self, seq: SequenceNode, i: int, guard: ConditionNode, pre: list[Block]) -> bool:
        # if (g) { init; do { body } while (c); }
        inits, loop = self._inits_and_loop(guard.true_node)
        if loop is None:
            return False
        bottom = self._bottom_test(loop)
        if bottom is None:
            return False
        bottom_cond, latch, extra = bottom
        lv = self._loop_variables(loop, extra)
        if lv is None:
            return False
        cond = self._entry_condition(guard.condition, bottom_cond, lv, pre + inits, latch)
        if cond is None or not self._hoistable(inits, [*inits, loop], None):
            return False
        seq.nodes[i : i + 1] = [*inits, self._while_loop(loop, cond, extra)]
        return True

    def _derotate_entered(self, loop: LoopNode, pre: list[Block], facts: list[Expression]) -> LoopNode | None:
        """
        `do { body } while (c)` is `while (c) { body }` when `c` for the entry values of the loop variables is one of
        `facts`.
        """
        bottom = self._bottom_test(loop)
        if bottom is None:
            return None
        bottom_cond, latch, extra = bottom
        lv = self._loop_variables(loop, extra)
        if lv is None:
            return None
        if _definition_patterns(latch, lv.latch) and _has_jump(loop.sequence_node, ContinueNode):
            # A continue skips the block whose definitions rewrite the test
            return None
        head_cond = self._head_condition(bottom_cond, lv, latch)
        if head_cond is None:
            return None
        entry_cond = self._at_entry(head_cond, lv, pre)
        if not any(_same_test(entry_cond, fact) for fact in facts):
            return None
        return self._while_loop(loop, head_cond, extra)

    def _derotate_in_branch(self, guard: ConditionNode) -> None:
        """
        `if (a && c) { init; do { body } while (c); .. }`: the guard stays and the loop becomes a while loop.
        """
        if guard.true_node is None or not is_pure(guard.condition, True):
            return
        facts = _conjuncts(guard.condition)
        body = guard.true_node
        while isinstance(body, CodeNode):
            body = body.node
        if isinstance(body, LoopNode):
            new_loop = self._derotate_entered(body, [], facts)
            if new_loop is not None:
                guard.true_node = new_loop
        elif isinstance(body, SequenceNode):
            pre: list[Block] = []
            for i, child in enumerate(body.nodes):
                if isinstance(child, LoopNode):
                    new_loop = self._derotate_entered(child, pre, facts)
                    if new_loop is not None:
                        body.nodes[i] = new_loop
                    return
                blocks = _plain_blocks([child])
                if blocks is None or not all(self._keeps_facts(block, facts) for block in blocks):
                    return
                pre += blocks

    def _keeps_facts(self, block: Block, facts: list[Expression]) -> bool:
        """
        Whether some facts that hold before a block hold after it. Removes the others from `facts`.
        """
        for stmt in block.statements:
            if isinstance(stmt, Label):
                # Control also reaches the label from gotos
                sites = self._goto_facts(stmt)
                if sites is None:
                    return False
                facts[:] = [fact for fact in facts if all(any(fact.likes(other) for other in site) for site in sites)]
            elif not (
                isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and is_pure(stmt.src, True)
            ):
                return False
        return bool(facts)

    def _goto_facts(self, label: Label) -> list[list[Expression]] | None:
        """
        For each goto to a label, the conditions that hold when it jumps; None if the jumps cannot all be found.
        """
        if "ins_addr" not in label.tags:
            return None
        finder = _GotoFinder(label.tags["ins_addr"], label.tags.get("block_idx"))
        try:
            finder.walk(self._region)
        except UnsupportedNodeTypeError:
            return None
        return None if finder.has_indirect_jump else finder.sites

    def _derotate_endless(
        self, guard: Expression, exit_node, inits: list[Block], loop, pre: list[Block]
    ) -> list | None:
        """
        `guard` enters `init; while (1) { body; if (!c) return x; }` and otherwise control goes to `exit_node`, which
        is `return x`. Return the nodes of `init; while (c) { body } return x;`.
        """
        exit_stmts = _terminal_statements(exit_node)
        if exit_stmts is None:
            return None
        if not (
            isinstance(loop, LoopNode)
            and loop.sort == "while"
            and (loop.condition is None or (isinstance(loop.condition, Const) and loop.condition.value == 1))
            and loop.iterator is None
            and loop.initializer is None
        ):
            return None
        if _has_jump(loop.sequence_node, BreakNode, ConditionalBreakNode, ContinueNode):
            return None
        lv = self._loop_variables(loop, None)
        if lv is None:
            return None

        entry_subst = _Substitution(lv.entry, _definition_patterns(pre + inits, lv.entry))
        new_exit_stmts = [entry_subst.stmt(stmt) for stmt in exit_stmts]
        if any(isinstance(stmt, Label) for stmt in exit_stmts) and any(
            new is not old for new, old in zip(new_exit_stmts, exit_stmts)
        ):
            # a goto to the exit code expects it as it is
            return None
        expected_exit = [stmt for stmt in new_exit_stmts if not isinstance(stmt, Label)]
        latch_subst = _Substitution(lv.latch, [])

        def _same_exit(stmts: list[Statement]) -> bool:
            return len(stmts) == len(expected_exit) and all(
                latch_subst.stmt(a).likes(b) for a, b in zip(stmts, expected_exit)
            )

        def _test_condition(test: ConditionNode, latch: list[Block]) -> Expression | None:
            test_stmts = _terminal_statements(test.true_node)
            if (
                test_stmts is None
                or any(isinstance(stmt, Label) for stmt in test_stmts)
                or self._reads_loop_variables(test_stmts, lv)
                or not _same_exit(test_stmts)
            ):
                return None
            return self._entry_condition(guard, negate(test.condition, self._manager), lv, pre + inits, latch)

        # every path to the back edge either ends with the exit test or leaves the tested variables alone
        candidates: list[tuple[SequenceNode, ConditionNode, list]] = []
        silent: list[list] = []
        self._tail_paths(loop.sequence_node, [], candidates, silent)
        cond = None
        tests: list[tuple[SequenceNode, ConditionNode]] = []
        for parent, test, prefix in candidates:
            test_cond = _test_condition(test, [n for n in parent.nodes[-2:-1] if isinstance(n, Block)])
            if test_cond is not None and (cond is None or cond.likes(test_cond)):
                cond = test_cond
                tests.append((parent, test))
            else:
                silent.append([*prefix, test])
        if cond is None:
            return None
        if silent:
            if not is_pure(cond, False):
                return None
            collector = VVarCollector()
            collector.walk_expression(cond)
            changed = set()
            for phi_id in collector.vvars:
                changed |= {v for v in lv.latch_sources.get(phi_id, ()) if phi_id not in (v, lv.aliases.get(v))}
            for prefix in silent:
                for block in sequence_to_blocks(SequenceNode(0, nodes=prefix)):
                    if any(v in changed for stmt in block.statements for v in self._defined_vvars(stmt)):
                        return None
        if not self._hoistable(inits, None, exit_node):
            return None

        for parent, test in tests:
            parent.nodes.remove(test)
        # the exit code now follows the loop; other copies of it in the body leave through a break
        _ExitReplacer(lambda stmts: _same_exit(stmts) and not any(isinstance(stmt, Label) for stmt in stmts)).walk(
            loop.sequence_node
        )
        first = sequence_to_blocks(exit_node)[0]
        exit_block = first.copy(statements=new_exit_stmts)
        return [*inits, self._while_loop(loop, cond, None), exit_block]

    def _tail_paths(self, node, prefix: list, tests: list, silent: list) -> None:
        """
        Collect the ends of the paths through a loop body that reach the back edge: `if (..) return` candidates in
        `tests` and everything else in `silent`, each with the nodes that run before it.
        """
        if isinstance(node, CodeNode):
            self._tail_paths(node.node, prefix, tests, silent)
        elif isinstance(node, SequenceNode):
            if not node.nodes:
                silent.append(prefix)
                return
            last = node.nodes[-1]
            before = prefix + node.nodes[:-1]
            if (
                isinstance(last, ConditionNode)
                and last.false_node is None
                and _terminal_statements(last.true_node) is not None
            ):
                tests.append((node, last, before))
            else:
                self._tail_paths(last, before, tests, silent)
        elif isinstance(node, ConditionNode):
            for branch in (node.true_node, node.false_node):
                if branch is None:
                    silent.append(prefix)
                else:
                    self._tail_paths(branch, prefix, tests, silent)
        elif isinstance(node, Block):
            if not (node.statements and is_statement_terminating(node.statements[-1], self._functions)):
                silent.append([*prefix, node])
        else:
            silent.append([*prefix, node])

    #
    # Conditions
    #

    def _entry_condition(
        self, guard: Expression, bottom: Expression, lv: _LoopVariables, pre: list[Block], latch: list[Block]
    ) -> Expression | None:
        """
        The condition of the loop as a head test, if the guard is that test on entry and `bottom` is that test after
        an iteration.
        """
        head_bottom = self._head_condition(bottom, lv, latch)
        if head_bottom is None:
            return None
        head_guard = _Substitution(lv.entry, _definition_patterns(pre, lv.entry)).expr(guard)
        if head_guard.likes(head_bottom):
            return head_guard
        cond = self._counter_condition(head_guard, head_bottom, lv, pre)
        if cond is None and _same_test(self._at_entry(head_bottom, lv, pre), self._at_entry(head_guard, lv, pre)):
            # `i = 0; if (n != 0) do { .. } while (n > i)`, unsigned
            return head_bottom
        return cond

    def _at_entry(self, cond: Expression, lv: _LoopVariables, pre: list[Block]) -> Expression:
        """
        A head test with the loop variables that enter the loop as constants replaced by them.
        """
        consts: dict[int, Const] = {}
        for phi_id in lv.latch_sources:
            phi_var = next((var for var in lv.entry.values() if var.varid == phi_id), None)
            if phi_var is not None:
                const = self._constant_entry_value(phi_var, lv, pre)
                if const is not None:
                    consts[phi_id] = const
        return _Substitution(consts, []).expr(cond) if consts else cond

    def _head_condition(self, bottom: Expression, lv: _LoopVariables, latch: list[Block]) -> Expression | None:
        """
        A test at the bottom of the loop body, written with the loop variables as they are at the next loop head.
        """
        patterns = _definition_patterns(latch, lv.latch)
        # a test of the value before the update is not the head test of the next iteration
        blanks = [(pattern, Const(None, 0, var.bits)) for pattern, var in patterns]
        if self._reads_loop_variables([_Substitution({}, blanks).expr(bottom)], lv):  # type: ignore
            return None
        return _Substitution(lv.latch, patterns).expr(bottom)

    def _counter_condition(
        self, guard: Expression, bottom: Expression, lv: _LoopVariables, pre: list[Block]
    ) -> Expression | None:
        """
        guard `init < bound`, loop `do { ..; i += 1; } while (i != bound)`: the head test is `i < bound`. The same
        with `>` and a decrement.
        """
        if not (isinstance(bottom, BinaryOp) and bottom.op == BinaryOpKind.CmpNE):
            return None
        counter, bound = bottom.operands
        if not (isinstance(counter, VirtualVariable) and counter.varid in lv.latch_sources):
            counter, bound = bound, counter
        if not (isinstance(counter, VirtualVariable) and counter.varid in lv.latch_sources):
            return None
        step = self._counter_step(counter, lv)
        if step is None or bound.bits != counter.bits or not self._is_invariant(bound, lv):
            return None

        if not (isinstance(guard, BinaryOp) and guard.op in (BinaryOpKind.CmpLT, BinaryOpKind.CmpGT)):
            return None
        low, high = guard.operands if guard.op == BinaryOpKind.CmpLT else guard.operands[::-1]
        start, limit = (low, high) if step == 1 else (high, low)
        if not limit.likes(bound):
            return None
        if not start.likes(counter):
            # the counter may start from a constant
            init = self._constant_entry_value(counter, lv, pre)
            if init is None or not (isinstance(start, Const) and start.value == init.value):
                return None
        return BinaryOp(
            self._manager.next_atom(),
            BinaryOpKind.CmpLT if step == 1 else BinaryOpKind.CmpGT,
            [counter, bound],
            guard.signed,
            bits=guard.bits,
            **guard.tags,
        )

    @staticmethod
    def _counter_step(counter: VirtualVariable, lv: _LoopVariables) -> int | None:
        sources = lv.latch_sources[counter.varid]
        if len(sources) != 1:
            return None
        stmt = lv.defs.get(next(iter(sources)))
        if not (
            isinstance(stmt, Assignment)
            and isinstance(stmt.src, BinaryOp)
            and stmt.src.op in (BinaryOpKind.Add, BinaryOpKind.Sub)
        ):
            return None
        base, delta = stmt.src.operands
        if not (
            isinstance(base, VirtualVariable)
            and (base.varid == counter.varid or lv.aliases.get(base.varid) == counter.varid)
            and isinstance(delta, Const)
            and isinstance(delta.value, int)
        ):
            return None
        value = delta.value if stmt.src.op == BinaryOpKind.Add else -delta.value
        value &= (1 << delta.bits) - 1
        if value == 1:
            return 1
        if value == (1 << delta.bits) - 1:
            return -1
        return None

    @staticmethod
    def _is_invariant(expr: Expression, lv: _LoopVariables) -> bool:
        if isinstance(expr, Const):
            return True
        return isinstance(expr, VirtualVariable) and expr.varid not in lv.defs

    @staticmethod
    def _constant_entry_value(phi_var: VirtualVariable, lv: _LoopVariables, pre: list[Block]) -> Const | None:
        entries = [varid for varid, phi in lv.entry.items() if phi.varid == phi_var.varid]
        if len(entries) != 1:
            return None
        for block in reversed(pre):
            for stmt in reversed(block.statements):
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and stmt.dst.varid == entries[0]
                ):
                    return stmt.src if isinstance(stmt.src, Const) and isinstance(stmt.src.value, int) else None
        return None

    #
    # Loops
    #

    @staticmethod
    def _reads_loop_variables(parts: list[Expression] | list[Statement], lv: _LoopVariables) -> bool:
        collector = VVarCollector()
        for part in parts:
            if isinstance(part, Statement):
                collector.walk_statement(part)
            else:
                collector.walk_expression(part)
        return any(varid in lv.latch_sources or varid in lv.aliases for varid in collector.vvars)

    @staticmethod
    def _defined_vvars(stmt: Statement) -> list[int]:
        if isinstance(stmt, Assignment):
            return [stmt.dst.varid] if isinstance(stmt.dst, VirtualVariable) else []
        if isinstance(stmt, SideEffectStatement):
            return [ret.varid for ret in (stmt.ret_expr, stmt.fp_ret_expr) if isinstance(ret, VirtualVariable)]
        return []

    def _loop_variables(self, loop: LoopNode, extra: Block | None) -> _LoopVariables | None:
        lv = _LoopVariables()
        head: Block | None = None
        blocks = sequence_to_blocks(loop.sequence_node)
        for part in blocks if extra is None else [*blocks, extra]:
            if head is None:
                head = part
            for stmt in part.statements:
                for varid in self._defined_vvars(stmt):
                    lv.defs[varid] = stmt
        if head is None:
            return None
        node = loop.sequence_node
        while isinstance(node, (SequenceNode, MultiNode, CodeNode)):
            if isinstance(node, CodeNode):
                node = node.node
            elif not node.nodes:
                return None
            else:
                node = node.nodes[0]
        if node is not head:
            # the loop head is not a block; its phi statements are out of reach
            return None

        for stmt in head.statements:
            if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)):
                continue
            if isinstance(stmt.src, Phi):
                lv.latch_sources[stmt.dst.varid] = set()
                for _, vvar in stmt.src.src_and_vvars:
                    if vvar is None:
                        return None
                    if vvar.varid in lv.defs:
                        lv.latch[vvar.varid] = stmt.dst
                        lv.latch_sources[stmt.dst.varid].add(vvar.varid)
                    else:
                        lv.entry[vvar.varid] = stmt.dst
            elif isinstance(stmt.src, VirtualVariable) and stmt.src.varid in lv.latch_sources:
                lv.aliases[stmt.dst.varid] = stmt.src.varid
        # a value that feeds two phi variables has no single name at the loop head
        for mapping in (lv.entry, lv.latch):
            seen: dict[int, int] = {}
            for stmt in head.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi) and isinstance(stmt.dst, VirtualVariable):
                    for _, vvar in stmt.src.src_and_vvars:
                        if (
                            vvar is not None
                            and vvar.varid in mapping
                            and seen.setdefault(vvar.varid, stmt.dst.varid) != stmt.dst.varid
                        ):
                            return None
        return lv

    @staticmethod
    def _last_block(node) -> list[Block]:
        while isinstance(node, (SequenceNode, MultiNode, CodeNode)):
            if isinstance(node, CodeNode):
                node = node.node
            elif not node.nodes:
                return []
            else:
                node = node.nodes[-1]
        return [node] if isinstance(node, Block) else []

    @staticmethod
    def _while_loop(loop: LoopNode, cond: Expression, extra: Block | None) -> LoopNode:
        body = loop.sequence_node
        if extra is not None:
            body = SequenceNode(
                body.addr, nodes=[*body.nodes, extra] if isinstance(body, SequenceNode) else [body, extra]
            )
        return LoopNode("while", cond, body, addr=loop.addr, continue_addr=loop.continue_addr)

    def _unified(self, vvar: VirtualVariable) -> SimVariable | None:
        if self._variable_manager is None:
            return None
        var = self._variable_map.variable(vvar)
        if var is None:
            return None
        unified = self._variable_manager.unified_variable(var)
        return unified if unified is not None else var

    def _variable_counts(self, node) -> dict[SimVariable, int] | None:
        """
        How often each variable occurs under a node; None if a virtual variable has no variable.
        """
        counts: dict[SimVariable, int] = {}
        collector = collect_vvars(node)
        for varid, vvar in collector.vvars.items():
            var = self._unified(vvar)
            if var is None:
                return None
            counts[var] = counts.get(var, 0) + collector.occurrences[varid]
        return counts

    def _hoistable(self, inits: list[Block], scope: list | None, exit_node) -> bool:
        """
        Statements that ran only when the guard held will run always. They must be assignments that cannot trap, to
        variables that nothing reads when the guard does not hold: nothing outside `scope`, or nothing in `exit_node`.
        """
        dsts: list[VirtualVariable] = []
        for block in inits:
            for stmt in block.statements:
                # a label would let a goto enter the loop past the guard
                if not (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and not isinstance(stmt.src, Phi)
                    and is_pure(stmt.src, False)
                ):
                    return False
                dsts.append(stmt.dst)
        if not dsts:
            return True
        dst_vars = [self._unified(dst) for dst in dsts]
        if any(var is None for var in dst_vars):
            return False
        if scope is None:
            other = self._variable_counts(exit_node)
            return other is not None and not any(var in other for var in dst_vars)
        everywhere = self._variable_counts(self._region)
        inside = self._variable_counts(SequenceNode(0, nodes=scope))
        if everywhere is None or inside is None:
            return False
        return all(everywhere.get(var, 0) == inside.get(var, 0) for var in dst_vars)
