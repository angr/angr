# pylint:disable=broad-exception-caught,import-outside-toplevel
from __future__ import annotations

import contextlib
import logging
import pathlib
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from types import FunctionType
from typing import TYPE_CHECKING, Any, cast

import networkx

import angr
from angr import ailment
from angr.ailment import Address, AILBlockViewer, BinaryOpKind
from angr.ailment.block import Block
from angr.analyses.decompiler.counters.call_counter import AILBlockCallCounter
from angr.analyses.decompiler.peephole_optimizations.base import (
    PeepholeOptimizationExprBase,
    PeepholeOptimizationMultiStmtBase,
)
from angr.sim_type import SimStruct, SimType, SimTypeArray, SimUnion, TypeRef
from angr.utils.ail import BlockDefs, GraphVVarDefs, is_phi_assignment

from .seq_to_blocks import SequenceToBlocks
from .sequence_walker import SequenceWalker
from .structurer_nodes import (
    BaseNode,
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

if TYPE_CHECKING:
    from archinfo import Arch

    from angr.knowledge_plugins.cfg import IndirectJump
    from angr.sim_variable import SimVariable

pdb = __import__("pdb")
with contextlib.suppress(ImportError):
    pdb = __import__("ipdb")

_l = logging.getLogger(__name__)


def type_fits_variable(ty: SimType, variable: SimVariable, arch: Arch) -> bool:
    """
    Check if a specified type (SimType) fits into a variable.
    """
    inner = ty.type if isinstance(ty, TypeRef) else ty
    if variable.size is None or not isinstance(inner, (SimStruct, SimUnion, SimTypeArray)):
        return True
    size = ty.with_arch(arch).size
    return size is None or size <= variable.size * arch.byte_width


def const_with_value(expr: ailment.Expr.Const, value: int) -> ailment.Expr.Const:
    """
    Return a copy of ``expr`` carrying ``value``. AIL expressions must not be mutated in place: attribute access on a
    statement returns a fresh wrapper, so ``stmt.target.value = x`` silently updates a throwaway copy.
    """
    return ailment.Expr.Const(expr.idx, value, expr.bits, **expr.tags)


def copy_expr_with_tags(expr: ailment.Expr.Expression, **tags) -> ailment.Expr.Expression:
    """
    Return a copy of expr (same idx) with tags merged in.

    Note that `stmt.src.tags[k] = v` is a no-op because stmt.src returns a fresh copy of the expression.
    """
    new_expr = expr.copy()
    new_expr.tags.update(tags)
    return new_expr


def replace_statement(block: ailment.Block, old_stmt: ailment.Stmt.Statement, new_stmt: ailment.Stmt.Statement) -> None:
    """
    Put ``new_stmt`` where ``block`` holds the statement object ``old_stmt``. Statements are immutable, and blocks and
    their copies share them, so a changed statement is written into one block at a time.
    """
    stmts = block.statements
    stmts[next(i for i, stmt in enumerate(stmts) if stmt is old_stmt)] = new_stmt


def update_jump_target(stmt: ailment.Stmt.Jump, old_addr: int, new_addr: int) -> ailment.Stmt.Jump | None:
    """
    A copy of a Jump statement that goes to ``new_addr`` instead of ``old_addr``, or None if the statement does not
    jump to ``old_addr``.
    """
    target = stmt.target
    if isinstance(target, ailment.Expr.Const) and target.value == old_addr:
        return stmt.copy_with(target=const_with_value(target, new_addr))
    return None


def update_conditional_jump_target(
    stmt: ailment.Stmt.ConditionalJump, old_addr: int, new_addr: int
) -> ailment.Stmt.ConditionalJump | None:
    """
    A copy of a ConditionalJump in which every branch that points to ``old_addr`` points to ``new_addr``, or None if
    no branch points to ``old_addr``.
    """
    updates = {}
    tt = stmt.true_target
    if isinstance(tt, ailment.Expr.Const) and tt.value == old_addr:
        updates["true_target"] = const_with_value(tt, new_addr)
    ft = stmt.false_target
    if isinstance(ft, ailment.Expr.Const) and ft.value == old_addr:
        updates["false_target"] = const_with_value(ft, new_addr)
    return stmt.copy_with(**updates) if updates else None


def update_jump_target_idx(block: ailment.Block, addr: int, old_idx: int | None, new_idx: int) -> bool:
    """
    Retarget the last statement of ``block`` (a Jump or ConditionalJump) from block (``addr``, ``old_idx``) to block
    (``addr``, ``new_idx``). ``old_idx`` of None matches any index. Call it whenever an edge is redirected to a copy of
    its target block, or the jump keeps naming the original block. Returns True if a target was updated.

    The statement is replaced, not mutated: graph copies share statement objects, and a pass whose result is discarded
    must not leave the retargeted jump behind in the original graph.
    """
    if not block.statements:
        return False
    stmt = block.statements[-1]
    if isinstance(stmt, ailment.Stmt.Jump):
        target = stmt.target
        if (
            isinstance(target, ailment.Expr.Const)
            and target.value == addr
            and (old_idx is None or stmt.target_idx == old_idx)
        ):
            block.statements[-1] = ailment.Stmt.Jump(stmt.idx, target, target_idx=new_idx, **stmt.tags)
            return True
    elif isinstance(stmt, ailment.Stmt.ConditionalJump):
        tt, ft = stmt.true_target, stmt.false_target
        true_idx, false_idx = stmt.true_target_idx, stmt.false_target_idx
        if isinstance(tt, ailment.Expr.Const) and tt.value == addr and (old_idx is None or true_idx == old_idx):
            true_idx = new_idx
        if isinstance(ft, ailment.Expr.Const) and ft.value == addr and (old_idx is None or false_idx == old_idx):
            false_idx = new_idx
        if (true_idx, false_idx) != (stmt.true_target_idx, stmt.false_target_idx):
            block.statements[-1] = ailment.Stmt.ConditionalJump(
                stmt.idx,
                stmt.condition,
                tt,
                ft,
                true_target_idx=true_idx,
                false_target_idx=false_idx,
                **stmt.tags,
            )
            return True
    return False


def set_conditional_jump_targets(
    stmt: ailment.Stmt.ConditionalJump, true_addr: int, false_addr: int
) -> ailment.Stmt.ConditionalJump:
    """
    A copy of a ConditionalJump (with constant targets) whose branches point at ``true_addr`` and ``false_addr``.
    """
    tt = stmt.true_target
    ft = stmt.false_target
    assert isinstance(tt, ailment.Expr.Const) and isinstance(ft, ailment.Expr.Const)
    return stmt.copy_with(true_target=const_with_value(tt, true_addr), false_target=const_with_value(ft, false_addr))


def remove_last_statement(node):
    stmt = None

    if type(node) is CodeNode:
        stmt = remove_last_statement(node.node)
    elif type(node) is ailment.Block:
        stmt = node.statements[-1]
        node.statements = node.statements[:-1]
    elif type(node) is MultiNode or type(node) is SequenceNode:
        if node.nodes:
            stmt = remove_last_statement(node.nodes[-1])
            if BaseNode.test_empty_node(node.nodes[-1]):
                node.nodes = node.nodes[:-1]
    elif type(node) is ConditionNode:
        if node.true_node is None and node.false_node is not None:
            stmt = remove_last_statement(node.false_node)
        elif node.true_node is not None and node.false_node is None:
            stmt = remove_last_statement(node.true_node)
        else:
            raise NotImplementedError("More than one last statement exist")
    elif type(node) is LoopNode:
        stmt = remove_last_statement(node.sequence_node)
    else:
        raise NotImplementedError(type(node))

    return stmt


def remove_last_statements(node) -> bool:
    if type(node) is CodeNode:
        return remove_last_statements(node.node)
    if type(node) is ailment.Block:
        if not node.statements:
            return False
        node.statements = node.statements[:-1]
        return True
    if type(node) is MultiNode or type(node) is SequenceNode:
        if node.nodes:
            remove_last_statements(node.nodes[-1])
            if BaseNode.test_empty_node(node.nodes[-1]):
                node.nodes = node.nodes[:-1]
            return True
        return False
    if type(node) is ConditionNode:
        r = False
        if node.true_node is None and node.false_node is not None:
            r |= remove_last_statements(node.false_node)
        if node.true_node is not None and node.false_node is None:
            r |= remove_last_statements(node.true_node)
        return r
    if type(node) is LoopNode:
        return remove_last_statements(node.sequence_node)
    raise NotImplementedError(type(node))


def append_statement(node, stmt):
    if type(node) is CodeNode:
        append_statement(node.node, stmt)
        return
    if type(node) is ailment.Block:
        node.statements.append(stmt)
        return
    if type(node) is MultiNode:
        if node.nodes:
            append_statement(node.nodes[-1], stmt)
        else:
            raise NotImplementedError("MultiNode without nodes")
        return
    if type(node) is SequenceNode:
        if node.nodes:
            append_statement(node.nodes[-1], stmt)
        else:
            raise NotImplementedError("SequenceNode without nodes")
        return

    raise NotImplementedError(type(node))


def replace_last_statement(node, old_stmt, new_stmt):
    if type(node) is CodeNode:
        replace_last_statement(node.node, old_stmt, new_stmt)
        return
    if type(node) is ailment.Block:
        if node.statements[-1] is old_stmt:
            node.statements[-1] = new_stmt
        return
    if type(node) is MultiNode:
        if node.nodes:
            replace_last_statement(node.nodes[-1], old_stmt, new_stmt)
        return
    if type(node) is SequenceNode:
        if node.nodes:
            replace_last_statement(node.nodes[-1], old_stmt, new_stmt)
        return
    if type(node) is ConditionNode:
        if node.true_node is not None:
            replace_last_statement(node.true_node, old_stmt, new_stmt)
        if node.false_node is not None:
            replace_last_statement(node.false_node, old_stmt, new_stmt)
        return

    raise NotImplementedError(type(node))


def extract_jump_targets(stmt):
    """
    Extract concrete goto targets from a Jump or a ConditionalJump statement.

    :param stmt:    The statement to analyze.
    :return:        A list of known concrete jump targets.
    :rtype:         list
    """

    targets = []

    if isinstance(stmt, ailment.Stmt.Jump):
        if isinstance(stmt.target, ailment.Expr.Const):
            targets.append(stmt.target.value)
    elif isinstance(stmt, ailment.Stmt.ConditionalJump):
        if isinstance(stmt.true_target, ailment.Expr.Const):
            targets.append(stmt.true_target.value)
        if isinstance(stmt.false_target, ailment.Expr.Const):
            targets.append(stmt.false_target.value)

    return targets


def switch_extract_cmp_bounds(
    last_stmt: ailment.Stmt.ConditionalJump | ailment.Stmt.Statement,
) -> tuple[Any, int, int] | None:
    """
    Check the last statement of the switch-case header node, and extract lower+upper bounds for the comparison.

    :param last_stmt:   The last statement of the switch-case header node.
    :return:            A tuple of (comparison expression, lower bound, upper bound), or None
    """

    if not isinstance(last_stmt, ailment.Stmt.ConditionalJump):
        return None
    return switch_extract_cmp_bounds_from_condition(last_stmt.condition)


def switch_extract_cmp_bounds_from_condition(cond: ailment.Expr.Expression) -> tuple[Any, int, int] | None:
    # TODO: Add more operations
    if isinstance(cond, ailment.Expr.BinaryOp):
        op = cond.op
        op0, op1 = cond.operands
        if not isinstance(op1, ailment.Expr.Const):
            # swap them
            match op:
                case BinaryOpKind.CmpLE:
                    op = BinaryOpKind.CmpGE
                case BinaryOpKind.CmpLT:
                    op = BinaryOpKind.CmpGT
                case BinaryOpKind.CmpGE:
                    op = BinaryOpKind.CmpLE
                case BinaryOpKind.CmpGT:
                    op = BinaryOpKind.CmpLT
                case _:
                    # unsupported
                    return None
            op0, op1 = op1, op0

        if op in {BinaryOpKind.CmpLE, BinaryOpKind.CmpLT}:
            if not (isinstance(op1, ailment.Expr.Const) and isinstance(op1.value, int)):
                return None
            cmp_ub = op1.value if op == BinaryOpKind.CmpLE else op1.value - 1
            cmp_lb = 0
            cmp = op0
            if (
                isinstance(cmp, ailment.Expr.BinaryOp)
                and cmp.op == BinaryOpKind.Sub
                and isinstance(cmp.operands[1], ailment.Expr.Const)
                and isinstance(cmp.operands[1].value, int)
            ):
                cmp_ub += cmp.operands[1].value
                cmp_lb += cmp.operands[1].value
                cmp = cmp.operands[0]
            return cmp, cmp_lb, cmp_ub

        if op in {BinaryOpKind.CmpGE, BinaryOpKind.CmpGT}:
            # We got the negated condition here
            #  CmpGE -> CmpLT
            #  CmpGT -> CmpLE
            if not (isinstance(op1, ailment.Expr.Const) and isinstance(op1.value, int)):
                return None
            cmp_ub = op1.value if op == BinaryOpKind.CmpGT else op1.value - 1
            cmp_lb = 0
            cmp = op0
            if (
                isinstance(cmp, ailment.Expr.BinaryOp)
                and cmp.op == BinaryOpKind.Sub
                and isinstance(cmp.operands[1], ailment.Expr.Const)
                and isinstance(cmp.operands[1].value, int)
            ):
                cmp_ub += cmp.operands[1].value
                cmp_lb += cmp.operands[1].value
                cmp = cmp.operands[0]
            return cmp, cmp_lb, cmp_ub

    return None


def switch_extract_switch_expr_from_jump_target(target: ailment.Expr.Expression) -> ailment.Expr.Expression | None:
    """
    Extract the switch expression from the indirect jump target expression.

    :param target:  The target of the indirect jump statement.
    :return:        The extracted expression if successful, or None otherwise.
    """

    # e.g.: Jump (Conv(32->64, (Load(addr=((0x140000000<64> + (vvar_229{reg 80} * 0x4<64>)) + 0x2290<64>),
    #               size=4,
    #               endness=Iend_LE
    #             ) + 0x140000000<32>)))

    found_load = False
    while True:
        if isinstance(target, ailment.Expr.Convert):
            if target.from_bits < target.to_bits:
                target = target.operand
            else:
                return None
        elif isinstance(target, ailment.Expr.BinaryOp):
            if target.op == BinaryOpKind.Add:
                # it must be adding the target expr with a constant
                if isinstance(target.operands[0], ailment.Expr.Const):
                    target = target.operands[1]
                elif isinstance(target.operands[1], ailment.Expr.Const):
                    target = target.operands[0]
                else:
                    return None
            elif target.op == BinaryOpKind.Mul:
                # it must be multiplying the target expr with a constant
                if isinstance(target.operands[0], ailment.Expr.Const):
                    target = target.operands[1]
                elif isinstance(target.operands[1], ailment.Expr.Const):
                    target = target.operands[0]
                else:
                    return None
            elif target.op == BinaryOpKind.And:
                # it must be and-ing the target expr with a constant
                if (
                    isinstance(target.operands[1], ailment.Expr.VirtualVariable)
                    and isinstance(target.operands[0], ailment.Expr.Const)
                ) or (
                    isinstance(target.operands[0], ailment.Expr.VirtualVariable)
                    and isinstance(target.operands[1], ailment.Expr.Const)
                ):
                    break
                return None
            else:
                return None
        elif isinstance(target, ailment.Expr.Load):
            # we want the address!
            found_load = True
            target = target.addr
        elif isinstance(target, ailment.Expr.VirtualVariable):
            break
        else:
            return None
    return target if found_load else None


def _is_niche_decoded_index(expr) -> bool:
    """
    Match ``(x >> (bits - 1)) ? x ^ SIGN_BIT : C`` (or the ``x < 0`` form), the jump table index that rustc computes from
    a niche-encoded enum discriminant.
    """
    if not isinstance(expr, ailment.Expr.ITE) or not isinstance(expr.iffalse, ailment.Expr.Const):
        return False
    iftrue = expr.iftrue
    if not (isinstance(iftrue, ailment.Expr.BinaryOp) and iftrue.op == BinaryOpKind.Xor):
        return False
    x, mask = iftrue.operands
    if isinstance(x, ailment.Expr.Const):
        x, mask = mask, x
    if not (isinstance(mask, ailment.Expr.Const) and mask.value == 1 << (iftrue.bits - 1)):
        return False
    cond = expr.cond
    if isinstance(cond, ailment.Expr.Convert) and cond.to_bits == 1:
        cond = cond.operand
    if isinstance(cond, ailment.Expr.BinaryOp) and cond.op == BinaryOpKind.Shr:
        return (
            isinstance(cond.operands[1], ailment.Expr.Const)
            and cond.operands[1].value == x.bits - 1
            and cond.operands[0].likes(x)
        )
    if isinstance(cond, ailment.Expr.BinaryOp) and cond.op == BinaryOpKind.CmpLT and cond.signed:
        return (
            isinstance(cond.operands[1], ailment.Expr.Const)
            and cond.operands[1].value == 0
            and cond.operands[0].likes(x)
        )
    return False


def switch_extract_bitwiseand_jumptable_info(last_stmt: ailment.Stmt.Jump) -> tuple[Any, int, int | None] | None:
    """
    Check the last statement of the switch-case header node (whose address is loaded from a jump table and computed
    using an index) and extract necessary information for rebuilding the switch-case construct.

    An example of the statement::

        Goto(Conv(32->s64, (
            Load(addr=(0x4530e4<64> + (Conv(32->64, (Conv(64->32, vvar_287{reg 32}) & 0x3<32>)) * 0x4<64>)),
                 size=4, endness=Iend_LE) + 0x4530e4<32>))
        )

    Another example::

        Load(addr=(((vvar_9{reg 36} & 0x3<32>) * 0x4<32>) + 0x42cd28<32>), size=4, endness=Iend_LE)

    Logical right shifts also bound unsigned indexes. For example, ``status() >> 31`` on a 32-bit value
    selects one of two entries. Keep the bounded expression intact, including any calls it contains.

    :param last_stmt:   The last statement of the switch-case header node.
    A niche-decoded index (see ``_is_niche_decoded_index``) is bounded only by the jump table itself, so its upper bound
    is None.

    :return:            A tuple of ``(index expression, lower bound, upper bound)``, or None.
    """

    if not isinstance(last_stmt, ailment.Stmt.Jump):
        return None

    # unpack the target expression
    target = last_stmt.target
    jump_addr_offset = None
    jumptable_load_addr = None
    while True:
        if isinstance(target, ailment.Expr.Convert) and (
            (target.from_bits == 32 and target.to_bits == 64) or (target.from_bits == 16 and target.to_bits == 32)
        ):
            target = target.operand
            continue
        if isinstance(target, ailment.Expr.BinaryOp) and target.op == BinaryOpKind.Add:
            if isinstance(target.operands[0], ailment.Expr.Const) and isinstance(target.operands[1], ailment.Expr.Load):
                jump_addr_offset = target.operands[0].value
                jumptable_load_addr = target.operands[1].addr
                break
            if isinstance(target.operands[1], ailment.Expr.Const) and isinstance(target.operands[0], ailment.Expr.Load):
                jump_addr_offset = target.operands[1].value
                jumptable_load_addr = target.operands[0].addr
                break
            return None
        if isinstance(target, ailment.Expr.Const):
            return None
        if isinstance(target, ailment.Expr.Load):
            jumptable_load_addr = target.addr
            jump_addr_offset = 0
            break
        break

    if jump_addr_offset is None or jumptable_load_addr is None:
        return None

    # parse jumptable_load_addr
    jumptable_offset = None
    jumptable_base_addr = None
    if isinstance(jumptable_load_addr, ailment.Expr.BinaryOp) and jumptable_load_addr.op == BinaryOpKind.Add:
        if isinstance(jumptable_load_addr.operands[0], ailment.Expr.Const):
            jumptable_base_addr = jumptable_load_addr.operands[0]
            jumptable_offset = jumptable_load_addr.operands[1]
        elif isinstance(jumptable_load_addr.operands[1], ailment.Expr.Const):
            jumptable_offset = jumptable_load_addr.operands[0]
            jumptable_base_addr = jumptable_load_addr.operands[1]

    if jumptable_offset is None or jumptable_base_addr is None:
        return None

    # parse jumptable_offset
    expr = jumptable_offset
    coeff = None
    index_expr = None
    lb = None
    ub: int | None = None
    while expr is not None:
        if isinstance(expr, ailment.Expr.BinaryOp):
            if expr.op == BinaryOpKind.Mul:
                if isinstance(expr.operands[1], ailment.Expr.Const):
                    coeff = expr.operands[1].value
                    expr = expr.operands[0]
                elif isinstance(expr.operands[0], ailment.Expr.Const):
                    coeff = expr.operands[0].value
                    expr = expr.operands[1]
                else:
                    return None
            elif expr.op == BinaryOpKind.And:
                masks = {0x1, 0x3, 0x7, 0xF, 0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF}
                if isinstance(expr.operands[1], ailment.Expr.Const) and expr.operands[1].value in masks:
                    lb = 0
                    ub = expr.operands[1].value  # type: ignore
                    index_expr = expr
                    break
                if isinstance(expr.operands[0], ailment.Expr.Const) and expr.operands[0].value in masks:
                    lb = 0
                    ub = expr.operands[0].value  # type: ignore
                    index_expr = expr
                    break
                return None
            elif expr.op == BinaryOpKind.Shr and isinstance(expr.operands[1], ailment.Expr.Const):
                shift = expr.operands[1].value
                bits = expr.operands[0].bits
                if not isinstance(shift, int) or not 0 <= shift < bits:
                    return None
                remaining_bits = bits - shift
                # Match the same maximum table size as the supported masks.
                if not 1 <= remaining_bits <= 10:
                    return None
                lb = 0
                ub = (1 << remaining_bits) - 1
                index_expr = expr
                break
            else:
                return None
        elif isinstance(expr, ailment.Expr.Convert):
            if expr.is_signed is False and expr.from_bits <= expr.to_bits:
                expr = expr.operand
            else:
                return None
        elif _is_niche_decoded_index(expr):
            if coeff is None:
                return None
            return expr, 0, None
        else:
            break

    if coeff is not None and index_expr is not None and lb is not None and ub is not None:
        return index_expr, lb, ub
    return None


def _collect_loads(expr: ailment.Expr.Expression, loads: list[ailment.Expr.Load]) -> None:
    if isinstance(expr, ailment.Expr.Load):
        loads.append(expr)
        _collect_loads(expr.addr, loads)
    elif isinstance(expr, ailment.Expr.Convert):
        _collect_loads(expr.operand, loads)
    elif isinstance(expr, ailment.Expr.BinaryOp):
        _collect_loads(expr.operands[0], loads)
        _collect_loads(expr.operands[1], loads)


def _split_table_load_addr(addr: ailment.Expr.Expression) -> tuple[int, int, ailment.Expr.Expression] | None:
    """
    Split a table load address ``K + E * s`` (or ``K + (E << n)``, or ``K + E`` for byte tables) into (K, s, E).
    """
    if not (isinstance(addr, ailment.Expr.BinaryOp) and addr.op == BinaryOpKind.Add):
        return None
    scaled, base = addr.operands
    if isinstance(scaled, ailment.Expr.Const):
        scaled, base = base, scaled
    if not (isinstance(base, ailment.Expr.Const) and isinstance(base.value, int)):
        return None
    if isinstance(scaled, ailment.Expr.BinaryOp) and scaled.op in {BinaryOpKind.Mul, BinaryOpKind.Shl}:
        index, factor = scaled.operands
        if scaled.op == BinaryOpKind.Mul and isinstance(index, ailment.Expr.Const):
            index, factor = factor, index
        if not (isinstance(factor, ailment.Expr.Const) and isinstance(factor.value, int)):
            return None
        stride = factor.value if scaled.op == BinaryOpKind.Mul else 1 << factor.value
        return base.value, stride, index
    return base.value, 1, scaled


def switch_jumptable_first_index(
    target: ailment.Expr.Expression,
    table_addr: int,
    entry_size: int,
    is_mapped: Callable[[int], bool],
    max_index: int = 0x10000,
) -> tuple[int, ailment.Expr.Expression] | None:
    """
    Locate the jump table load in an indirect jump target and return the table index of ``table_addr`` relative to the
    load's scaled base, together with the load's index expression.

    The table load is the load of ``entry_size`` bytes, strided by ``entry_size``, whose base is the closest one at or
    below ``table_addr``. Second-level tables (whose index is itself loaded from a table) are not numbered by the
    switch index, so they yield None.

    :param target:      The target expression of the indirect jump.
    :param table_addr:  Address of the first entry of the jump table record.
    :param entry_size:  Size of each entry of the jump table record.
    :param is_mapped:   Tells whether an address is mapped; identifies loads from other tables.
    :param max_index:   The largest acceptable index.
    :return:            A tuple of (table index of table_addr, index expression), or None.
    """
    loads: list[ailment.Expr.Load] = []
    _collect_loads(target, loads)

    best: tuple[int, int, ailment.Expr.Expression] | None = None
    for load in loads:
        split = _split_table_load_addr(load.addr)
        if split is None:
            continue
        base, stride, index = split
        if stride != load.size or stride != entry_size or table_addr < base or (table_addr - base) % stride != 0:
            continue
        if best is None or table_addr - base < best[0]:
            best = table_addr - base, stride, index
    if best is None:
        return None

    distance, stride, index = best
    first = distance // stride
    if first > max_index:
        return None
    inner_loads: list[ailment.Expr.Load] = []
    _collect_loads(index, inner_loads)
    for inner in inner_loads:
        split = _split_table_load_addr(inner.addr)
        if split is not None and is_mapped(split[0]):
            return None
    return first, index


def _strip_extensions(expr: ailment.Expr.Expression) -> ailment.Expr.Expression:
    while isinstance(expr, ailment.Expr.Convert) and expr.from_bits <= expr.to_bits:
        expr = expr.operand
    return expr


def switch_jumptable_first_case(
    jump_table: IndirectJump,
    jump_target: ailment.Expr.Expression | None,
    cmp_expr,
    cmp_lb: int,
    cmp_ub: int | None,
    is_mapped: Callable[[int], bool],
) -> int:
    """
    Determine the case number of the first entry of a jump table record. The record may start above index 0 of its
    table (e.g., when the index is bounded from below), so the entry's index relative to the scaled base of the table
    load in the jump target is added to the lower bound of the bounds check. Falls back to the lower bound.

    :param jump_table:  The indirect jump record.
    :param jump_target: The target expression of the indirect jump, if known.
    :param cmp_expr:    The switch expression of the bounds check.
    :param cmp_lb:      The lower bound of the bounds check.
    :param cmp_ub:      The upper bound of the bounds check, if known.
    :param is_mapped:   Tells whether an address is mapped.
    :return:            The case number of jump_table.jumptable_entries[0].
    """
    table_addr = jump_table.jumptable_addr
    entry_size = jump_table.jumptable_entry_size
    entries = jump_table.jumptable_entries
    if table_addr is None or entry_size is None or not entries or jump_target is None:
        return cmp_lb
    r = switch_jumptable_first_index(jump_target, table_addr, entry_size, is_mapped)
    if r is None:
        return cmp_lb
    first, index_expr = r
    if cmp_lb == 0:
        return first
    # the table index is cmp_expr - cmp_lb, or cmp_expr itself when the offset is folded into the table base
    if isinstance(cmp_expr, ailment.Expr.Expression) and _strip_extensions(index_expr).likes(
        _strip_extensions(cmp_expr)
    ):
        return first
    last = first + len(entries) - 1
    if cmp_ub is not None and cmp_lb + last > cmp_ub >= last:
        return first
    return cmp_lb + first


def find_dispatch_jump_target(node, block_addr: int) -> ailment.Expr.Expression | None:
    """
    Find the target of the indirect jump that ends the AIL block at block_addr inside a (possibly structured) node.
    """
    if isinstance(node, Block):
        if node.addr == block_addr and node.statements:
            last_stmt = node.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.Jump) and not isinstance(last_stmt.target, ailment.Expr.Const):
                return last_stmt.target
        return None
    if isinstance(node, IncompleteSwitchCaseNode):
        return find_dispatch_jump_target(node.head, block_addr)
    if isinstance(node, (SequenceNode, MultiNode)):
        for child in reversed(node.nodes):
            r = find_dispatch_jump_target(child, block_addr)
            if r is not None:
                return r
        return None
    if isinstance(node, CodeNode):
        return find_dispatch_jump_target(node.node, block_addr)
    return None


def switch_jump_tables(jump_tables: Mapping[int, IndirectJump], nodes: Iterable) -> dict[int, IndirectJump]:
    """
    Remove the jump tables whose indirect jumps Clinic has replaced with conditional jumps.

    :param jump_tables: A dict of block addresses -> jump tables.
    :param nodes:       Nodes of an AIL graph. We only check Block and MultiNode instances.
    :return:            A dict of block addresses -> jump tables.
    """
    replaced = set()
    for node in nodes:
        for block in node.nodes if isinstance(node, MultiNode) else (node,):
            if not isinstance(block, Block) or block.addr not in jump_tables or not block.statements:
                continue
            last_stmt = block.statements[-1]
            if (
                isinstance(last_stmt, ailment.Stmt.ConditionalJump)
                and isinstance(last_stmt.true_target, ailment.Expr.Const)
                and isinstance(last_stmt.false_target, ailment.Expr.Const)
            ):
                replaced.add(block.addr)
    return {addr: jump_table for addr, jump_table in jump_tables.items() if addr not in replaced}


def get_ast_subexprs(claripy_ast):
    queue = [claripy_ast]
    while queue:
        ast = queue.pop(0)
        if ast.op == "And":
            queue += ast.args[1:]
            yield ast.args[0]
        else:
            yield ast


def insert_node(parent, insert_location: str, node, node_idx: int, label=None):
    if insert_location not in {"before", "after"}:
        raise ValueError('"insert_location" must be either "before" or "after"')

    if isinstance(parent, SequenceNode):
        if insert_location == "before":
            parent.nodes.insert(node_idx, node)
        else:  # if insert_location == "after":
            parent.nodes.insert(node_idx + 1, node)
    elif isinstance(parent, CodeNode):
        # Make a new sequence node
        if insert_location == "before":
            seq = SequenceNode(parent.addr, nodes=[node, parent.node])
        else:  # if insert_location == "after":
            seq = SequenceNode(parent.addr, nodes=[parent.node, node])
        parent.node = seq
    elif isinstance(parent, MultiNode):
        if insert_location == "before":
            parent.nodes.insert(node_idx, node)
        else:
            parent.nodes.insert(node_idx + 1, node)
    elif isinstance(parent, ConditionNode):
        if node_idx == 0:
            # true node
            if not isinstance(parent.true_node, SequenceNode):
                if parent.true_node is None:
                    parent.true_node = SequenceNode(parent.addr, nodes=[])
                else:
                    parent.true_node = SequenceNode(parent.true_node.addr, nodes=[parent.true_node])
            insert_node(parent.true_node, insert_location, node, 0)
        else:
            # false node
            if not isinstance(parent.false_node, SequenceNode):
                if parent.false_node is None:
                    parent.false_node = SequenceNode(parent.addr, nodes=[])
                else:
                    parent.false_node = SequenceNode(parent.false_node.addr, nodes=[parent.false_node])
            insert_node(parent.false_node, insert_location, node, 0)
    elif isinstance(parent, CascadingConditionNode):
        cond, child_node = parent.condition_and_nodes[node_idx]
        if not isinstance(child_node, SequenceNode):
            child_node = SequenceNode(child_node.addr, nodes=[child_node])
            parent.condition_and_nodes[node_idx] = (cond, child_node)
        insert_node(child_node, insert_location, node, 0)
    elif isinstance(parent, SwitchCaseNode):
        # note that this case will be hit only when the parent node is not a container, such as SequenceNode or
        # MultiNode. we always need to create a new SequenceNode and replace the original node in place.

        if label == "switch_expr":
            raise TypeError("You cannot insert a node after an expression.")
        if label == "case":
            # node_idx is the case number.
            if insert_location == "after":
                new_nodes = [parent.cases[node_idx], node]
            elif insert_location == "before":
                new_nodes = [node, parent.cases[node_idx]]
            else:
                raise TypeError(f'Unsupported insert_location value "{insert_location}".')
            seq = SequenceNode(new_nodes[0].addr, nodes=new_nodes)
            parent.cases[node_idx] = seq
        elif label == "default":
            if insert_location == "after":
                new_nodes = [parent.default_node, node]
            elif insert_location == "before":
                new_nodes = [node, parent.default_node]
            else:
                raise TypeError(f"Unsupported 'insert_location' value {insert_location!r}.")
            seq = SequenceNode(new_nodes[0].addr, nodes=new_nodes)
            parent.default_node = seq
        else:
            raise TypeError(
                f'Unsupported label value "{label}". Must be one of the following: switch_expr, case, default.'
            )
    elif isinstance(parent, IncompleteSwitchCaseNode):
        if label == "case":
            new_nodes = [parent.cases[node_idx], node] if insert_location == "after" else [node, parent.cases[node_idx]]
            seq = SequenceNode(new_nodes[0].addr, nodes=new_nodes)
            parent.cases[node_idx] = seq
        elif label == "default":
            new_nodes = [parent.head, node] if insert_location == "after" else [node, parent.head]
            seq = SequenceNode(new_nodes[0].addr, nodes=new_nodes)
            parent.head = seq
        else:
            raise TypeError(f'Unsupported label value "{label}". Must be one of the following: case, default.')
    elif isinstance(parent, LoopNode):
        if label == "condition":
            raise ValueError("Cannot insert nodes into a condition expression.")
        if label == "body":
            if not isinstance(parent.sequence_node, SequenceNode):
                parent.sequence_node = SequenceNode(parent.sequence_node.addr, nodes=[parent.sequence_node])
            insert_node(parent.sequence_node, insert_location, node, node_idx)
        else:
            raise NotImplementedError(label)
    else:
        raise NotImplementedError(type(parent))


def _merge_ail_nodes(graph, node_a: ailment.Block, node_b: ailment.Block) -> ailment.Block:
    in_edges = list(graph.in_edges(node_a, data=True))
    out_edges = list(graph.out_edges(node_b, data=True))

    a_ogs = graph.nodes[node_a].get("original_nodes", [])
    b_ogs = graph.nodes[node_b].get("original_nodes", [])
    # node_a is the predecessor: its statements come first and the merged node keeps its identity (its address is
    # where control enters). Picking the lower address instead is only equivalent for fall-through pairs. A pair
    # joined backwards (a successor at a lower address, which the KnownPatternOutliner produces routinely because it
    # numbers the blocks it splits off in the order it creates them) would have its statements reversed, leaving a
    # conditional jump in the middle of the block.
    new_node = node_a.copy()
    old_node = node_b
    # remove jumps in the middle of nodes when merging
    if new_node.statements and isinstance(new_node.statements[-1], ailment.Stmt.Jump):
        new_node.statements = new_node.statements[:-1]
    new_node.statements += old_node.statements
    if new_node.original_size is not None and old_node.original_size is not None:
        new_node.original_size += old_node.original_size

    graph.remove_node(node_a)
    graph.remove_node(node_b)

    if new_node is not None:
        graph.add_node(new_node, original_nodes=a_ogs + b_ogs)
        for src, _, data in in_edges:
            if src is node_b:
                src = new_node
            graph.add_edge(src, new_node, **data)

        for _, dst, data in out_edges:
            if dst is node_a:
                dst = new_node
            graph.add_edge(new_node, dst, **data)

    return new_node


def to_ail_supergraph(transition_graph: networkx.DiGraph, allow_fake=False) -> networkx.DiGraph:
    """
    Takes an AIL graph and converts it into a AIL graph that treats calls and redundant jumps
    as parts of a bigger block instead of transitions. Calls to returning functions do not terminate basic blocks.

    Based on region_identifier super_graph

    :return: A converted super transition graph
    """
    # make a copy of the graph
    transition_graph = networkx.DiGraph(transition_graph)
    networkx.set_node_attributes(transition_graph, {node: [node] for node in transition_graph.nodes}, "original_nodes")

    # Worklist-driven single pass. The original implementation restarted a full edge scan after every single merge or
    # removal, which is quadratic in the number of nodes. Here we only re-examine the nodes whose in/out degree could
    # have changed (the merged node and its neighbors), so the whole contraction is roughly linear.
    worklist: deque = deque(transition_graph.nodes())
    while worklist:
        src = worklist.popleft()
        if src not in transition_graph:
            # already merged away or removed
            continue
        for dst in list(transition_graph.successors(src)):
            if src is dst:
                continue
            type_ = transition_graph.edges[src, dst].get("type", None)

            if transition_graph.out_degree(src) == 1 and transition_graph.in_degree(dst) == 1:
                # calls in the middle of blocks OR boring jumps
                if (type_ == "fake_return") or (src.addr + src.original_size == dst.addr) or allow_fake:
                    new_node = _merge_ail_nodes(transition_graph, src, dst)
                    # the merged node and its neighbors may now be mergeable
                    worklist.append(new_node)
                    worklist.extend(transition_graph.predecessors(new_node))
                    worklist.extend(transition_graph.successors(new_node))
                    break

            # calls to functions with no return
            elif type_ == "call":
                transition_graph.remove_node(dst)
                # src lost a successor, so it (and its predecessors) may now be mergeable
                worklist.append(src)
                worklist.extend(transition_graph.predecessors(src))
                break

    return transition_graph


def is_empty_node(node) -> bool:
    if isinstance(node, ailment.Block):
        return not node.statements
    if isinstance(node, MultiNode):
        return all(is_empty_node(n) for n in node.nodes)
    if isinstance(node, SequenceNode):
        return all(is_empty_node(n) for n in node.nodes)
    return False


def is_empty_or_label_only_node(node) -> bool:
    if isinstance(node, ailment.Block):
        return not has_nonlabel_statements(node)
    if isinstance(node, MultiNode):
        return all(is_empty_or_label_only_node(n) for n in node.nodes)
    if isinstance(node, SequenceNode):
        return all(is_empty_or_label_only_node(n) for n in node.nodes)
    return False


def has_nonlabel_statements(block: ailment.Block) -> bool:
    return bool(block.statements and any(not isinstance(stmt, ailment.Stmt.Label) for stmt in block.statements))


def has_nonlabel_nonphi_statements(block: ailment.Block) -> bool:
    return bool(
        block.statements
        and any(not (isinstance(stmt, ailment.Stmt.Label) or is_phi_assignment(stmt)) for stmt in block.statements)
    )


def first_nonlabel_statement(block: ailment.Block | MultiNode) -> ailment.Stmt.Statement | None:
    if isinstance(block, MultiNode):
        for n in block.nodes:
            stmt = first_nonlabel_statement(n)
            if stmt is not None:
                return stmt
        return None

    for stmt in block.statements:
        if not isinstance(stmt, ailment.Stmt.Label):
            return stmt
    return None


def first_nonlabel_statement_id(block: ailment.Block) -> int | None:
    for idx, stmt in enumerate(block.statements):
        if not isinstance(stmt, ailment.Stmt.Label):
            return idx
    return len(block.statements)


def first_nonlabel_nonphi_statement(block: ailment.Block | MultiNode) -> ailment.Stmt.Statement | None:
    if isinstance(block, MultiNode):
        for n in block.nodes:
            stmt = first_nonlabel_nonphi_statement(n)
            if stmt is not None:
                return stmt
        return None

    for stmt in block.statements:
        if not (isinstance(stmt, ailment.Stmt.Label) or is_phi_assignment(stmt)):
            return stmt
    return None


def last_nonlabel_statement(block: ailment.Block) -> ailment.Stmt.Statement | None:
    for stmt in reversed(block.statements):
        if not isinstance(stmt, ailment.Stmt.Label):
            return stmt
    return None


def last_node(node: BaseNode | Block) -> BaseNode | ailment.Block | None:
    """
    Get the last node in a sequence or code node.
    """
    if isinstance(node, CodeNode):
        return last_node(node.node)
    if isinstance(node, SequenceNode):
        if not node.nodes:
            return None
        return last_node(node.nodes[-1])
    return node


def holds_incomplete_switch_case(node) -> bool:
    """
    Whether node is an IncompleteSwitchCaseNode, or a container that holds one somewhere inside it.

    A jump table dispatch that LoweredSwitchSimplifier has already folded into an
    IncompleteSwitchCaseNode reaches the structuring schemas wrapped in whatever loop, sequence and
    code nodes the enclosing region produced. A schema that would rebuild the switch out of the
    graph has to see through those wrappers, because rebuilding it discards the folded node together
    with all of its case nodes.

    MultiNode is not walked: it holds blocks and nothing else.
    """
    stack = [node]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, IncompleteSwitchCaseNode):
            return True
        if isinstance(current, CodeNode):
            stack.append(current.node)
        elif isinstance(current, LoopNode):
            stack.append(current.sequence_node)
        elif isinstance(current, SequenceNode):
            stack.extend(current.nodes)
    return False


def first_nonlabel_node(seq: SequenceNode) -> BaseNode | ailment.Block | None:
    for node in seq.nodes:
        inner_node = node.node if isinstance(node, CodeNode) else node
        if isinstance(inner_node, ailment.Block) and not has_nonlabel_statements(inner_node):
            continue
        return node
    return None


def first_nonlabel_nonphi_node(seq: SequenceNode) -> BaseNode | ailment.Block | None:
    for node in seq.nodes:
        inner_node = node.node if isinstance(node, CodeNode) else node
        if isinstance(inner_node, ailment.Block) and not has_nonlabel_nonphi_statements(inner_node):
            continue
        return node
    return None


def remove_labels(graph: networkx.DiGraph):
    new_graph = networkx.DiGraph()
    nodes_map = {}
    for node in graph:
        node_copy = node.copy()
        stmts = [stmt for stmt in node_copy.statements if not isinstance(stmt, ailment.Stmt.Label)]
        if len(stmts) != len(node_copy.statements):
            node_copy.statements = stmts
        nodes_map[node] = node_copy

    for old_node in graph.nodes:
        new_graph.add_node(nodes_map[old_node])

    for src, dst, data in graph.edges(data=True):
        new_graph.add_edge(nodes_map[src], nodes_map[dst], **data)

    return new_graph


def add_labels(graph: networkx.DiGraph, ail_manager: ailment.Manager):
    new_graph = networkx.DiGraph()
    nodes_map = {}
    for node in graph:
        lbl = ailment.Stmt.Label(
            ail_manager.next_atom(), f"LABEL_{node.addr:x}", ins_addr=node.addr, block_idx=node.idx
        )
        node_copy = node.copy()
        node_copy.statements = [lbl, *node_copy.statements]
        nodes_map[node] = node_copy

    for old_node in graph.nodes:
        new_graph.add_node(nodes_map[old_node])

    for src, dst in graph.edges:
        new_graph.add_edge(nodes_map[src], nodes_map[dst])

    return new_graph


def update_labels(graph: networkx.DiGraph, ail_manager: ailment.Manager):
    """
    A utility function to recreate the labels for every node in an AIL graph. This useful when you are working with
    a graph where only _some_ of the nodes have labels.
    """
    return add_labels(remove_labels(graph), ail_manager)


def _flatten_structured_node(packed_node: SequenceNode | MultiNode) -> list[ailment.Block]:
    if not packed_node or not packed_node.nodes:
        return []

    blocks = []
    if packed_node.nodes is not None:
        for _node in packed_node.nodes:
            if isinstance(_node, (SequenceNode, MultiNode)):
                blocks += _flatten_structured_node(_node)
            else:
                blocks.append(_node)

    return blocks


def _find_node_in_graph(node: ailment.Block, graph: networkx.DiGraph) -> ailment.Block | None:
    for bb in graph:
        if isinstance(bb, ailment.Block) and bb.addr == node.addr and bb.idx == node.idx:
            return bb
    return None


def structured_node_has_multi_predecessors(
    node: SequenceNode | MultiNode | ailment.Block, graph: networkx.DiGraph
) -> bool:
    if graph is None:
        return False

    first_block = None
    if isinstance(node, (SequenceNode, MultiNode)) and node.nodes:
        flat_blocks = _flatten_structured_node(node)
        node = flat_blocks[0]

    if isinstance(node, ailment.Block):
        first_block = node

    if first_block is not None:
        graph_node = _find_node_in_graph(first_block, graph)
        if graph_node is not None:
            return len(list(graph.predecessors(graph_node))) > 1

    return False


def structured_node_is_simple_return(
    node: SequenceNode | MultiNode, graph: networkx.DiGraph, use_packed_successors=False
) -> bool:
    """
    Check if a "simple return" is contained within the node. A simple return looks like this::

        if (cond) {
          // simple return
          ...
          return 0;
        }
        ...

    Returns true on any block ending in linear statements and a return.
    """
    # sanity check: we need a graph to understand returning blocks
    if graph is None:
        return False

    last_block = None
    if isinstance(node, (SequenceNode, MultiNode)) and node.nodes:
        flat_blocks = _flatten_structured_node(node)
        if all(isinstance(block, ailment.Block) for block in flat_blocks):
            last_block = flat_blocks[-1]
    elif isinstance(node, ailment.Block):
        last_block = node

    valid_last_stmt = last_block is not None
    if last_block is not None and last_block.statements:
        # a block that ends in an assignment or a store is a fragment of the graph block at its address
        last_stmt = last_block.statements[-1]
        valid_last_stmt = not isinstance(
            last_stmt, (ailment.Stmt.ConditionalJump, ailment.Stmt.Jump, ailment.Stmt.Store)
        ) and not (isinstance(last_stmt, ailment.Stmt.Assignment) and not isinstance(last_stmt.src, ailment.Expr.Call))

    if use_packed_successors:
        last_block = node

    if valid_last_stmt:
        # note that the block may not be the same block in the AIL graph post dephication. we must find the block again
        # in the graph.
        assert isinstance(last_block, ailment.Block)
        last_graph_block = _find_node_in_graph(last_block, graph)
        if last_graph_block is not None:
            succs = list(graph.successors(last_graph_block))
            return not succs or succs == [last_graph_block]
    return False


def structured_node_is_simple_return_strict(node: BaseNode | SequenceNode | MultiNode | ailment.Block) -> bool:
    """
    Returns True iff the node exclusively contains a return statement.
    """
    if isinstance(node, (SequenceNode, MultiNode)) and node.nodes:
        flat_blocks = _flatten_structured_node(node)
        if len(flat_blocks) != 1:
            return False
        node = flat_blocks[-1]

    return (
        isinstance(node, ailment.Block)
        and len(node.statements) == 1
        and isinstance(node.statements[0], ailment.Stmt.Return)
    )


def is_statement_terminating(stmt: ailment.statement.Statement, functions) -> bool:
    if isinstance(stmt, ailment.Stmt.Return):
        return True
    if (
        isinstance(stmt, ailment.Stmt.SideEffectStatement)
        and isinstance(stmt.expr, ailment.Expr.Call)
        and isinstance(stmt.expr.target, ailment.Expr.Const)
    ):
        # is it calling a non-returning function?
        target_func_addr = stmt.expr.target.value
        try:
            func = functions.get_by_addr(target_func_addr)
            return func.returning is False
        except KeyError:
            pass
    return False


class VVarCollector(AILBlockViewer):
    """
    Collect the virtual variables of blocks, statements and expressions.
    """

    def __init__(self):
        super().__init__()
        self.vvars: dict[int, ailment.Expr.VirtualVariable] = {}
        self.occurrences: dict[int, int] = {}

    def _handle_VirtualVariable(self, expr_idx, expr: ailment.Expr.VirtualVariable, stmt_idx, stmt, block):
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
        elif isinstance(node, ailment.Expr.Expression):
            self._collector.walk_expression(node)
        elif isinstance(node, ailment.statement.Statement):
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


_HOISTABLE_OPS = {
    BinaryOpKind.Add,
    BinaryOpKind.Sub,
    BinaryOpKind.Mul,
    BinaryOpKind.Shl,
    BinaryOpKind.Shr,
    BinaryOpKind.Sar,
    BinaryOpKind.And,
    BinaryOpKind.Or,
    BinaryOpKind.Xor,
}


class ImpurityFinder(AILBlockViewer):
    """
    Find loads, calls and other operations that cannot be evaluated early or twice.
    """

    def __init__(self, allow_loads: bool):
        super().__init__()
        self.allow_loads = allow_loads
        self.impure = False

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        if not self.allow_loads:
            self.impure = True
        return super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_FunctionLikeMacro(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_DirtyExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_VEXCCallExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_MultiStatementExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_BinaryOp(self, expr_idx, expr: ailment.Expr.BinaryOp, stmt_idx, stmt, block):
        if (
            not self.allow_loads
            and expr.op not in _HOISTABLE_OPS
            and expr.op not in ailment.Expr.BinaryOp.COMPARISON_NEGATION
        ):
            # divisions may trap
            self.impure = True
        return super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)


def is_pure(expr: ailment.Expr.Expression, allow_loads: bool) -> bool:
    """
    Whether an expression can be evaluated early or twice. With `allow_loads`, loads and operations that may trap,
    such as divisions, are fine too.
    """
    finder = ImpurityFinder(allow_loads)
    finder.walk_expression(expr)
    return not finder.impure


class _PeepholeExprsWalker(ailment.AILBlockRewriter):
    """
    Walker to apply peephole optimizers (1)
    """

    def __init__(self, *args, expr_opts: list[PeepholeOptimizationExprBase], **kwargs):
        self.expr_opts = expr_opts
        self.any_update = False
        # IDs of the statements this pass left untouched and whose expr optimizers all reported fixpoint_reached.
        # Only valid until the next ``reset()``, and only for statements of the block just walked.
        self.fixpoint_stmts: set[int] = set()
        self._stmt_touched = False
        self._stmt_fixpoint = True
        self._block_defs: BlockDefs | None = None
        # unique whole-graph vvar definitions, set by the caller when the block belongs to a graph
        self.graph_defs: GraphVVarDefs | None = None
        self.expr_opts_by_kind: dict[str, list[PeepholeOptimizationExprBase]] = {}

        for expr_opt in expr_opts:
            classes = expr_opt.expr_classes if isinstance(expr_opt.expr_classes, tuple) else (expr_opt.expr_classes,)
            for cls in classes:
                assert isinstance(cls, type)
                tags = getattr(cls, "_kinds", None) or {getattr(cls, "_kind", cls.__name__)}
                for tag in tags:
                    self.expr_opts_by_kind.setdefault(tag, []).append(expr_opt)

        # Optimizers of `BinaryOp` and `UnaryOp` expressions by operator. The None key holds the optimizers of the
        # operators that no optimizer lists in `expr_ops`.
        self.expr_opts_by_kind_and_op: dict[
            ailment.ExpressionKind,
            dict[ailment.BinaryOpKind | ailment.UnaryOpKind | None, list[PeepholeOptimizationExprBase]],
        ] = {}
        for kind, op_cls in (
            (ailment.ExpressionKind.BinaryOp, ailment.BinaryOpKind),
            (ailment.ExpressionKind.UnaryOp, ailment.UnaryOpKind),
        ):
            kind_opts = self.expr_opts_by_kind.get(kind, [])
            ops: set[ailment.BinaryOpKind | ailment.UnaryOpKind | None] = {None}
            for expr_opt in kind_opts:
                if expr_opt.expr_ops is not None:
                    ops.update(op for op in expr_opt.expr_ops if isinstance(op, op_cls))
            self.expr_opts_by_kind_and_op[kind] = {
                op: [expr_opt for expr_opt in kind_opts if expr_opt.expr_ops is None or op in expr_opt.expr_ops]
                for op in ops
            }

        super().__init__(*args, **kwargs)

    def reset(self) -> None:
        self.any_update = False
        self.fixpoint_stmts.clear()

    def walk(self, block: Block) -> Block:
        # statements are only replaced at block end, so the pre-walk defs stay valid for the whole walk
        self._block_defs = BlockDefs(block.statements, all_defs=self.graph_defs)
        try:
            return super().walk(block)
        finally:
            self._block_defs = None

    def _handle_stmt(self, stmt_idx: int, stmt: ailment.Stmt.Statement, block) -> ailment.Stmt.Statement:
        if stmt.peephole_optimized is True:
            # a previous peephole pass ran this statement (and its expressions) to fixpoint
            return stmt
        # MultiStatementExpression re-enters _handle_stmt() mid-statement; losing the enclosing False here would
        # wrongly mark the enclosing statement as being at its fixpoint.
        outer_fixpoint = self._stmt_fixpoint
        self._stmt_touched = False
        self._stmt_fixpoint = True
        new_stmt = super()._handle_stmt(stmt_idx, stmt, block)
        if not self._stmt_touched and new_stmt is stmt and self._stmt_fixpoint:
            self.fixpoint_stmts.add(id(stmt))
        self._stmt_fixpoint &= outer_fixpoint
        return new_stmt

    def _handle_expr(
        self, expr_idx: int, expr: ailment.Expr.Expression, stmt_idx: int, stmt: ailment.Stmt.Statement | None, block
    ) -> ailment.Expression:
        # process the expr
        expr = super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
        old_expr = expr

        redo = True
        while redo:
            redo = False
            kind = expr.kind
            opts_by_op = self.expr_opts_by_kind_and_op.get(kind)
            if opts_by_op is None:
                expr_opts = self.expr_opts_by_kind.get(kind)
            else:
                expr_opts = opts_by_op.get(expr.op)  # type: ignore
                if expr_opts is None:
                    expr_opts = opts_by_op[None]
            if not expr_opts:
                break
            for expr_opt in expr_opts:
                # context-insensitive optimizers never touch the flag, so default it to True here.
                expr_opt.fixpoint_reached = True
                r = expr_opt.optimize(expr, stmt_idx=stmt_idx, block=block, block_defs=self._block_defs)
                self._stmt_fixpoint &= expr_opt.fixpoint_reached
                if r is not None and r is not expr:
                    if r.bits > expr.bits:
                        # Widening a result is unsafe (a few optimizers don't preserve bits);
                        # log + skip until the optimizers are audited. Narrowing is allowed:
                        # e.g. a test of a 32-bit status word becomes a 1-bit comparison.
                        _l.warning(
                            "Peephole %s widened bits %s -> %s on %s; skipping",
                            type(expr_opt).__name__,
                            expr.bits,
                            r.bits,
                            getattr(expr, "kind", type(expr).__name__),
                        )
                        continue
                    expr = r
                    redo = True
                    break

        if expr is not old_expr:
            self.any_update = True
            self._stmt_touched = True

        return expr


def peephole_optimize_exprs(block, expr_opts, walker=None, graph_defs: GraphVVarDefs | None = None):
    # run expression optimizers
    if walker is None:
        walker = _PeepholeExprsWalker(expr_opts=expr_opts)
    else:
        walker.reset()
    walker.graph_defs = graph_defs
    try:
        walker.walk(block)
    finally:
        walker.graph_defs = None
    return walker.any_update


class _PeepholeExprWalker(ailment.AILBlockRewriter):
    """
    Walker to apply peephole optimizers (2)
    """

    def __init__(self, *args, expr_opts: list[PeepholeOptimizationExprBase], **kwargs):
        self.expr_opts = expr_opts

        super().__init__(*args, **kwargs)

    def _handle_expr(
        self, expr_idx: int, expr: ailment.Expr.Expression, stmt_idx: int, stmt: ailment.Stmt.Statement | None, block
    ) -> ailment.Expression:
        expr = peephole_optimize_expr_shallow(expr, self.expr_opts)
        # continue to process the expr
        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)


def peephole_optimize_expr_shallow(
    expr: ailment.Expression, expr_opts: list[PeepholeOptimizationExprBase]
) -> ailment.Expression:
    # run expression optimizers on this node only (not its children) until none fires
    redo = True
    while redo:
        redo = False
        for expr_opt in expr_opts:
            if isinstance(expr, expr_opt.expr_classes):
                r = expr_opt.optimize(expr)
                if r is not None and r is not expr:
                    expr = r
                    redo = True
                    break
    return expr


def peephole_optimize_expr(expr: ailment.Expression, expr_opts: list[PeepholeOptimizationExprBase]):
    # run expression optimizers
    walker = _PeepholeExprWalker(expr_opts=expr_opts)
    return walker.walk_expression(expr, 0, None, None)


def copy_graph(graph: networkx.DiGraph[Block]) -> networkx.DiGraph[Block]:
    """
    Copy AIL Graph.

    :return: A copy of the AIl graph.
    """
    graph_copy = networkx.DiGraph()
    block_mapping = {}
    # copy all blocks
    for block in graph.nodes():
        new_block = block.copy()
        block_mapping[block] = new_block
        graph_copy.add_node(new_block)

    # copy all edges
    for src, dst, data in graph.edges(data=True):
        new_src = block_mapping[src]
        new_dst = block_mapping[dst]
        graph_copy.add_edge(new_src, new_dst, **data)
    return graph_copy


def build_stmt_opts_by_kind(stmt_opts):
    """Index statement-peephole optimizers by ``kind`` string."""
    by_kind: dict[str, list] = {}
    for opt in stmt_opts:
        classes = opt.stmt_classes if isinstance(opt.stmt_classes, tuple) else (opt.stmt_classes,)
        for cls in classes:
            tags = getattr(cls, "_kinds", None) or {getattr(cls, "_kind", cls.__name__)}
            for tag in tags:
                by_kind.setdefault(tag, []).append(opt)
    return by_kind


def peephole_optimize_stmts(block, stmt_opts, *, stmt_opts_by_kind=None, fixpoint_exprs=None):
    """
    :param fixpoint_exprs:  IDs of the statements the preceding expression pass left untouched *and* whose
                            expression optimizers all reported ``fixpoint_reached``.
    """
    any_update = False
    statements = []
    if stmt_opts_by_kind is None:
        stmt_opts_by_kind = build_stmt_opts_by_kind(stmt_opts)

    # run statement optimizers
    # note that an optimizer may optionally edit or remove statements whose statement IDs are greater than stmt_idx
    stmt_idx = 0
    while stmt_idx < len(block.statements):
        stmt = block.statements[stmt_idx]
        old_stmt = stmt
        if stmt.peephole_optimized is True:
            # a previous peephole pass ran this statement to fixpoint
            statements.append(stmt)
            stmt_idx += 1
            continue
        stmt_fixpoint = True
        redo = True
        while redo:
            redo = False
            opts_for_kind = stmt_opts_by_kind.get(stmt.kind)
            if not opts_for_kind:
                break
            for opt in opts_for_kind:
                # context-insensitive optimizers never touch the flag, so default it to True here.
                opt.fixpoint_reached = True
                r = opt.optimize(stmt, stmt_idx=stmt_idx, block=block)
                stmt_fixpoint &= opt.fixpoint_reached
                if r is not None and r != stmt:
                    stmt = r
                    if r == ():
                        # the statement is gone; no more redo
                        redo = False
                        break
                    redo = True
                    break

        if stmt is not None and stmt != old_stmt:
            if stmt != ():
                statements.append(stmt)
            any_update = True
        else:
            statements.append(old_stmt)
            if stmt_fixpoint and fixpoint_exprs is not None and id(old_stmt) in fixpoint_exprs:
                # nothing matched and nothing may start matching if the block changes: at the peephole
                # fixpoint until this statement is rebuilt.
                old_stmt.peephole_optimized = True
        stmt_idx += 1

    return statements, any_update


def match_stmt_classes(all_stmts: list, idx: int, stmt_class_seq: Iterable[type]) -> bool:
    for i, cls in enumerate(stmt_class_seq):
        if idx + i >= len(all_stmts):
            return False
        if not isinstance(all_stmts[idx + i], cls):
            return False
    return True


def peephole_optimize_multistmts(block, stmt_opts: list[PeepholeOptimizationMultiStmtBase]):
    any_update = False
    statements = block.statements[::]

    # run multi-statement optimizers
    stmt_idx = 0
    while stmt_idx < len(statements):
        redo = True
        while redo and stmt_idx < len(statements):
            redo = False
            for opt in stmt_opts:
                matched = False
                stmt_seq_len = None
                for stmt_class_seq_or_method in opt.stmt_classes:
                    if isinstance(stmt_class_seq_or_method, FunctionType):
                        r = stmt_class_seq_or_method(statements, stmt_idx)
                        if r > 0:
                            stmt_seq_len = r
                            matched = True
                            break
                    elif match_stmt_classes(statements, stmt_idx, stmt_class_seq_or_method):
                        stmt_seq_len = len(stmt_class_seq_or_method)
                        matched = True
                        break

                if matched:
                    assert stmt_seq_len is not None
                    matched_stmts = statements[stmt_idx : stmt_idx + stmt_seq_len]
                    r = opt.optimize(matched_stmts, stmt_idx=stmt_idx, block=block)
                    if r is not None:
                        # update statements
                        statements = statements[:stmt_idx] + r + statements[stmt_idx + stmt_seq_len :]
                        any_update = True
                        redo = True
                        break

        # move on to the next statement
        stmt_idx += 1

    return statements, any_update


def decompile_functions(
    path,
    functions: list[int | str] | None = None,
    structurer: str | None = None,
    catch_errors: bool = False,
    show_casts: bool = True,
    base_address: int | None = None,
    preset: str | None = None,
    cca: bool = False,
    cca_callsites: bool = True,
    llm: bool = False,
    progressbar: bool = False,
    postmortem: bool = False,
) -> str:
    """
    Decompile a binary into a set of functions.

    :param path:            The path to the binary to decompile.
    :param functions:       The functions to decompile. If None, all functions will be decompiled.
    :param structurer:      The structuring algorithms to use.
    :param catch_errors:    The structuring algorithms to use.
    :param show_casts:      Whether to show casts in the decompiled output.
    :param base_address:    The base address of the binary.
    :param preset:          The configuration preset to use during decompilation.
    :return:                The decompilation of all functions appended in order.
    """
    structurer = structurer or angr.analyses.decompiler.structuring.DEFAULT_STRUCTURER.NAME

    path = pathlib.Path(path).resolve().absolute()
    # resolve loader args
    loader_main_opts_kwargs = {}
    if base_address is not None:
        loader_main_opts_kwargs["base_addr"] = base_address
    proj = angr.Project(path, auto_load_libs=False, main_opts=loader_main_opts_kwargs)
    cfg = proj.analyses.CFG(normalize=True, data_references=True, show_progressbar=progressbar)
    if cca:
        proj.analyses.CompleteCallingConventions(analyze_callsites=cca_callsites, show_progressbar=progressbar)

    # collect all functions when None are provided
    if functions is None:
        functions = sorted(cfg.kb.functions)

    # normalize the functions that could be ints as names
    normalized_functions: list[int | str] = []
    for func in functions:
        try:
            normalized_name = int(func, 0) if isinstance(func, str) else func
        except ValueError:
            normalized_name = func
        normalized_functions.append(normalized_name)
    functions = normalized_functions

    # verify that all functions exist
    for func in list(functions):
        if func not in cfg.functions:
            if catch_errors:
                _l.warning("Function %s does not exist in the CFG.", str(func))
                functions.remove(func)
            else:
                raise ValueError(f"Function {func} does not exist in the CFG.")

    # decompile all functions
    decompilation = ""
    dec_options = [
        (angr.analyses.decompiler.decompilation_options.PARAM_TO_OPTION["structurer_cls"], structurer),
        (angr.analyses.decompiler.decompilation_options.PARAM_TO_OPTION["show_casts"], show_casts),
    ]
    if llm:
        dec_options.append(("llm_refine", True))
    for func in functions:
        f = cfg.functions[func]
        if f is None or f.is_plt or f.is_syscall or f.is_alignment or f.is_simprocedure:
            continue

        exception_string = ""
        if not catch_errors:
            dec = proj.analyses.Decompiler(f, cfg=cfg, options=dec_options, preset=preset, show_progressbar=progressbar)
        else:
            try:
                # TODO: add a timeout
                dec = proj.analyses.Decompiler(
                    f, cfg=cfg, options=dec_options, preset=preset, show_progressbar=progressbar, fail_fast=True
                )
            except Exception as e:
                if postmortem:
                    pdb.post_mortem(e.__traceback__)
                exception_string = str(e).replace("\n", " ")
                dec = None

        # do sanity checks on decompilation, skip checks if we already errored
        if not exception_string and (dec is None or not dec.codegen or not dec.codegen.text):
            exception_string = "Decompilation had no code output (failed in decompilation)"

        if exception_string:
            _l.critical("Failed to decompile %s because %s", repr(f), exception_string)
            decompilation += f"// [error: {func} | {exception_string}]\n"
        else:
            if dec is not None and dec.codegen is not None and dec.codegen.text is not None:
                decompilation += dec.codegen.text
            else:
                decompilation += "Invalid decompilation output"
            decompilation += "\n"

    return decompilation


def calls_in_graph(graph: networkx.DiGraph, consider_conditions: bool = False) -> int:
    """
    Counts the number of calls in a graph full of AIL Blocks
    """
    counter = AILBlockCallCounter(consider_conditions=consider_conditions)
    for node in graph.nodes:
        counter.walk(node)

    return counter.calls


def call_exprs_in_graph(
    graph: networkx.DiGraph, consider_conditions: bool = False
) -> list[tuple[tuple[Address, int], ailment.expression.Call]]:
    """
    Return a list of all call expressions in a given AIL graph.
    """
    counter = AILBlockCallCounter(consider_conditions=consider_conditions)
    for node in graph.nodes:
        counter.walk(node)
    # the above has an interface which includes nullable addresses because block can be none
    # but we always specify block here so we can ignore the Nones
    return cast(list[tuple[tuple[Address, int], ailment.expression.Call]], counter.call_exprs)


def has_addr_dups(graph: networkx.DiGraph[Block]) -> bool:
    return len({block.addr for block in graph}) != len(graph)


def find_block_by_addr(graph: networkx.DiGraph, addr, insn_addr=False) -> ailment.Block:
    for block in graph.nodes():
        if insn_addr:
            for stmt in block.statements:
                if "ins_addr" in stmt.tags and stmt.tags["ins_addr"] == addr:
                    return block
        else:
            if block.addr == addr:
                return block

    raise ValueError("The block is not in the graph!")


def find_block_by_addr_and_idx(graph: networkx.DiGraph, addr: int, idx: int | None) -> ailment.Block:
    for block in graph.nodes():
        if block.addr == addr and block.idx == idx:
            return block

    raise ValueError("The block is not in the graph!")


def sequence_to_blocks(seq: BaseNode) -> list[ailment.Block]:
    """
    Converts a sequence node (BaseNode) to a list of ailment blocks contained in it and all its children.
    """
    walker = SequenceToBlocks()
    walker.walk(seq)
    return walker.blocks


def sequence_to_statements(
    seq: BaseNode, exclude=(ailment.statement.Jump, ailment.statement.Jump)
) -> list[ailment.statement.Statement]:
    """
    Converts a sequence node (BaseNode) to a list of ailment Statements contained in it and all its children.
    May exclude certain types of statements.
    """
    statements = []
    blocks = sequence_to_blocks(seq)
    block: ailment.Block
    for block in blocks:
        if not block.statements:
            continue

        for stmt in block.statements:
            if isinstance(stmt, exclude):
                continue
            statements.append(stmt)

    return statements


def remove_edges_in_ailgraph(
    ail_graph: networkx.DiGraph, edges_to_remove: list[tuple[tuple[int, int], tuple[int, int]]]
) -> None:
    d = {(bb.addr, bb.idx): bb for bb in ail_graph}
    for src_addr, dst_addr in edges_to_remove:
        if src_addr in d and dst_addr in d and ail_graph.has_edge(d[src_addr], d[dst_addr]):
            ail_graph.remove_edge(d[src_addr], d[dst_addr])
