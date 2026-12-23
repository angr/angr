# pylint:disable=too-many-boolean-expressions,consider-using-enumerate
from __future__ import annotations

import logging
import os
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from enum import Enum
from typing import TYPE_CHECKING, Any

import networkx

from angr.ailment import Address, AILBlockRewriter, AILBlockViewer, BinaryOpKind, UnaryOpKind
from angr.ailment.block import Block
from angr.ailment.expression import (
    COMPARISON_OPS,
    FLOAT_OPS,
    ITE,
    BinaryOp,
    Call,
    Const,
    Convert,
    DirtyExpression,
    Expression,
    Extract,
    FunctionLikeMacro,
    Insert,
    Load,
    Reinterpret,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    VEXCCallExpression,
    VirtualVariable,
)
from angr.ailment.statement import (
    Assignment,
    ConditionalJump,
    DirtyStatement,
    NoOp,
    Return,
    SideEffectStatement,
    Statement,
    Store,
    WeakAssignment,
)
from angr.ailment.utils import is_lsb_overwrite
from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.decompiler.simplification_options import DEFAULT_SIMPLIFICATION_OPTIONS, SimplificationOptions
from angr.analyses.s_propagator import SPropagator
from angr.analyses.s_reaching_definitions import SRDAModel, SReachingDefinitions, refresh_call_implicit_uses
from angr.code_location import AILCodeLocation
from angr.errors import AngrRuntimeError
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.key_definitions import atoms
from angr.knowledge_plugins.key_definitions.definition import Definition
from angr.knowledge_plugins.propagations.states import Equivalence
from angr.rustylib.ailment import (  # pylint:disable=import-error
    UsesDefs,
    block_has_ccalls,
    block_has_dirty_or_reinterpret,
)
from angr.sim_variable import SimMemoryVariable, SimStackVariable, SimVariable
from angr.utils.ail import (
    GraphVVarDefs,
    HasExprWalker,
    dirty_has_side_effects,
    is_expr_used_as_reg_base_value,
    is_phi_assignment,
    same_statements,
)
from angr.utils.graph import dominates, immediate_dominators
from angr.utils.ssa import (
    AILBlacklistExprTypeWalker,
    StackSlotVersions,
    check_in_between_stmts,
    has_call_in_between_stmts,
    has_load_expr_in_between_stmts,
    has_store_stmt_in_between_stmts,
    is_vvar_eliminatable,
    stack_vvar_reads_in_expr,
    stack_vvar_reads_in_stmt,
)
from angr.utils.timing import timethis

from .ailgraph_walker import AILGraphWalker
from .block_simplifier import BlockSimplifier
from .block_walkers import HasCallExprWalker, HasCallNotification
from .ccall_rewriters import CCALL_REWRITERS
from .counters.expression_counters import SingleExpressionCounter
from .dead_global_stores import CallGlobalReads, find_dead_global_stores
from .dirty_rewriters import DIRTY_REWRITERS
from .expression_narrower import EffectiveSizeExtractor, ExpressionNarrower, ExprNarrowingInfo
from .frame_may_reads import frame_read_vvars_for, frame_reads_at
from .stackarg_offset_manager import StackArgOffsetManager
from .variadic_call_reads import variadic_call_read_vvars
from .vm_context_globals import VMContextLayout, analyze_vm_context

if TYPE_CHECKING:
    from angr.ailment.manager import Manager


_l = logging.getLogger(__name__)

# When enabled (env var VERIFY_INCREMENTAL_RD), every incremental reaching-definitions update is checked against a
# full rebuild. Used to validate the incremental update; off by default because the full rebuild defeats its purpose.
_VERIFY_INCREMENTAL_RD = os.environ.get("VERIFY_INCREMENTAL_RD", "").lower() not in {"", "0", "no", "false"}


def _strongly_connected_components(succs: dict[int, set[int]]):
    """
    Iterative Tarjan SCC over a plain adjacency map. Yields sets of node IDs, like
    networkx.strongly_connected_components().
    """
    index_of: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    counter = 0

    for root, root_succs in succs.items():
        if root in index_of:
            continue
        work = [(root, iter(root_succs))]
        index_of[root] = lowlink[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)

        while work:
            node, it = work[-1]
            advanced = False
            for succ in it:
                if succ not in index_of:
                    index_of[succ] = lowlink[succ] = counter
                    counter += 1
                    stack.append(succ)
                    on_stack.add(succ)
                    work.append((succ, iter(succs[succ])))
                    advanced = True
                    break
                if succ in on_stack and index_of[succ] < lowlink[node]:
                    lowlink[node] = index_of[succ]
            if advanced:
                continue

            work.pop()
            if work:
                parent = work[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[node])
            if lowlink[node] == index_of[node]:
                scc = set()
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    scc.add(member)
                    if member == node:
                        break
                yield scc


class HasVVarNotification(Exception):
    """
    Notifies the existence of a VirtualVariable.
    """


_HAS_CALL_EXPRS_WALKER = HasCallExprWalker()


def _is_int_convert(expr: Convert) -> bool:
    """An integer width change, as opposed to a value conversion involving a floating-point type."""
    return expr.from_type == Convert.TYPE_INT and expr.to_type == Convert.TYPE_INT


def _is_flags_read_expr(expr: Expression) -> bool:
    """A value computed only from constants and argless __readeflags() calls (see the ccall rewriters)."""
    if isinstance(expr, Call):
        return expr.target == "__readeflags" and not expr.args
    if isinstance(expr, Convert):
        return _is_flags_read_expr(expr.operand)
    if isinstance(expr, UnaryOp):
        return _is_flags_read_expr(expr.operand)
    if isinstance(expr, BinaryOp):
        return all(isinstance(op, Const) or _is_flags_read_expr(op) for op in expr.operands) and not all(
            isinstance(op, Const) for op in expr.operands
        )
    return False


_FLAGS_THUNK_CALLEES = frozenset(
    f"{arch}g_calculate_{what}"
    for arch in ("x86", "amd64")
    for what in ("eflags_all", "rflags_all", "eflags_c", "rflags_c", "condition")
)


class _FlagsThunkOperandFinder(AILBlockViewer):
    """This viewer sets `found` when `varid` is a direct operand of a flags thunk ccall."""

    def __init__(self, varid: int):
        super().__init__()
        self.varid = varid
        self.found = False

    def _handle_VEXCCallExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        callee = expr.tags.get("vex_callee", expr.callee) if expr.callee == "_ccall" else expr.callee
        if callee in _FLAGS_THUNK_CALLEES and any(
            isinstance(op, VirtualVariable) and op.varid == self.varid for op in expr.operands
        ):
            self.found = True
        return super()._handle_VEXCCallExpression(expr_idx, expr, stmt_idx, stmt, block)


def _is_flags_thunk_operand(varid: int, stmt: Statement) -> bool:
    finder = _FlagsThunkOperandFinder(varid)
    finder.walk_statement(stmt)
    return finder.found


def _is_flags_read_assignment(stmt: Statement) -> bool:
    """A flags read has no side effects: a dead one can be removed like any other dead assignment."""
    return isinstance(stmt, Assignment) and _is_flags_read_expr(stmt.src)


class HasRefVVarNotification(Exception):
    """
    Notifies the existence of a reference to a VirtualVariable.
    """


class AILBlockTempCollector(AILBlockViewer):
    """
    Collects any temporaries used in a block.
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.temps = set()

    # pylint:disable=unused-argument
    def _handle_Tmp(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block):
        if isinstance(expr, Tmp):
            self.temps.add(expr)


class DefEqRelation(Enum):
    """
    Describes the location relationship between a virtual variable definition and the equivalence statement.
    """

    UNKNOWN = 0
    DEF_IS_FUNCARG = 1
    DEF_EQ_SAME_BLOCK = 2
    DEF_IN_EQ_PRED_BLOCK = 3


class PartialConstantExprRewriter(AILBlockRewriter):
    """
    Rewrites expressions whose high bits are definitely zero to constants (if possible) or mask them with masks
    properly.
    """

    def __init__(self, zero_high_bits: dict[int, int]):
        """
        :param zero_high_bits:  A mapping from each varid to the number of high bits that are known to be zero.
        """
        super().__init__(update_block=False)
        self.zero_high_bits = zero_high_bits

    def _handle_BinaryOp(  # type: ignore
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        if (
            expr.op == BinaryOpKind.And
            and isinstance(expr.operands[0], VirtualVariable)
            and expr.operands[0].varid in self.zero_high_bits
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].is_int
        ):
            vvar = expr.operands[0]
            zero_high_bits = self.zero_high_bits[vvar.varid]
            mask_expr = expr.operands[1]
            mask = mask_expr.value
            assert isinstance(mask, int)
            # high_bits_mask[vvar.bits - 1:vvar.bits - zero_high_bits] == 0
            high_bits_mask = ((1 << vvar.bits) - 1) ^ ((1 << (vvar.bits - zero_high_bits)) - 1)
            high_bits_mask &= mask  # in case high bits of mask are zero
            new_mask = mask ^ high_bits_mask
            if new_mask == mask:
                return expr
            if new_mask == 0:
                return Const(expr_idx, 0, expr.bits, **expr.tags)
            new_mask_expr = Const(mask_expr.idx, new_mask, mask_expr.bits, **mask_expr.tags)
            return BinaryOp(expr_idx, expr.op, [vvar, new_mask_expr], bits=expr.bits, **expr.tags)
        return super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)


class _NodeLimitReached(Exception):
    pass


class _NodeCounter(AILBlockViewer):
    """This viewer counts expression nodes and stops once the count exceeds `limit`."""

    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit
        self.count = 0

    def _handle_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        self.count += 1
        if self.count > self.limit:
            raise _NodeLimitReached
        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)


def _expr_has_more_nodes_than(expr: Expression, limit: int) -> bool:
    try:
        _NodeCounter(limit).walk_expression(expr)
    except _NodeLimitReached:
        return True
    return False


class InsertLowBitsReadRewriter(AILBlockRewriter):
    """
    Rewrites truncating reads of Insert definitions: given ``vvar = Insert(base, 0, value)``, the use
    ``Convert(vvar.bits->value.bits, vvar)`` reads back exactly the inserted value.
    """

    def __init__(self, varid: int, value_expr: Expression, serve_extract: bool = True):
        super().__init__(update_block=False)
        self.varid = varid
        self.value_expr = value_expr
        self.serve_extract = serve_extract
        self.extract_reads = 0

    def _handle_Convert(  # type: ignore
        self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        if (
            expr.from_bits > expr.to_bits
            and expr.from_type == Convert.TYPE_INT
            and expr.to_type == Convert.TYPE_INT
            and isinstance(expr.operand, VirtualVariable)
            and expr.operand.varid == self.varid
            and expr.to_bits == self.value_expr.bits
        ):
            return self.value_expr
        return super()._handle_Convert(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Extract(  # type: ignore
        self, expr_idx: int, expr: Extract, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        if (
            isinstance(expr.base, VirtualVariable)
            and expr.base.varid == self.varid
            and isinstance(expr.offset, Const)
            and expr.offset.value == 0
            and expr.bits == self.value_expr.bits
            and expr.base.bits <= 64
        ):
            # we only handle scalars
            self.extract_reads += 1
            if self.serve_extract:
                return self.value_expr
        return super()._handle_Extract(expr_idx, expr, stmt_idx, stmt, block)


class VVarToCondJumpRewriter(AILBlockRewriter):
    """
    Replaces uses of vvars in the conditions of ConditionalJump statements with their (pure) definitions.
    """

    def __init__(self, vvar_values: dict[int, Expression]):
        super().__init__(update_block=False)
        self.vvar_values = vvar_values

    def _handle_VirtualVariable(  # type: ignore
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        value = self.vvar_values.get(expr.varid)
        if value is not None and value.bits == expr.bits:
            return value
        return expr

    def walk_statement(self, stmt: Statement, block: Block | None = None):  # type: ignore
        if not isinstance(stmt, ConditionalJump):
            return stmt
        return super().walk_statement(stmt, block)


def _possible_bits(expr: Expression, depth: int = 0) -> int:
    """
    Over-approximate the bits that may be set in the value of a pure expression.
    """
    full = (1 << expr.bits) - 1
    if depth > 16:
        return full
    if isinstance(expr, Const) and isinstance(expr.value, int):
        return expr.value & full
    if isinstance(expr, Convert) and not expr.is_signed:
        if expr.from_bits == 1:
            return 1
        return _possible_bits(expr.operand, depth + 1) & full
    if isinstance(expr, BinaryOp):
        if expr.op == BinaryOpKind.CmpF:
            # CmpF yields 0x00, 0x01, 0x40 or 0x45
            return full & 0x45
        if expr.op == BinaryOpKind.CmpORD:
            # CmpORD yields 2, 4 or 8
            return full & 0xE
        if expr.op in COMPARISON_OPS and expr.bits == 1:
            return 1
        op0, op1 = expr.operands
        if expr.op in {BinaryOpKind.Or, BinaryOpKind.Xor}:
            return _possible_bits(op0, depth + 1) | _possible_bits(op1, depth + 1)
        if expr.op == BinaryOpKind.And:
            return _possible_bits(op0, depth + 1) & _possible_bits(op1, depth + 1)
        if expr.op == BinaryOpKind.Shr:
            bits = _possible_bits(op0, depth + 1)
            if isinstance(op1, Const) and isinstance(op1.value, int):
                return bits >> op1.value
            return (1 << bits.bit_length()) - 1
        # MulF is here because this code never told a floating-point Mul from an integer Mul
        if expr.op in {BinaryOpKind.Shl, BinaryOpKind.Mul, BinaryOpKind.MulF}:
            is_mul = expr.op != BinaryOpKind.Shl
            for value, other in ((op1, op0), (op0, op1)):
                if isinstance(value, Const) and isinstance(value.value, int):
                    if is_mul and value.value <= 0:
                        break  # not a power of two
                    shift = value.value.bit_length() - 1 if is_mul else value.value
                    if is_mul and value.value != 1 << shift:
                        break
                    return (_possible_bits(other, depth + 1) << shift) & full
                if expr.op == BinaryOpKind.Shl:
                    break
    return full


def _or_terms(expr: Expression) -> list[Expression]:
    if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Or:
        return _or_terms(expr.operands[0]) + _or_terms(expr.operands[1])
    return [expr]


class FlagBitsToCondJumpRewriter(AILBlockRewriter):
    """
    This rewriter handles a use of a flags value `v` in the condition of a ConditionalJump, where `v` is an Or of terms
    or the complement of an Or of terms.
    When a mask tests `v` directly, as in `v & C`, we reduce `v` to the terms that may set a bit of `C`. When no bit of
    `v` matters, as in `((v & 0x815) >> 7) & 1`, we drop `v`. FlagsWordBitThroughVVar reads the bits of `v` in other
    uses.
    """

    def __init__(
        self,
        vvar_terms: dict[int, tuple[bool, list[tuple[Expression, int]]]],
        ail_manager,
        stack_read_clobbered: Callable[[VirtualVariable, int, Block, int], bool],
    ):
        super().__init__(update_block=False)
        self.vvar_terms = vvar_terms
        self._ail_manager = ail_manager
        self._stack_read_clobbered = stack_read_clobbered
        # The bits of the current expression that matter, and the mask that tests the expression directly or None.
        # None means that all bits matter.
        self._demanded: tuple[int, int | None] | None = None
        self._operand_demanded: tuple[int, int | None] | None = None

    def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block):
        # a handler that does not set the demanded bits of an operand demands all of them
        demanded = self._operand_demanded
        self._operand_demanded = None
        outer = self._demanded
        self._demanded = demanded
        try:
            return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
        finally:
            self._demanded = outer

    def _handle_operand(
        self, idx: int, operand: Expression, demanded: tuple[int, int | None], stmt_idx: int, stmt, block
    ):
        self._operand_demanded = demanded
        return self._handle_expr(idx, operand, stmt_idx, stmt, block)

    def _current_demanded(self, expr: Expression) -> int:
        full = (1 << expr.bits) - 1
        return full if self._demanded is None else self._demanded[0] & full

    def _operand_demands(
        self, expr: BinaryOp
    ) -> tuple[tuple[int, int | None] | None, tuple[int, int | None] | None] | None:
        op0, op1 = expr.operands
        if op0.bits != expr.bits or expr.vector_count:
            return None
        demanded = self._current_demanded(expr)
        full = (1 << expr.bits) - 1
        if expr.op in {BinaryOpKind.Or, BinaryOpKind.Xor, BinaryOpKind.And} and op1.bits == expr.bits:
            if expr.op == BinaryOpKind.And:
                for i in (1, 0):
                    const = expr.operands[i]
                    if isinstance(const, Const) and isinstance(const.value, int):
                        mask = const.value & full
                        # a mask with bits that do not matter, such as the mask of a flags merge, is not a test
                        operand = demanded & mask, mask if mask & ~demanded == 0 else None
                        return (operand, None) if i == 1 else (None, operand)
            return (demanded, None), (demanded, None)
        if not (isinstance(op1, Const) and isinstance(op1.value, int)) or op1.value < 0:
            return None
        if expr.op == BinaryOpKind.Shr and op1.value < expr.bits:
            return ((demanded << op1.value) & full, None), None
        if expr.op == BinaryOpKind.Shl and op1.value < expr.bits:
            return (demanded >> op1.value, None), None
        if expr.op == BinaryOpKind.Mul and op1.value > 0 and op1.value & (op1.value - 1) == 0:
            return (demanded >> (op1.value.bit_length() - 1), None), None
        return None

    def _handle_BinaryOp(  # type: ignore
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        demands = self._operand_demands(expr)
        if demands is None:
            return super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)
        old_operands = expr.operands
        operands = []
        for idx, (operand, demanded) in enumerate(zip(old_operands, demands)):
            if demanded is None:
                operands.append(self._handle_expr(idx, operand, stmt_idx, stmt, block))
            else:
                operands.append(self._handle_operand(idx, operand, demanded, stmt_idx, stmt, block))
        if all(new is old for new, old in zip(operands, old_operands)):
            return expr
        new_expr = expr.copy()
        new_expr.operands = tuple(operands)
        new_expr.depth = max(operand.depth for operand in operands) + 1
        return new_expr

    def _handle_UnaryOp(  # type: ignore
        self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        if expr.op != UnaryOpKind.BitwiseNeg or expr.operand.bits != expr.bits:
            return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)
        old_operand = expr.operand
        demanded = self._current_demanded(expr), None
        operand = self._handle_operand(0, old_operand, demanded, stmt_idx, stmt, block)
        if operand is old_operand:
            return expr
        new_expr = expr.copy()
        new_expr.operand = operand
        return new_expr

    def _handle_Convert(  # type: ignore
        self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        if (
            expr.from_type != Convert.TYPE_INT
            or expr.to_type != Convert.TYPE_INT
            or (expr.is_signed and expr.to_bits > expr.from_bits)
        ):
            return super()._handle_Convert(expr_idx, expr, stmt_idx, stmt, block)
        low = (1 << min(expr.from_bits, expr.to_bits)) - 1
        mask = None if self._demanded is None or self._demanded[1] is None else self._demanded[1] & low
        demanded = self._current_demanded(expr) & ((1 << expr.from_bits) - 1), mask
        old_operand = expr.operand
        operand = self._handle_operand(expr_idx, old_operand, demanded, stmt_idx, stmt, block)
        if operand is old_operand:
            return expr
        return Convert(expr.idx, expr.from_bits, expr.to_bits, expr.is_signed, operand, **expr.tags)

    def _handle_VirtualVariable(  # type: ignore
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement, block: Block | None
    ):
        entry = self.vvar_terms.get(expr.varid)
        if entry is None or self._demanded is None:
            return expr
        negated, terms = entry
        demanded = self._current_demanded(expr)
        mask = self._demanded[1]
        if terms[0][0].bits != expr.bits or (mask is None and demanded):
            return expr
        # `~(t0 | t1)` and `~t0` agree on every bit where `t1` is 0, so we reduce a complement in the same way
        kept = [term for term, bits in terms if bits & mask] if demanded else []
        if len(kept) == len(terms):
            return expr
        if demanded:
            # We read the flags value and the stack variables of the kept terms at the branch instead of at the
            # definition, so no statement in between may write their slots
            stack_reads = [expr] if expr.was_stack else []
            for term in kept:
                stack_reads += stack_vvar_reads_in_expr(term)
            if stack_reads and (
                block is None
                or any(self._stack_read_clobbered(v, expr.varid, block, stmt_idx) for v in stack_reads)
            ):
                return expr
        if negated and len(kept) > 1:
            # no peephole simplifies the complement of several terms, and FlagsWordBitThroughVVar reads such a test
            return expr
        value = kept[0] if kept else Const(self._ail_manager.next_atom(), 0, expr.bits, **expr.tags)
        for term in kept[1:]:
            value = BinaryOp(
                self._ail_manager.next_atom(), BinaryOpKind.Or, [value, term], False, bits=expr.bits, **expr.tags
            )
        if negated:
            value = UnaryOp(self._ail_manager.next_atom(), UnaryOpKind.BitwiseNeg, value, bits=expr.bits, **expr.tags)
        return value

    def walk_statement(self, stmt: Statement, block: Block | None = None, stmt_idx: int = 0):  # type: ignore
        if not isinstance(stmt, ConditionalJump):
            return stmt
        return super().walk_statement(stmt, block, stmt_idx)


class _FPOpOriginFinder(AILBlockViewer):
    """
    Collect the origins (ins_addr, vex_stmt_idx) of FP BinaryOps that come from a given set of origins.
    """

    def __init__(self, origins: set[tuple[int | None, int | None]]) -> None:
        super().__init__()
        self.origins = origins
        self.found: set[tuple[int | None, int | None]] = set()

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> None:
        if isinstance(expr, BinaryOp) and expr.op in FLOAT_OPS:
            origin = (expr.tags.get("ins_addr"), expr.tags.get("vex_stmt_idx"))
            if origin in self.origins:
                self.found.add(origin)
        super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)


class _ReferencedStackVVars(AILBlockViewer):
    def __init__(self):
        super().__init__()
        self.varids: set[int] = set()
        # the `(offset, end)` ranges of the stack slots whose addresses are taken
        self.slots: set[tuple[int, int]] = set()

    def _handle_UnaryOp(self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt, block):
        if expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable) and expr.operand.was_stack:
            self.varids.add(expr.operand.varid)
            self.slots.add((expr.operand.stack_offset, expr.operand.stack_offset + expr.operand.size))
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def referenced(self, vvar: VirtualVariable) -> bool:
        lo, hi = vvar.stack_offset, vvar.stack_offset + vvar.size
        return vvar.varid in self.varids or any(slo < hi and lo < shi for slo, shi in self.slots)


def _vvars_read(stmt: Statement) -> set[int]:
    """Return the stack vvars whose values a statement reads. Taking the address of a stack vvar is not a read."""
    return {vvar.varid for vvar in stack_vvar_reads_in_stmt(stmt)}


class _ExtraDefRefFinder(AILBlockViewer):
    """
    Collect the References that define a stack variable through `extra_def`, and note dirty expressions.
    """

    def __init__(self):
        super().__init__()
        self.refs: list[UnaryOp] = []
        self.has_dirty = False

    def _handle_UnaryOp(self, expr_idx: int, expr, stmt_idx: int, stmt, block):
        if expr.op == UnaryOpKind.Reference and expr.tags.get("extra_def", False):
            self.refs.append(expr)
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(self, expr_idx: int, expr, stmt_idx: int, stmt, block):
        self.has_dirty = True
        return super()._handle_DirtyExpression(expr_idx, expr, stmt_idx, stmt, block)


def _has_load(expr) -> bool:
    walker = AILBlacklistExprTypeWalker((Load,))
    walker.walk_expression(expr)
    return walker.has_blacklisted_exprs


def _may_write_memory(stmt) -> bool:
    if isinstance(stmt, (Store, SideEffectStatement, DirtyStatement)):
        return True
    walker = AILBlacklistExprTypeWalker((Call, DirtyExpression))
    walker.walk_statement(stmt)
    return walker.has_blacklisted_exprs


def _is_stack_def(stmt) -> bool:
    return isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_stack


class AILSimplifier(Analysis):
    """
    Perform function-level simplifications.
    """

    # the ids of stack variables that may be read through unresolved frame addresses
    _frame_read_vvar_ids: frozenset[int] | set[int] = frozenset()
    _frame_reads_cache: set[int] | None = None
    _vm_context_now = None

    # the maximum number of expression nodes of an inserted value that `_propagate_insert_low_bits_reads`
    # copies into the reads of a vvar with other uses
    _INSERT_READ_MAX_COPY_NODES = 32

    def __init__(
        self,
        func: Function,
        func_graph: networkx.DiGraph[Block],
        ail_manager: Manager,
        remove_dead_memdefs=False,
        stackarg_offset_manager: StackArgOffsetManager | None = None,
        unify_variables=False,
        gp: int | None = None,
        narrow_expressions=False,
        fold_expressions=True,
        only_consts=False,
        fold_callexprs_into_conditions=False,
        use_callee_saved_regs_at_return=True,
        rewrite_ccalls=True,
        rename_ccalls=True,
        rewrite_dirty=True,
        removed_vvar_ids: set[int] | None = None,
        arg_vvars: dict[int, tuple[VirtualVariable, SimVariable]] | None = None,
        avoid_vvar_ids: set[int] | None = None,
        secondary_stackvars: set[int] | None = None,
        remove_dead_assignments: bool | None = True,
        keep_referenced_arg_copies: bool = False,
        allow_global_dead_ass_elim: bool = False,
        vm_context_layout: VMContextLayout | None = None,
        call_sp_adjustments: dict[int, int | None] | None = None,
        *,
        simplification_options: SimplificationOptions | None = None,
    ):
        self.func = func
        self.func_graph = func_graph
        self._reaching_definitions: SRDAModel | None = None
        self._propagator: SPropagator | None = None

        self._remove_dead_memdefs = remove_dead_memdefs
        self._stackarg_offset_manager = stackarg_offset_manager
        self._should_remove_dead_assignments = remove_dead_assignments
        self._allow_global_dead_ass_elim = allow_global_dead_ass_elim
        self._vm_context_layout = vm_context_layout
        self._call_sp_adjustments = call_sp_adjustments
        self._options = simplification_options or DEFAULT_SIMPLIFICATION_OPTIONS
        # a stack copy of an argument register whose address is taken is not replaced by the register
        self._keep_referenced_arg_copies = keep_referenced_arg_copies or self._options.keep_referenced_arg_copies
        self._unify_vars = unify_variables
        self._ail_manager = ail_manager
        self._gp = gp
        self._narrow_expressions = narrow_expressions
        self._fold_expressions = fold_expressions
        self._only_consts = only_consts
        self._fold_callexprs_into_conditions = fold_callexprs_into_conditions
        self._use_callee_saved_regs_at_return = use_callee_saved_regs_at_return
        self._should_rewrite_ccalls = rewrite_ccalls
        self._should_rename_ccalls = rename_ccalls
        self._should_rewrite_dirty = rewrite_dirty
        self._removed_vvar_ids = removed_vvar_ids if removed_vvar_ids is not None else set()
        self._arg_vvars = arg_vvars
        self._avoid_vvar_ids = avoid_vvar_ids if avoid_vvar_ids is not None else set()
        self._propagator_dead_vvar_ids: set[int] = set()
        # per-block cache of dirty/ccall-defined vvar IDs, keyed by block key, validated by block identity
        self._dirty_vvar_scan_cache: dict[tuple[int, int], tuple[Block, set[int]]] = {}
        # assignments with dead destinations that we reduce to the Reference that defines a stack variable
        self._dead_dst_carriers: dict[tuple[int, int | None, int], Expression] = {}
        # only set to True when any simplification pass has modified the graph or updated any blocks.
        # skips _remove_dead_assignments if this flag is False.
        self._should_eliminate_dead_assignments: bool = True

        self._calls_to_remove: set[AILCodeLocation] = set()
        self._assignments_to_remove: set[AILCodeLocation] = set()
        self.blocks: dict[Block, Block] = {}  # Mapping nodes to simplified blocks

        self.simplified: bool = False
        # (addr, idx) of every block modified during simplification. Lets callers re-simplify only the blocks that
        # actually changed instead of the whole graph.
        self.simplified_blocks: set[tuple[int, int]] = set()
        self._simplify()

    def _simplify(self):
        if not self._only_consts:
            # narrowing and folding walk every statement, so retire the dead ones first
            _l.debug("Removing dead assignments")
            if self._should_remove_dead_assignments and self._iteratively_remove_dead_assignments():
                _l.debug("... dead assignments removed")
                self.simplified = True

        if self._narrow_expressions:
            _l.debug("Narrowing expressions")
            narrowed_exprs = self._narrow_exprs()
            self.simplified |= narrowed_exprs
            if narrowed_exprs:
                _l.debug("... expressions narrowed")
                self._rebuild_func_graph()
                self._clear_cache()

        if self._fold_expressions:
            _l.debug("Folding expressions")
            folded_exprs = self._fold_exprs()
            self.simplified |= folded_exprs
            if folded_exprs:
                _l.debug("... expressions folded")
                self._rebuild_func_graph()
                # reaching definition analysis results are no longer reliable
                self._clear_cache()

        _l.debug("Propagating partial-constant expressions")
        pconst_propagated = self._propagate_partial_constant_exprs()
        self.simplified |= pconst_propagated
        if pconst_propagated:
            _l.debug("... partial-constant expressions propagated")
            self._rebuild_func_graph()
            # reaching definition analysis results are no longer reliable
            self._clear_cache()

        _l.debug("Rewriting constant expressions with phi variables")
        phi_const_rewritten = self._rewrite_phi_const_exprs()
        self.simplified |= phi_const_rewritten
        if phi_const_rewritten:
            _l.debug("... constant expressions with phi variables rewritten")
            self._rebuild_func_graph()
            # reaching definition analysis results are no longer reliable
            self._clear_cache()

        if self._only_consts:
            return

        _l.debug("Propagating low-bits reads of Insert definitions")
        insert_reads_propagated = self._propagate_insert_low_bits_reads()
        self.simplified |= insert_reads_propagated
        if insert_reads_propagated:
            _l.debug("... low-bits reads of Insert definitions propagated")
            self._rebuild_func_graph()
            # reaching definition analysis results are no longer reliable
            self._clear_cache()

        _l.debug("Folding single-use Insert bases")
        insert_bases_folded = self._fold_single_use_insert_bases()
        self.simplified |= insert_bases_folded
        if insert_bases_folded:
            _l.debug("... single-use Insert bases folded")
            self._rebuild_func_graph()
            self._clear_cache()

        _l.debug("Propagating compare masks into conditional jumps")
        masks_propagated = self._propagate_compare_masks_into_conditions()
        self.simplified |= masks_propagated
        if masks_propagated:
            _l.debug("... compare masks propagated")
            self._rebuild_func_graph()
            self._clear_cache()

        if self._options.propagate_flag_bits:
            _l.debug("Propagating flag bits into conditional jumps")
            flag_bits_propagated = self._propagate_flag_bits_into_conditions()
            self.simplified |= flag_bits_propagated
            if flag_bits_propagated:
                _l.debug("... flag bits propagated")
                self._rebuild_func_graph()
                self._clear_cache()

        _l.debug("Removing dead assignments")
        r = self._iteratively_remove_dead_assignments()
        if r:
            _l.debug("... dead assignments removed")
            self.simplified = True

        if self._should_rewrite_ccalls:
            _l.debug("Rewriting ccalls")
            ccalls_rewritten = self._rewrite_ccalls()
            self.simplified |= ccalls_rewritten
            if ccalls_rewritten:
                _l.debug("... ccalls rewritten")
                self._rebuild_func_graph()
                self._clear_cache()

        if self._should_rewrite_dirty:
            _l.debug("Rewriting dirty expressions/statements")
            dirty_rewritten = self._rewrite_dirty_calls()
            self.simplified |= dirty_rewritten
            if dirty_rewritten:
                _l.debug("... dirty expressions/statements rewritten")
                self._rebuild_func_graph()
                self._clear_cache()

        if self._unify_vars:
            _l.debug("Removing dead assignments")
            r = self._should_remove_dead_assignments and self._iteratively_remove_dead_assignments()
            if r:
                _l.debug("... dead assignments removed")
                self.simplified = True

            _l.debug("Unifying local variables")
            r = self._unify_local_variables()
            if r:
                _l.debug("... local variables unified")
                self.simplified = True
                self._rebuild_func_graph()

            # _fold_call_exprs() may set self._calls_to_remove, which will be honored in _remove_dead_assignments()
            _l.debug("Folding call expressions")
            r = self._fold_call_exprs()
            if r:
                _l.debug("... call expressions folded")
                self.simplified = True
                self._rebuild_func_graph()
                self._clear_cache()

        _l.debug("Removing dead assignments")
        r = self._should_remove_dead_assignments and self._iteratively_remove_dead_assignments()
        if r:
            _l.debug("... dead assignments removed")
            self.simplified = True

        # Dead-assignment removal leaves NoOp placeholders in the graph (so reaching definitions could be updated
        # incrementally instead of rebuilt between iterations). All simplification steps are done now, so compact them
        # away. The reaching-definitions result is not needed past this point, so just invalidate it.
        if self._compact_noop_statements():
            self._clear_cache()

    def _rebuild_func_graph(self):
        def _handler(node):
            new_block = self.blocks.get(node, None)
            if new_block is not None:
                # every block modification funnels through here, so this captures all dirty blocks
                self.simplified_blocks.add((new_block.addr, new_block.idx))
            return new_block

        AILGraphWalker(self.func_graph, _handler, replace_nodes=True).walk()
        self.blocks = {}
        self._should_eliminate_dead_assignments = True

    def _compute_reaching_definitions(self) -> SRDAModel:
        # Computing reaching definitions or return the cached one
        if self._reaching_definitions is not None:
            return self._reaching_definitions
        func_args = {vvar for vvar, _ in self._arg_vvars.values()} if self._arg_vvars else set()
        rd = SReachingDefinitions(
            self.project,
            subject=self.func,
            func_graph=self.func_graph,
            func_args=func_args,
            use_callee_saved_regs_at_return=self._use_callee_saved_regs_at_return,
            # track_tmps=True,
        ).model
        self._reaching_definitions = rd
        return rd

    @timethis
    def _compute_propagation(self) -> SPropagator:
        # Propagate expressions or return the existing result
        if self._propagator is not None:
            return self._propagator
        func_args = {vvar for vvar, _ in self._arg_vvars.values()} if self._arg_vvars else set()
        prop = SPropagator(
            self.project,
            subject=self.func,
            func_graph=self.func_graph,
            func_args=func_args,
            # gp=self._gp,
            only_consts=self._only_consts,
            stack_arg_offsets=self._stackarg_offset_manager.get_stackarg_offsets()
            if self._stackarg_offset_manager is not None
            else None,
            ail_manager=self._ail_manager,
            call_sp_adjustments=self._call_sp_adjustments,
            propagate_stack_addresses=self._options.propagate_stack_addresses,
        )
        self._propagator = prop
        self._propagator_dead_vvar_ids = prop.dead_vvar_ids
        self._should_eliminate_dead_assignments = True
        return prop

    @timethis
    def _compute_equivalence(self) -> set[Equivalence]:
        equivalence = set()
        for block in self.func_graph:
            for stmt_idx, stmt in enumerate(block.statements):
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and (
                        isinstance(stmt.src, (VirtualVariable, Tmp, Call, Convert))
                        or (isinstance(stmt.src, Load) and isinstance(stmt.src.addr, Call))
                        or (isinstance(stmt.src, BinaryOp) and _is_flags_read_expr(stmt.src))
                    )
                ):
                    codeloc = AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                    equivalence.add(Equivalence(codeloc, stmt.dst, stmt.src))
                elif isinstance(stmt, WeakAssignment):
                    codeloc = AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                    equivalence.add(Equivalence(codeloc, stmt.dst, stmt.src, is_weakassignment=True))
                elif isinstance(stmt, SideEffectStatement):
                    if isinstance(stmt.ret_expr, (VirtualVariable, Load)):
                        codeloc = AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                        equivalence.add(Equivalence(codeloc, stmt.ret_expr, stmt))
                    elif isinstance(stmt.fp_ret_expr, (VirtualVariable, Load)):
                        codeloc = AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                        equivalence.add(Equivalence(codeloc, stmt.fp_ret_expr, stmt))
                elif (
                    isinstance(stmt, Store)
                    and isinstance(stmt.size, int)
                    and isinstance(stmt.data, (VirtualVariable, Tmp, Call, Convert))
                ):
                    if isinstance(stmt.addr, StackBaseOffset) and isinstance(stmt.addr.offset, int):
                        # stack variable
                        atom = SimStackVariable(stmt.addr.offset, stmt.size)
                        codeloc = AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                        equivalence.add(Equivalence(codeloc, atom, stmt.data))
                    elif isinstance(stmt.addr, Const):
                        # global variable
                        atom = SimMemoryVariable(stmt.addr.value, stmt.size)
                        codeloc = AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                        equivalence.add(Equivalence(codeloc, atom, stmt.data))
        return equivalence

    def _clear_cache(self) -> None:
        self._propagator = None
        self._reaching_definitions = None

    def _clear_propagator_cache(self) -> None:
        self._propagator = None

    def _clear_reaching_definitions_cache(self) -> None:
        self._reaching_definitions = None

    #
    # Expression narrowing
    #

    @timethis
    def _narrow_exprs(self) -> bool:
        """
        A register may be used with full width even when only the lower bytes are really needed. This results in the
        incorrect determination of wider variables while the actual variable is narrower (e.g., int64 vs char). This
        optimization narrows a register definition if all its uses are narrower than the definition itself.

        Note that at this point, we must account for all uses of any narrowed expressions. This means expression
        narrowing must be done _after_ making call sites instead of before making call sites.
        """

        narrowed = False

        addr_and_idx_to_block: dict[tuple[int, int], Block] = {}
        for block in self.func_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        rd = self._compute_reaching_definitions()
        sorted_defs = sorted(rd.all_definitions, key=lambda d: d.codeloc, reverse=True)

        # compute effective sizes for each vvar
        effective_sizes = self._compute_effective_sizes(rd, sorted_defs, addr_and_idx_to_block)

        # per-statement EffectiveSizeExtractor cache; the blocks do not change while we collect narrowing candidates,
        # so one walk per statement serves the queries of all definitions
        extractor_cache: dict[AILCodeLocation, EffectiveSizeExtractor] = {}

        narrowing_candidates: dict[int, tuple[Definition, ExprNarrowingInfo]] = {}
        for def_ in sorted_defs:
            if isinstance(def_.atom, atoms.VirtualVariable) and (
                def_.atom.was_reg
                or def_.atom.was_parameter
                or (def_.atom.was_tmp and self._is_zero_extended_call_def(def_, addr_and_idx_to_block))
            ):
                # only do this for general purpose register
                skip_def = False
                reg = None
                if not def_.atom.was_tmp:
                    for reg in self.project.arch.register_list:
                        if reg.vex_offset == def_.atom.reg_offset:
                            if not reg.artificial and not reg.general_purpose and not reg.vector:
                                skip_def = True
                            break

                if skip_def:
                    continue

                # never narrow 80-bit parameter vvars (x87 long double stack args): VEX models x87 as F64, so all
                # uses appear 64-bit, but narrowing loses the long double type
                if def_.atom.was_parameter and def_.size == 10:
                    continue

                narrow = self._narrowing_needed(def_, rd, addr_and_idx_to_block, effective_sizes, extractor_cache)
                if narrow.narrowable:
                    # we cannot narrow it immediately because any definition that is used by phi variables must be
                    # narrowed together with all other definitions that can reach the phi variables.
                    # so we record the information and decide if we are going to narrow these expressions or not at the
                    # end of the loop.
                    narrowing_candidates[def_.atom.varid] = def_, narrow

        # first, determine which phi vars need to be narrowed and can be narrowed.
        # a phi var can only be narrowed if all its source vvars are narrowable
        vvar_to_narrowing_size = {}
        for def_varid, (_, narrow_info) in narrowing_candidates.items():
            vvar_to_narrowing_size[def_varid] = narrow_info.to_size

        blacklist_varids = set()
        while True:
            while True:
                repeat, narrowables = self._compute_narrowables_once(
                    rd, narrowing_candidates, vvar_to_narrowing_size, blacklist_varids
                )
                if not repeat:
                    break

            if not narrowables:
                # nothing to narrow
                return False

            # one more step: compute the maximum size we can narrow to for each variable equivalence class defined by
            # phi equivalence.
            narrowables = self._update_narrowing_sizes_for_phi_classes(narrowables, rd, dict(vvar_to_narrowing_size))
            if not narrowables:
                # nothing to narrow
                return False

            # a use as the base of an lsb Insert is only ignorable if the Insert result is narrowed to the inserted bits
            final_sizes = {def_.atom.varid: info.to_size for def_, info in narrowables}
            unsatisfied = {
                def_.atom.varid
                for def_, info in narrowables
                if info.insert_deps
                and any(
                    (size := final_sizes.get(dep_varid)) is None or size > max_size
                    for dep_varid, max_size in info.insert_deps
                )
            }
            if not unsatisfied:
                break
            blacklist_varids |= unsatisfied

        # let's narrow them (finally)

        narrower = ExpressionNarrower(
            self.project, rd, self._ail_manager, narrowables, addr_and_idx_to_block, self.blocks
        )
        for old_block in addr_and_idx_to_block.values():
            new_block = self.blocks.get(old_block, old_block)
            new_block = narrower.walk(new_block)
            if narrower.narrowed_any:
                narrowed = True
                self.blocks[old_block] = new_block

        # update self._arg_vvars if necessary
        for new_vvars in narrower.replacement_core_vvars.values():
            for new_vvar in new_vvars:
                if new_vvar.was_parameter and self._arg_vvars:
                    for func_arg_idx in list(self._arg_vvars):
                        vvar, simvar = self._arg_vvars[func_arg_idx]
                        if vvar.varid == new_vvar.varid:
                            simvar_new = simvar.copy()
                            simvar_new.size = new_vvar.size
                            simvar_new.clear_hash()
                            self._arg_vvars[func_arg_idx] = new_vvar, simvar_new

        return narrowed

    def _is_zero_extended_call_def(self, def_: Definition, addr_and_idx_to_block: dict[Address, Block]) -> bool:
        """
        Whether the definition is `vvar = Conv(N->M, Call(...))`: a narrow call result (e.g., an intrinsic) widened
        into a wider VEX tmp.
        """
        old_block = addr_and_idx_to_block.get((def_.codeloc.block_addr, def_.codeloc.block_idx))
        if old_block is None:
            return False
        block = self.blocks.get(old_block, old_block)
        if def_.codeloc.stmt_idx is None or def_.codeloc.stmt_idx >= len(block.statements):
            return False
        stmt = block.statements[def_.codeloc.stmt_idx]
        return (
            isinstance(stmt, Assignment)
            and isinstance(stmt.src, Convert)
            and not stmt.src.is_signed
            and stmt.src.from_type == stmt.src.to_type == Convert.TYPE_INT
            and stmt.src.from_bits < stmt.src.to_bits
            and isinstance(stmt.src.operand, Call)
        )

    def _compute_effective_sizes(self, rd, defs, addr_and_idx_to_block: dict[Address, Block]) -> dict[int, int]:
        vvar_effective_sizes: dict[int, int] = {}

        # determine effective sizes for non-phi vvars
        for def_ in defs:
            # find its def statement
            old_block = addr_and_idx_to_block.get((def_.codeloc.block_addr, def_.codeloc.block_idx))
            if old_block is None:
                continue
            block = self.blocks.get(old_block, old_block)
            if def_.codeloc.stmt_idx is None or def_.codeloc.stmt_idx >= len(block.statements):
                continue
            def_stmt = block.statements[def_.codeloc.stmt_idx]
            if (
                isinstance(def_stmt, Assignment)
                and isinstance(def_stmt.src, Convert)
                and not def_stmt.src.is_signed
                and def_stmt.src.from_type == def_stmt.src.to_type
                and def_stmt.src.from_bits < def_stmt.src.to_bits
            ):
                # INT->INT or FP->FP widening -- the effective size is the source width
                effective_size = def_stmt.src.from_bits // self.project.arch.byte_width
                vvar_effective_sizes[def_.atom.varid] = effective_size
            elif (
                isinstance(def_stmt, Assignment)
                and isinstance(def_stmt.src, Insert)
                and isinstance(def_stmt.src.offset, Const)
                and def_stmt.src.offset.value == 0  # big endian?
            ):
                effective_size = def_stmt.src.value.bits // self.project.arch.byte_width
                vvar_effective_sizes[def_.atom.varid] = effective_size

        # update effective sizes for phi vvars
        phi_sources = rd.get_all_phi_sources()
        changed = True
        while changed:
            changed = False
            for phi_vvar, src_vvars in phi_sources.items():
                if phi_vvar in vvar_effective_sizes:
                    continue
                if src_vvars and all(src_vvar in vvar_effective_sizes for src_vvar in src_vvars):
                    effective_size = max(vvar_effective_sizes[src_vvar] for src_vvar in src_vvars)
                    vvar_effective_sizes[phi_vvar] = effective_size
                    changed = True

        return vvar_effective_sizes

    @staticmethod
    def _compute_narrowables_once(
        rd: SRDAModel,
        narrowing_candidates: dict[int, tuple[Definition[atoms.VirtualVariable, AILCodeLocation], ExprNarrowingInfo]],
        vvar_to_narrowing_size: dict[int, int],
        blacklist_varids: set[int],
    ) -> tuple[bool, list[tuple[Definition[atoms.VirtualVariable, AILCodeLocation], ExprNarrowingInfo]]]:
        repeat = False
        narrowable_phivarids: set[int] = set()
        for def_vvarid in narrowing_candidates:
            if def_vvarid in blacklist_varids:
                continue
            src_vvarids = rd.get_phi_sources(def_vvarid)
            if src_vvarids is not None:
                narrowed_size = 0
                for vvarid in src_vvarids:
                    if vvarid in blacklist_varids:
                        break
                    new_size = vvar_to_narrowing_size.get(vvarid)
                    if new_size is None:
                        blacklist_varids.add(vvarid)
                        break
                    narrowed_size = max(narrowed_size, new_size)
                else:
                    def_vvar = rd.get_vvar(def_vvarid)
                    assert def_vvar is not None
                    if narrowed_size < def_vvar.size:
                        # we can narrow this phi vvar!
                        narrowable_phivarids.add(def_vvarid)
                    else:
                        # blacklist it for now
                        blacklist_varids.add(def_vvarid)

        # now determine what to narrow!
        narrowables: list[tuple[Definition[atoms.VirtualVariable, AILCodeLocation], ExprNarrowingInfo]] = []

        for def_, narrow_info in narrowing_candidates.values():
            if def_.atom.varid in blacklist_varids:
                continue
            if def_.atom.varid not in narrowable_phivarids and rd.is_phi_vvar_id(def_.atom.varid):
                # this phi variable cannot be narrowed. blacklist it for now
                repeat = True
                blacklist_varids.add(def_.atom.varid)
                continue
            if not narrow_info.phi_vars:
                # not used by any other phi variables. good!
                narrowables.append((def_, narrow_info))
            else:
                if {phivar.varid for phivar in narrow_info.phi_vars}.issubset(narrowable_phivarids):
                    # all phi vvars that use this definition can be narrowed
                    narrowables.append((def_, narrow_info))
                else:
                    # this vvar cannot be narrowed
                    # note that all phi variables that relies on this vvar also cannot be narrowed! we must analyze
                    # again
                    repeat = True
                    blacklist_varids.add(def_.atom.varid)
                    blacklist_varids |= {phivar.varid for phivar in narrow_info.phi_vars}

        return repeat, narrowables

    @staticmethod
    def _update_narrowing_sizes_for_phi_classes(
        narrowables: list[tuple[Definition[atoms.VirtualVariable, AILCodeLocation], ExprNarrowingInfo]],
        rd: SRDAModel,
        vvar_to_narrowing_size,
    ):
        eq_classes: dict[int, frozenset[int]] = {}
        phi_sources = rd.get_all_phi_sources()
        changed = True
        while changed:
            changed = False
            for phivarid, varids in phi_sources.items():
                if phivarid not in eq_classes:
                    changed = True
                    eq_classes[phivarid] = frozenset({phivarid})
                rep1 = eq_classes[phivarid]
                for varid in varids:
                    if varid not in vvar_to_narrowing_size:
                        continue
                    rep0 = eq_classes.get(varid, frozenset({phivarid}))
                    if varid not in eq_classes or rep0 != rep1:
                        changed = True
                        rep = rep0 | rep1
                        eq_classes[varid] = rep
                        eq_classes[phivarid] = rep

        rep_to_vvarids: defaultdict[frozenset[int], set[int]] = defaultdict(set)
        for vvarid, rep in eq_classes.items():
            rep_to_vvarids[rep].add(vvarid)

        for varids in rep_to_vvarids.values():
            if any(vvarid in vvar_to_narrowing_size for vvarid in varids):
                narrowing_sizes = {vvar_to_narrowing_size.get(vvarid) for vvarid in varids}
                if None in narrowing_sizes:
                    # this really should not happen, but just in case
                    narrowables = [n for n in narrowables if n[0].atom.varid not in varids]
                    continue
                if len(narrowing_sizes) == 1:
                    continue
                max_narrowing_size = max(narrowing_sizes)
                for vvarid in varids:
                    vvar_to_narrowing_size[vvarid] = max_narrowing_size

        for def_, narrow_info in narrowables:
            if def_.atom.varid in vvar_to_narrowing_size:
                narrow_info.to_size = vvar_to_narrowing_size[def_.atom.varid]

        return narrowables

    def _narrowing_needed(
        self,
        def_: Definition[atoms.VirtualVariable, AILCodeLocation],
        rd: SRDAModel,
        addr_and_idx_to_block: dict[Address, Block],
        effective_sizes: dict[int, int],
        extractor_cache: dict[AILCodeLocation, EffectiveSizeExtractor] | None = None,
    ) -> ExprNarrowingInfo:
        def_size = def_.size
        # find its uses
        # some use locations are phi assignments. we keep tracking the uses of phi variables and update the dictionary
        result = self._get_vvar_use_and_exprs_recursive(def_.atom, rd, addr_and_idx_to_block)
        if result is None:
            return ExprNarrowingInfo(False)
        use_and_exprs, phi_vars = result

        all_used_sizes = set()
        noncall_used_sizes = set()
        used_by: list[tuple[atoms.VirtualVariable, AILCodeLocation]] = []
        used_by_loc = defaultdict(list)
        insert_deps: list[tuple[int, int]] = []

        for atom, loc, expr in use_and_exprs:
            old_block = addr_and_idx_to_block.get((loc.block_addr, loc.block_idx))
            if old_block is None:
                # missing a block for whatever reason
                return ExprNarrowingInfo(False)

            block = self.blocks.get(old_block, old_block)
            assert loc.stmt_idx is not None
            if loc.stmt_idx >= len(block.statements):
                # missing a statement for whatever reason
                return ExprNarrowingInfo(False)
            stmt = block.statements[loc.stmt_idx]

            # special case: if the statement is a SideEffectStatement and expr is None, it means we have not been
            # able to determine if the expression is really used by the call or not. skip it in this case
            if isinstance(stmt, SideEffectStatement) and expr is None:
                all_used_sizes.add(atom.size)
                continue
            if expr is None:
                # the statement might be "return Call(...)"
                # just give up
                return ExprNarrowingInfo(False)
            # special case: if the statement is a phi statement, we ignore it
            if is_phi_assignment(stmt):
                continue
            # special case: if the statement is an assignment to a destination vvar A, and the source is the bitwise-or
            # of two expressions where one of them is the high bits of expr, and expr is a phi var that relies on
            # vvar A, then we skip it.
            if is_expr_used_as_reg_base_value(stmt, expr, rd):
                continue
            insert_dep = self._lsb_insert_base_dependency(stmt, expr, loc, extractor_cache)
            if insert_dep is not None:
                insert_deps.append(insert_dep)
                continue

            expr_size, use_type = self._extract_expression_effective_size(stmt, expr, loc, extractor_cache)
            if expr_size is None:
                if use_type == "insert-base":
                    # don't care
                    continue
                # it's probably used in full width
                return ExprNarrowingInfo(False)

            all_used_sizes.add(expr_size)
            if use_type != "call-arg":
                noncall_used_sizes.add(expr_size)
            used_by_loc[loc].append(atom)

        target_size = None
        if len(all_used_sizes) >= 1 and max(all_used_sizes) < def_size:
            if noncall_used_sizes and max(all_used_sizes) not in noncall_used_sizes:
                # special case: the variable size is greater when used as call arguments; we use the non-call size
                # instead.
                target_size = max(noncall_used_sizes)
            else:
                target_size = max(all_used_sizes)
        else:
            effective_size = effective_sizes.get(def_.atom.varid)
            if effective_size is not None:
                # Check if the definition is an FP->FP widening (Conv(32F->64F)).
                # FP widening is lossless, so the variable can always be
                # narrowed to the source precision regardless of use sizes.
                old_block = addr_and_idx_to_block.get((def_.codeloc.block_addr, def_.codeloc.block_idx))
                if old_block is not None:
                    block = self.blocks.get(old_block, old_block)
                    if def_.codeloc.stmt_idx is not None and def_.codeloc.stmt_idx < len(block.statements):
                        def_stmt = block.statements[def_.codeloc.stmt_idx]
                        if (
                            isinstance(def_stmt, Assignment)
                            and isinstance(def_stmt.src, Convert)
                            and def_stmt.src.from_type == def_stmt.src.to_type == Convert.TYPE_FP
                            and def_stmt.src.from_bits < def_stmt.src.to_bits
                        ):
                            target_size = effective_size

                if target_size is None and (
                    any(used_size <= effective_size for used_size in all_used_sizes)
                    and all(used_size <= effective_size for used_size in noncall_used_sizes)
                ):
                    # special case: sometimes we have an explicit Convert that narrows the value, all other uses
                    # are either in the effective size or narrower, but we pass the full register to a function
                    # call as an argument because we do not know the real type of the argument.
                    target_size = effective_size

        if target_size is not None:
            for loc, atom_list in used_by_loc.items():
                used_by += [(atom, loc) for atom in atom_list]

            return ExprNarrowingInfo(
                True, to_size=target_size, use_exprs=used_by, phi_vars=phi_vars, insert_deps=insert_deps
            )

        return ExprNarrowingInfo(False)

    def _lsb_insert_base_dependency(
        self,
        stmt: Statement,
        expr: Expression | None,
        loc: AILCodeLocation,
        extractor_cache: dict[AILCodeLocation, EffectiveSizeExtractor] | None,
    ) -> tuple[int, int] | None:
        """
        For ``dst = Insert(expr, lsb, value)`` where expr occurs nowhere else in the statement, return
        (dst.varid, value size in bytes): the base contributes no bits to dst once dst is at most that wide.
        """
        if not (
            isinstance(expr, VirtualVariable)
            and isinstance(stmt, Assignment)
            and isinstance(stmt.dst, VirtualVariable)
            and isinstance(stmt.src, Insert)
            and is_lsb_overwrite(stmt.src)
            and isinstance(stmt.src.base, VirtualVariable)
            and stmt.src.base.varid == expr.varid
            and stmt.src.value.bits % self.project.arch.byte_width == 0
        ):
            return None
        walker = extractor_cache.get(loc) if extractor_cache is not None else None
        if walker is None:
            walker = EffectiveSizeExtractor()
            walker.walk_statement(stmt)
            if extractor_cache is not None:
                extractor_cache[loc] = walker
        occurrences = walker.vvar_effective_bits.get(expr.varid, {})
        if set(occurrences) != {stmt.src.base.idx} or expr.varid in walker.vvar_call_arg_effective_bits:
            return None
        return stmt.dst.varid, stmt.src.value.bits // self.project.arch.byte_width

    @staticmethod
    def _exprs_from_used_by_exprs(used_by_exprs) -> set[Expression]:
        use_type, expr_tuple = used_by_exprs
        match use_type:
            case "expr" | "mask" | "convert" | "extract":
                return {expr_tuple[1]} if len(expr_tuple) == 2 else {expr_tuple[0]}
            case "phi-src-expr":
                return {expr_tuple[0]}
            case "binop-convert":
                return {expr_tuple[0], expr_tuple[1]}
            case _:
                return set()

    def _is_expr0_included_in_expr1(self, used_by_exprs0, used_by_exprs1) -> bool:
        # extract expressions
        exprs0 = self._exprs_from_used_by_exprs(used_by_exprs0)
        exprs1 = self._exprs_from_used_by_exprs(used_by_exprs1)

        # test for inclusion
        for expr1 in exprs1:
            walker = HasExprWalker(exprs0)
            walker.walk_expression(expr1)
            if walker.contains_exprs:
                return True
        return False

    def _get_vvar_use_and_exprs_recursive(
        self, initial_atom: atoms.VirtualVariable, rd: SRDAModel, block_dict: dict[tuple[int, int], Block]
    ) -> tuple[list[tuple[atoms.VirtualVariable, AILCodeLocation, Expression]], set[VirtualVariable]] | None:
        result = []
        atom_queue = [initial_atom]
        phi_vars = set()
        seen = set()
        while atom_queue:
            atom = atom_queue.pop(0)
            seen.add(atom)

            expr_and_uses = rd.get_vvar_uses_and_exprs(atom.varid)

            for expr, loc in set(expr_and_uses):
                old_block = block_dict.get((loc.block_addr, loc.block_idx))
                if old_block is None:
                    # missing a block for whatever reason
                    return None

                block = self.blocks.get(old_block, old_block)
                if loc.stmt_idx >= len(block.statements):
                    # missing a statement for whatever reason
                    return None
                stmt = block.statements[loc.stmt_idx]

                if is_phi_assignment(stmt):
                    assert isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)
                    phi_vars.add(stmt.dst)
                    new_atom = atoms.VirtualVariable(
                        stmt.dst.varid, stmt.dst.size, stmt.dst.category, oident=stmt.dst.oident
                    )
                    if new_atom not in seen:
                        atom_queue.append(new_atom)
                        seen.add(new_atom)
                else:
                    result.append((atom, loc, expr))
        return result, phi_vars

    def _extract_expression_effective_size(
        self,
        statement,
        expr,
        loc: AILCodeLocation | None = None,
        extractor_cache: dict[AILCodeLocation, EffectiveSizeExtractor] | None = None,
    ) -> tuple[int | None, str | None]:
        """
        Determine the effective size of an expression when it's used.
        """

        if not isinstance(expr, VirtualVariable):
            return None, None

        walker = None
        if extractor_cache is not None and loc is not None:
            walker = extractor_cache.get(loc)
        if walker is None:
            walker = EffectiveSizeExtractor()
            walker.walk_statement(statement)
            if extractor_cache is not None and loc is not None:
                extractor_cache[loc] = walker

        effective_bits_by_occurrence = walker.vvar_effective_bits.get(expr.varid)
        if effective_bits_by_occurrence:
            highest_bit = max(hi_bits for _, hi_bits in effective_bits_by_occurrence.values())
            return highest_bit // self.project.arch.byte_width, "expr"
        call_arg_bits = walker.vvar_call_arg_effective_bits.get(expr.varid)
        if call_arg_bits is not None:
            return call_arg_bits[1] // self.project.arch.byte_width, "call-arg"
        if expr.varid in walker.vvars_used_as_insert_base:
            return None, "insert-base"

        return None, None

    #
    # Expression folding
    #

    def _fold_exprs(self):
        """
        Fold expressions: Fold assigned expressions that are constant or only used once.
        """

        # propagator
        propagator = self._compute_propagation()
        replacements = self._keep_frame_reads_before_stack_defs(propagator.replacements)

        # take replacements and rebuild the corresponding blocks
        replacements_by_block_addrs_and_idx = defaultdict(dict)
        for codeloc, reps in replacements.items():
            if reps:
                replacements_by_block_addrs_and_idx[(codeloc.block_addr, codeloc.block_idx)][codeloc] = reps

        if not replacements_by_block_addrs_and_idx:
            return False

        return self._replace_exprs_in_blocks(
            replacements_by_block_addrs_and_idx,
            depth_exempt=propagator.model.depth_exempt,
            copied_vvar_ids=propagator.model.copied_vvar_ids,
        )

    def _keep_frame_reads_before_stack_defs(self, replacements):
        """
        Drop the replacements that move a read through a frame address past a definition of a stack variable whose
        slot the read may access.
        Stack SSA does not assign a version to a read through a frame address.
        We only do this for devirtualized VM code, which reads its frame through computed addresses.
        """
        if not self._options.computed_frame_reads:
            return replacements
        blocks = {(node.addr, node.idx): node for node in self.func_graph}
        rd = None
        moves = []
        for useloc, reps in replacements.items():
            for vvar, value in reps.items():
                if not isinstance(vvar, VirtualVariable) or not _has_load(value):
                    continue
                if rd is None:
                    rd = self._compute_reaching_definitions()
                defloc = rd.all_vvar_definitions.get(vvar.varid)
                if defloc is None or defloc.is_extern:
                    continue
                if check_in_between_stmts(self.func_graph, blocks, defloc, useloc, _is_stack_def):
                    moves.append((useloc, vvar, defloc))
        if not moves:
            return replacements

        succs = {
            key: [(succ.addr, succ.idx) for succ in self.func_graph.successors(node)] for key, node in blocks.items()
        }
        locs = {((d.block_addr, d.block_idx), d.stmt_idx) for _, _, d in moves}
        reads_at = frame_reads_at(blocks, succs, locs, regs=self._frame_regs())
        if not reads_at:
            return replacements

        def writes_read(reads, stmt) -> bool:
            if not _is_stack_def(stmt):
                return False
            dst = stmt.dst
            read_all, regions = reads
            return read_all or any(
                off < dst.stack_offset + dst.size and (size is None or dst.stack_offset < off + size)
                for off, size in regions
            )

        out = {useloc: dict(reps) for useloc, reps in replacements.items()}
        for useloc, vvar, defloc in moves:
            reads = reads_at.get(((defloc.block_addr, defloc.block_idx), defloc.stmt_idx))
            if reads is not None and check_in_between_stmts(
                self.func_graph, blocks, defloc, useloc, lambda st, r=reads: writes_read(r, st)
            ):
                del out[useloc][vvar]
        return out

    def _replace_exprs_in_blocks(
        self,
        replacements: dict[tuple[int, int], dict[AILCodeLocation, dict[Expression, Expression]]],
        depth_exempt: set[tuple[AILCodeLocation, int]] | None = None,
        copied_vvar_ids: set[int] | None = None,
    ) -> bool:
        """
        Apply replacements and rebuild the blocks.

        The definition of a vvar stays when the depth limit or the statement size limit rejects the replacement at one
        of its uses. We do not replace such a vvar at any of its uses to avoid computing its value twice.
        We still replace the vvars in `copied_vvar_ids` at their other uses, because their values are cheap to compute.
        """
        blocks_by_addr_and_idx = {(node.addr, node.idx): node for node in self.func_graph.nodes()}
        insn_addrs_using_stack_args = (
            self._stackarg_offset_manager.get_stackarg_insaddrs() if self._stackarg_offset_manager is not None else None
        )

        skipped_vvar_ids: set[int] = set(self._avoid_vvar_ids)
        new_blocks: dict[Block, Block] = {}
        pending = list(replacements)
        while pending:
            rejections: list[tuple[AILCodeLocation, Expression]] = []
            for block_addr, block_idx in pending:
                block = blocks_by_addr_and_idx[(block_addr, block_idx)]
                reps = replacements[(block_addr, block_idx)]

                # only replace loads if there are stack arguments in this block
                replace_loads: bool = insn_addrs_using_stack_args is not None and bool(
                    {stmt.tags.get("ins_addr", None) for stmt in block.statements}.intersection(
                        insn_addrs_using_stack_args
                    )
                )

                if skipped_vvar_ids:
                    reps = {
                        loc: {
                            k: v
                            for k, v in rep_dict.items()
                            if not (isinstance(k, VirtualVariable) and k.varid in skipped_vvar_ids)
                        }
                        for loc, rep_dict in reps.items()
                    }

                r, new_block = BlockSimplifier.replace_and_build(
                    block,
                    reps,
                    self._ail_manager,
                    gp=self._gp,
                    replace_loads=replace_loads,
                    limit_rejections=rejections,
                    depth_exempt=depth_exempt,
                )
                if r:
                    new_blocks[block] = new_block
                else:
                    new_blocks.pop(block, None)

            rejected_vvar_ids = self._vvars_with_other_replacements(rejections, replacements, blocks_by_addr_and_idx)
            rejected_vvar_ids -= skipped_vvar_ids
            if copied_vvar_ids:
                rejected_vvar_ids -= copied_vvar_ids
            if not rejected_vvar_ids:
                break
            skipped_vvar_ids |= rejected_vvar_ids
            pending = [
                key
                for key, reps in replacements.items()
                if any(
                    isinstance(old, VirtualVariable) and old.varid in rejected_vvar_ids
                    for rep_dict in reps.values()
                    for old in rep_dict
                )
            ]

        self.blocks.update(new_blocks)
        if new_blocks:
            # blocks have been rebuilt - expression propagation results are no longer reliable
            self._clear_cache()
        return bool(new_blocks)

    @staticmethod
    def _vvars_with_other_replacements(
        rejections: list[tuple[AILCodeLocation, Expression]],
        replacements: dict[tuple[int, int], dict[AILCodeLocation, dict[Expression, Expression]]],
        blocks: dict[tuple[int, int], Block],
    ) -> set[int]:
        """
        Find the vvars that have a rejected replacement and other replacements.

        :param rejections: The rejected replacements that `BlockSimplifier.replace_and_build` recorded.
        :return: IDs of the vvars. Rejections at phi statements do not count.
        """
        rejected: dict[int, set[tuple[AILCodeLocation, Expression]]] = defaultdict(set)
        for loc, old in rejections:
            if not isinstance(old, VirtualVariable):
                continue
            assert loc.block_addr is not None and loc.stmt_idx is not None
            if is_phi_assignment(blocks[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx]):
                continue
            rejected[old.varid].add((loc, old))
        if not rejected:
            return set()

        vvar_ids: set[int] = set()
        for reps in replacements.values():
            for loc, rep_dict in reps.items():
                for old in rep_dict:
                    if (
                        isinstance(old, VirtualVariable)
                        and old.varid in rejected
                        and (loc, old) not in rejected[old.varid]
                    ):
                        vvar_ids.add(old.varid)
        return vvar_ids

    #
    # Partial constant expression propagation
    #

    def _propagate_partial_constant_exprs(self) -> bool:
        """
        Discover virtual variables whose certain consecutive bits are constant and propagate these bits.
        """

        # vvar_zero_bits[varid] = N  ==>  the high N bits of vvar varid are 0s
        vvar_zero_bits: dict[int, int] = {}

        # go over all vvar definitions and find the ones with partial constants
        for block in self.func_graph:
            for stmt in block.statements:
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and isinstance(stmt.src, Convert)
                    and stmt.src.to_bits > stmt.src.from_bits
                ):
                    # this is a conversion from a wider to a narrower type; the top N bits are 0s
                    vvar_zero_bits[stmt.dst.varid] = stmt.src.to_bits - stmt.src.from_bits

        if not vvar_zero_bits:
            return False

        # now replace the uses of these vvars
        addr_and_idx_to_block: dict[tuple[int, int], Block] = {}
        for block in self.func_graph:
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        rda = self._compute_reaching_definitions()
        vvars_by_use_loc: dict[tuple[int, int | None, int], dict[int, int]] = {}
        for vvarid, zero_high_bits in vvar_zero_bits.items():
            for use_loc in rda.get_vvar_use_locs(vvarid):
                assert use_loc.block_addr is not None
                assert use_loc.stmt_idx is not None
                key = (use_loc.block_addr, use_loc.block_idx, use_loc.stmt_idx)
                vvars_by_use_loc.setdefault(key, {})[vvarid] = zero_high_bits
        changed = False
        for (block_addr, block_idx, stmt_idx), zero_bits in vvars_by_use_loc.items():
            original_block = addr_and_idx_to_block[(block_addr, block_idx)]
            block = self.blocks.get(original_block, original_block)
            stmt = block.statements[stmt_idx]
            new_stmt = PartialConstantExprRewriter(zero_bits).walk_statement(stmt, block)

            if new_stmt is not None and new_stmt is not stmt:
                statements = block.statements[::]
                statements[stmt_idx] = new_stmt
                new_block = block.copy(statements=statements)

                self.blocks[original_block] = new_block
                changed = True

        return changed

    def _propagate_insert_low_bits_reads(self) -> bool:
        """
        Serve truncating reads of Insert definitions directly from the inserted value: with
        ``vvar = Insert(base, 0, value)``, the use ``Convert(vvar.bits->value.bits, vvar)`` equals ``value``.
        vvars are in SSA form here, so the substitution is sound even when vvar has other (full-width) uses that
        keep the Insert definition alive. A value that reads memory only moves to the only use of vvar, and only when
        nothing writes to memory in between.
        """

        # vvar_insert_values[varid] = value  ==>  the low bits of vvar varid always equal value
        vvar_insert_values: dict[int, Expression] = {}

        for block in self.func_graph:
            for stmt in block.statements:
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and isinstance(stmt.src, Insert)
                    and isinstance(stmt.src.offset, Const)
                    and stmt.src.offset.value == 0  # note: assumes little-endian byte order, like elsewhere
                    and stmt.src.value.bits < stmt.dst.bits
                    and self._is_pure_timeless_expr(stmt.src.value, allow_loads=True)
                ):
                    vvar_insert_values[stmt.dst.varid] = stmt.src.value

        if not vvar_insert_values:
            return False

        addr_and_idx_to_block: dict[tuple[int, int], Block] = {}
        for block in self.func_graph:
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        rda = self._compute_reaching_definitions()
        changed = False
        for vvarid, value_expr in vvar_insert_values.items():
            use_locs = rda.get_vvar_use_locs(vvarid)
            if len(use_locs) > 1 and _expr_has_more_nodes_than(value_expr, self._INSERT_READ_MAX_COPY_NODES):
                # we do not duplicate a large value, because chains of partial register writes grow exponentially in
                # devirtualized VM bodies
                continue
            has_load = _has_load(value_expr)
            if has_load and len(use_locs) != 1:
                continue
            rewriter = InsertLowBitsReadRewriter(vvarid, value_expr)
            if not isinstance(value_expr, (VirtualVariable, Const)):
                # an Extract read only gets a computed value when it is the only read of the vvar
                for use_loc in use_locs:
                    original_block = addr_and_idx_to_block[(use_loc.block_addr, use_loc.block_idx)]
                    block = self.blocks.get(original_block, original_block)
                    rewriter.walk_statement(block.statements[use_loc.stmt_idx], block)
                rewriter = InsertLowBitsReadRewriter(vvarid, value_expr, serve_extract=rewriter.extract_reads <= 1)
            for use_loc in use_locs:
                assert use_loc.block_addr is not None
                original_block = addr_and_idx_to_block[(use_loc.block_addr, use_loc.block_idx)]
                block = self.blocks.get(original_block, original_block)
                stmt = block.statements[use_loc.stmt_idx]
                new_stmt = rewriter.walk_statement(stmt, block)

                if new_stmt is not None and new_stmt is not stmt:
                    if has_load and not self._loads_read_the_same_at(
                        vvarid, value_expr, use_loc, addr_and_idx_to_block
                    ):
                        continue
                    statements = block.statements[::]
                    statements[use_loc.stmt_idx] = new_stmt
                    new_block = block.copy(statements=statements)

                    self.blocks[original_block] = new_block
                    changed = True

        return changed

    def _loads_read_the_same_at(
        self, vvarid: int, value: Expression, use_loc: AILCodeLocation, blocks: dict[tuple[int, int], Block]
    ) -> bool:
        """
        Check if the loads of `value`, which defines a vvar, read the same bytes at a use of the vvar.
        """
        rda = self._compute_reaching_definitions()
        vvar, def_loc = rda.get_vvar(vvarid), rda.get_vvar_def_loc(vvarid)
        if (
            vvar is None
            or def_loc is None
            or check_in_between_stmts(self.func_graph, blocks, def_loc, use_loc, _may_write_memory)
        ):
            return False
        return bool(self._keep_frame_reads_before_stack_defs({use_loc: {vvar: value}})[use_loc])

    def _merge_inserts(self, inner: Insert, outer: Insert) -> Expression | None:
        """
        Merge `Insert(Insert(base, o1, x), o2, y)` into one expression when `y` covers `x`, or when `x` and `y`
        together cover every byte. In the second case the result is a Concat without `base`.
        """
        if not (isinstance(inner.offset, Const) and isinstance(outer.offset, Const)) or inner.endness != outer.endness:
            return None
        if inner.bits != outer.bits or inner.endness != "Iend_LE" or outer.bits > 64:
            # we only handle scalars, and an aggregate like a spilled Go string header keeps its partial writes
            return None
        o1, n1 = inner.offset.value, inner.value.bits // 8
        o2, n2 = outer.offset.value, outer.value.bits // 8
        width = outer.bits // 8
        tags = outer.tags
        if o2 <= o1 and o1 + n1 <= o2 + n2:
            return Insert(self._ail_manager.next_atom(), inner.base, outer.offset, outer.value, outer.endness, **tags)
        if n1 + n2 != width or {o1, o2} != {0, n1 if o1 == 0 else n2}:
            return None
        lo, hi = (inner.value, outer.value) if o1 == 0 else (outer.value, inner.value)
        if (
            isinstance(lo, Extract)
            and isinstance(hi, Extract)
            and isinstance(lo.base, VirtualVariable)
            and isinstance(hi.base, VirtualVariable)
            and lo.base.varid == hi.base.varid
            and lo.base.bits == outer.bits
            and isinstance(lo.offset, Const)
            and isinstance(hi.offset, Const)
            and lo.offset.value == 0
            and hi.offset.value == lo.bits // 8
            and lo.endness == hi.endness == outer.endness
        ):
            # the two values are the two halves of one variable
            return lo.base
        return BinaryOp(self._ail_manager.next_atom(), BinaryOpKind.Concat, [hi, lo], False, bits=outer.bits, **tags)

    def _fold_single_use_insert_bases(self) -> bool:
        """
        Fold the inner insert into `b` for `a = Insert(base, o1, x)` followed by `b = Insert(a, o2, y)`, when `b` is
        the only use of `a` and `_merge_inserts` can merge the two inserts.
        We also handle the nested form `b = Insert(Insert(base, o1, x), o2, y)`.
        Partial writes into an overlapping stack slot create these pairs.
        """
        insert_stmts: list[tuple[Block, int, Insert]] = []
        movable: dict[int, Insert] = {}
        for block in self.func_graph:
            for idx, stmt in enumerate(block.statements):
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and isinstance(stmt.src, Insert)
                ):
                    insert_stmts.append((block, idx, stmt.src))
                    if self._is_pure_timeless_expr(stmt.src.base) and self._is_pure_timeless_expr(
                        stmt.src.value, allow_loads=True
                    ):
                        movable[stmt.dst.varid] = stmt.src
        if not insert_stmts:
            return False

        rda = None
        changed = False
        folded: set[int] = set()
        for block, idx, outer in insert_stmts:
            base = outer.base
            if isinstance(base, Insert):
                merged = self._merge_inserts(base, outer)
            elif isinstance(base, VirtualVariable) and base.varid in movable and base.varid not in folded:
                if rda is None:
                    rda = self._compute_reaching_definitions()
                if len(rda.all_vvar_uses[base.varid]) != 1:
                    continue
                inner = movable[base.varid]
                merged = self._merge_inserts(inner, outer)
                if merged is not None and not isinstance(merged, Insert) and _has_load(inner.value):
                    # We do not move a load, but we drop a loaded value that `y` overwrites
                    continue
                if merged is not None:
                    folded.add(base.varid)
            else:
                continue
            if merged is None:
                continue
            cur = self.blocks.get(block, block)
            stmt = cur.statements[idx]
            if not (isinstance(stmt, Assignment) and isinstance(stmt.src, Insert)):
                continue
            statements = cur.statements[::]
            statements[idx] = Assignment(stmt.idx, stmt.dst, merged, **stmt.tags)
            self.blocks[block] = cur.copy(statements=statements)
            changed = True
        return changed

    def _propagate_compare_masks_into_conditions(self) -> bool:
        """
        A compare mask ``vvar = ITE(cond, C0, C1)`` (e.g., a lowered SSE compare) that has other uses is not folded by
        the propagator. Its uses in branch conditions are better served by cond itself, so substitute the definition
        there; mask comparisons then simplify to cond.
        """

        vvar_values: dict[int, Expression] = {}
        for block in self.func_graph:
            for stmt in block.statements:
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and isinstance(stmt.src, ITE)
                    and isinstance(stmt.src.iftrue, Const)
                    and isinstance(stmt.src.iffalse, Const)
                    and self._is_pure_timeless_expr(stmt.src.cond)
                ):
                    vvar_values[stmt.dst.varid] = stmt.src

        if not vvar_values:
            return False

        rewriter = VVarToCondJumpRewriter(vvar_values)
        changed = False
        for original_block in self.func_graph:
            block = self.blocks.get(original_block, original_block)
            if not block.statements or not isinstance(block.statements[-1], ConditionalJump):
                continue
            new_stmt = rewriter.walk_statement(block.statements[-1], block)
            if new_stmt is not None and new_stmt is not block.statements[-1]:
                statements = block.statements[::]
                statements[-1] = new_stmt
                self.blocks[original_block] = block.copy(statements=statements)
                changed = True

        return changed

    def _propagate_flag_bits_into_conditions(self) -> bool:
        """
        The propagator does not fold a materialized flags value `vvar = t0 | t1 | ...` that has other uses.
        Examples are the pushfq of a VM and a lowered rflags ccall.
        For a branch that tests some bits of the flags value, we substitute the terms that may set these bits.
        `(... | (x == 5) * 64 | ...) & 64` then simplifies to `x == 5`.
        We handle a complemented flags value `vvar = ~(t0 | t1 | ...)` in the same way.
        """

        vvar_terms: dict[int, tuple[bool, list[tuple[Expression, int]]]] = {}
        for block in self.func_graph:
            for stmt in block.statements:
                if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)):
                    continue
                src = stmt.src
                negated = (
                    isinstance(src, UnaryOp) and src.op == UnaryOpKind.BitwiseNeg and src.operand.bits == src.bits
                )
                if negated:
                    src = src.operand
                if (
                    isinstance(src, BinaryOp)
                    and src.op == BinaryOpKind.Or
                    and src.bits == stmt.dst.bits
                    and self._is_pure_timeless_expr(src)
                ):
                    vvar_terms[stmt.dst.varid] = negated, [(term, _possible_bits(term)) for term in _or_terms(src)]

        if not vvar_terms:
            return False

        regs = self._frame_regs()
        graph_defs = GraphVVarDefs(self.func_graph)

        def stack_read_clobbered(vvar: VirtualVariable, flags_varid: int, block: Block, stmt_idx: int) -> bool:
            start = graph_defs.def_location(flags_varid)
            if regs is None or start is None:
                return True
            return graph_defs.stack_read_clobbered(vvar, block, stmt_idx, regs, start=start)

        rewriter = FlagBitsToCondJumpRewriter(vvar_terms, self._ail_manager, stack_read_clobbered)
        changed = False
        for original_block in self.func_graph:
            block = self.blocks.get(original_block, original_block)
            if not block.statements or not isinstance(block.statements[-1], ConditionalJump):
                continue
            new_stmt = rewriter.walk_statement(block.statements[-1], block, len(block.statements) - 1)
            if new_stmt is not None and new_stmt is not block.statements[-1]:
                statements = block.statements[::]
                statements[-1] = new_stmt
                self.blocks[original_block] = block.copy(statements=statements)
                changed = True

        return changed

    @staticmethod
    def _is_pure_timeless_expr(expr: Expression, allow_loads: bool = False) -> bool:
        """
        Check if an expression can be safely re-evaluated at a later program point: no side effects and no
        dependencies on mutable state (memory).

        :param allow_loads: Accept loads. The caller checks that nothing writes to memory in between.
        """
        if isinstance(expr, (VirtualVariable, Const)):
            return True
        if isinstance(expr, Convert):
            return AILSimplifier._is_pure_timeless_expr(expr.operand, allow_loads)
        if isinstance(expr, Extract):
            return AILSimplifier._is_pure_timeless_expr(expr.base, allow_loads) and isinstance(expr.offset, Const)
        if isinstance(expr, UnaryOp):
            return AILSimplifier._is_pure_timeless_expr(expr.operand, allow_loads)
        if isinstance(expr, BinaryOp):
            return all(AILSimplifier._is_pure_timeless_expr(op, allow_loads) for op in expr.operands)
        if isinstance(expr, Load):
            return allow_loads and AILSimplifier._is_pure_timeless_expr(expr.addr, allow_loads)
        return False

    #
    # Rewriting constant expressions with phi variables
    #

    def _rewrite_phi_const_exprs(self) -> bool:
        """
        Rewrite phi variables that are definitely constant expressions to constants.
        """

        # gather constant assignments

        vvar_values: dict[int, tuple[int, int]] = {}
        has_phi = False
        for block in self.func_graph:
            for stmt in block.statements:
                if not has_phi and is_phi_assignment(stmt):
                    has_phi = True
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and stmt.dst.was_reg  # values of stack variables might be updated in callees or via pointers
                    and isinstance(stmt.src, Const)
                    and isinstance(stmt.src.value, int)
                ):
                    vvar_values[stmt.dst.varid] = stmt.src.value, stmt.src.bits

        if not has_phi or not vvar_values:
            # nothing to rewrite; do not pay for a reaching-definitions model
            return False

        srda = self._compute_reaching_definitions()
        # compute vvar reachability for phi variables
        # ensure that each phi variable is fully defined, i.e., all its source variables are defined
        g = networkx.Graph()
        phi_sources = srda.get_all_phi_sources(with_unknown=True)
        for phi_vvar_id, vvar_ids in phi_sources.items():
            for vvar_id in vvar_ids:
                # we cannot store None to networkx graph, so we use -1 to represent unknown source vvars
                g.add_edge(phi_vvar_id, vvar_id if vvar_id is not None else -1)

        to_replace = {}
        for cc in networkx.algorithms.connected_components(g):
            if -1 in cc:
                continue
            normal_vvar_ids = {vvar_id for vvar_id in cc if vvar_id not in phi_sources}
            # ensure there is at least one phi variable and all remaining vvars are constant non-phi variables
            if len(normal_vvar_ids) < len(cc) and len(normal_vvar_ids.intersection(vvar_values)) == len(
                normal_vvar_ids
            ):
                all_values = {vvar_values[vvar_id] for vvar_id in normal_vvar_ids}
                if len(all_values) == 1:
                    # found it!
                    value, bits = next(iter(all_values))
                    for var_id in cc:
                        to_replace[var_id] = value, bits

        # build the replacement dictionary
        blocks_dict = {(node.addr, node.idx): node for node in self.func_graph.nodes()}
        replacements: dict[tuple[int, int], dict[AILCodeLocation, dict[Expression, Expression]]] = defaultdict(dict)
        for vvar_id, (value, bits) in to_replace.items():
            for expr, use_loc in srda.get_vvar_uses_and_exprs(vvar_id):
                if expr is None:
                    continue
                assert use_loc.block_addr is not None
                key = use_loc.block_addr, use_loc.block_idx
                stmt = blocks_dict[key].statements[use_loc.stmt_idx]
                if is_phi_assignment(stmt):
                    continue
                if use_loc not in replacements[key]:
                    replacements[key][use_loc] = {}
                replacements[key][use_loc][expr] = Const(self._ail_manager.next_atom(), value, bits, **expr.tags)

        return self._replace_exprs_in_blocks(replacements) if replacements else False

    #
    # Unifying local variables
    #

    @timethis
    def _unify_local_variables(self) -> bool:
        """
        Find variables that are definitely equivalent and then eliminate unnecessary copies.
        """

        simplified = False

        equivalence = self._compute_equivalence()
        if not equivalence:
            return simplified

        addr_and_idx_to_block: dict[tuple[int, int], Block] = {}
        for block in self.func_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        equivalences: dict[Any, set[Equivalence]] = defaultdict(set)
        atom_by_loc = set()
        for eq in equivalence:
            equivalences[eq.atom1].add(eq)
            atom_by_loc.add((eq.codeloc, eq.atom1))

        # sort keys to ensure a reproducible result
        sorted_loc_and_atoms = sorted(atom_by_loc, key=lambda x: x[0])

        # keep track of code locations where the statements have been updated; we can then skip Equivalences that are
        # out-of-date
        updated_locs: set[AILCodeLocation] = set()

        # built on-demand
        stack_defs_by_offset: dict[int, list[Definition[atoms.VirtualVariable, AILCodeLocation]]] | None = None
        referenced_stack_vvars: _ReferencedStackVVars | None = None
        slot_versions: StackSlotVersions | None = None
        idoms: dict[tuple[int, int], tuple[int, int]] | None = None

        for _, atom in sorted_loc_and_atoms:
            eqs = equivalences[atom]
            filtered_eqs: list[tuple[Equivalence, VirtualVariable, bool]] = []
            for eq in eqs:
                if eq.codeloc in updated_locs:
                    continue

                # Acceptable equivalence classes:
                #
                # stack variable == register
                # register variable == register
                # stack variable == Conv(register, M->N)
                # global variable == register
                #
                # Equivalence is generally created at assignment sites. Therefore, eq.atom0 is the definition and
                # eq.atom1 is the use.
                if (isinstance(eq.atom0, VirtualVariable) and eq.atom0.was_stack) or (
                    isinstance(eq.atom0, SimMemoryVariable)
                    and not isinstance(eq.atom0, SimStackVariable)
                    and isinstance(eq.atom0.addr, int)
                ):
                    if isinstance(eq.atom1, VirtualVariable) and eq.atom1.was_reg:
                        # stack_var == register or global_var == register
                        filtered_eqs.append((eq, eq.atom1, False))
                    elif (
                        isinstance(eq.atom0, VirtualVariable)
                        and eq.atom0.was_stack
                        and isinstance(eq.atom1, VirtualVariable)
                        and eq.atom1.was_parameter
                    ):
                        # stack_var == parameter
                        filtered_eqs.append((eq, eq.atom0, True))
                    elif (
                        isinstance(eq.atom1, Convert)
                        and isinstance(eq.atom1.operand, VirtualVariable)
                        and (eq.atom1.operand.was_reg or eq.atom1.operand.was_parameter)
                    ):
                        # stack_var == Conv(register, M->N)
                        filtered_eqs.append((eq, eq.atom1.operand, False))
                    else:
                        continue

                elif isinstance(eq.atom0, VirtualVariable) and eq.atom0.was_reg:
                    if isinstance(eq.atom1, VirtualVariable):
                        if eq.atom1.was_reg or eq.atom1.was_parameter:
                            # register == register
                            if self.project.arch.is_artificial_register(eq.atom0.reg_offset, eq.atom0.size):
                                filtered_eqs.append((eq, eq.atom0, True))
                            else:
                                filtered_eqs.append((eq, eq.atom1, False))
                        elif eq.atom1.was_stack:
                            # register == stack (but we try to replace the register vvar with the stack vvar)
                            filtered_eqs.append((eq, eq.atom0, True))
                        else:
                            continue
                    else:
                        continue

                else:
                    continue

            if len(filtered_eqs) != 1:
                continue

            eq, to_replace, to_replace_is_def = filtered_eqs[0]

            # find the definition of this virtual register
            rd = self._compute_reaching_definitions()
            the_def = None
            if to_replace_is_def:
                the_def = rd.get_definition_by_varid(to_replace.varid)
                if the_def is None:
                    continue
            else:
                # find uses
                defs = rd.get_uses_by_location(eq.codeloc)
                if len(defs) != 1:
                    # there are multiple defs for this register - we do not support replacing all of them
                    continue
                for def_ in defs:
                    if (
                        isinstance(def_.atom, atoms.VirtualVariable)
                        and def_.atom.category == to_replace.category
                        and def_.atom.oident == to_replace.oident
                    ):
                        # found it!
                        the_def = def_
                        break
            if the_def is None:
                continue

            def_eq_rel: DefEqRelation = DefEqRelation.UNKNOWN
            if the_def.codeloc.is_extern or (isinstance(eq.atom1, VirtualVariable) and eq.atom1.was_parameter):
                # this is a function argument. we enter a slightly different logic and try to eliminate copies of this
                # argument if
                # (a) the on-stack or in-register copy of it has never been modified in this function
                # (b) the function argument register has never been updated.
                #     TODO: we may loosen requirement (b) once we have real register versioning in AIL.
                defs = rd.get_defs_by_location(eq.codeloc)
                all_uses_with_def = None
                replace_with = None
                remove_initial_assignment = None
                def_eq_rel = DefEqRelation.DEF_IS_FUNCARG

                if len(defs) == 1:
                    arg_copy_def = next(iter(defs))
                    if (isinstance(arg_copy_def.atom, atoms.VirtualVariable) and arg_copy_def.atom.was_stack) or (
                        isinstance(arg_copy_def.atom, atoms.VirtualVariable) and arg_copy_def.atom.was_reg
                    ):
                        # found the copied definition (either a stack variable or a register variable)

                        # Make sure there is no other write to this stack location if the copy is a stack variable
                        if isinstance(arg_copy_def.atom, atoms.VirtualVariable) and arg_copy_def.atom.was_stack:
                            if stack_defs_by_offset is None:
                                stack_defs_by_offset = defaultdict(list)
                                for def_ in rd.all_definitions:
                                    if def_.atom.was_stack:
                                        stack_defs_by_offset[def_.atom.stack_offset].append(def_)
                            if any(
                                def_ != arg_copy_def
                                for def_ in stack_defs_by_offset.get(arg_copy_def.atom.stack_offset, ())
                            ):
                                continue

                        # Make sure the register is never updated across this function. Only the definition of
                        # the_def's own vvar id can have an equal atom (atom equality is (varid, size)), and SSA gives
                        # that id exactly one definition, so this is a single lookup rather than a full scan.
                        other_def = rd.get_definition_by_varid(the_def.atom.varid)
                        if (
                            other_def is not None
                            and other_def != the_def
                            and other_def.atom == the_def.atom
                            and other_def.atom.was_reg
                            and rd.get_vvar_uses(other_def.atom)
                        ):
                            continue

                        # find all its uses
                        all_arg_copy_var_uses = rd.get_vvar_uses_with_expr(arg_copy_def.atom)
                        all_uses_with_def = set()

                        if (
                            isinstance(eq.atom1, Convert)
                            and not _is_int_convert(eq.atom1)
                            and len(all_arg_copy_var_uses) != 1
                        ):
                            # an FP conversion of the argument (fistp to a slot) is a computation: fold it into a
                            # single use, do not duplicate it
                            continue

                        should_abort = False
                        for use in all_arg_copy_var_uses:
                            used_expr = use[0]
                            if used_expr is not None and used_expr.size != arg_copy_def.size:
                                should_abort = True
                                break
                            all_uses_with_def.add((arg_copy_def, use))
                        if should_abort:
                            continue

                        replace_with = eq.atom1
                        remove_initial_assignment = True

                if all_uses_with_def is None:
                    continue

            else:
                if isinstance(eq.atom1, Convert) and not _is_int_convert(eq.atom1):
                    # the register's uses would be rewritten to an integer resize of the slot, which only holds for an
                    # integer width change, not for a value conversion
                    continue
                if (
                    eq.codeloc.block_addr == the_def.codeloc.block_addr
                    and eq.codeloc.block_idx == the_def.codeloc.block_idx
                ):
                    # the definition and the eq location are within the same block, and the definition is before
                    # the eq location.
                    if eq.codeloc.stmt_idx < the_def.codeloc.stmt_idx:
                        continue
                    def_eq_rel = DefEqRelation.DEF_EQ_SAME_BLOCK
                else:
                    # the definition is in the predecessor block of the eq
                    eq_block = addr_and_idx_to_block[(eq.codeloc.block_addr, eq.codeloc.block_idx)]
                    eq_block_preds = set(self.func_graph.predecessors(eq_block))
                    if not any(
                        pred.addr == the_def.codeloc.block_addr and pred.idx == the_def.codeloc.block_idx
                        for pred in eq_block_preds
                    ):
                        continue
                    def_eq_rel = DefEqRelation.DEF_IN_EQ_PRED_BLOCK

                if isinstance(eq.atom0, VirtualVariable) and eq.atom0.was_stack:
                    # create the replacement expression
                    if isinstance(eq.atom1, VirtualVariable) and eq.atom1.was_parameter:
                        # replacing atom0
                        new_idx = self._ail_manager.next_atom()
                        replace_with = VirtualVariable(
                            new_idx,
                            eq.atom1.varid,
                            eq.atom1.bits,
                            category=eq.atom1.category,
                            oident=eq.atom1.oident,
                            reg_vvars=eq.atom1.reg_vvars,
                            **eq.atom1.tags,
                        )
                    else:
                        # replacing atom1
                        new_idx = self._ail_manager.next_atom()
                        replace_with = VirtualVariable(
                            new_idx,
                            eq.atom0.varid,
                            eq.atom0.bits,
                            category=eq.atom0.category,
                            oident=eq.atom0.oident,
                            reg_vvars=eq.atom0.reg_vvars,
                            **eq.atom0.tags,
                        )
                elif isinstance(eq.atom0, SimMemoryVariable) and isinstance(eq.atom0.addr, int):
                    # create the memory loading expression
                    new_idx = self._ail_manager.next_atom()
                    replace_with = Load(
                        new_idx,
                        Const(
                            self._ail_manager.next_atom(),
                            eq.atom0.addr,
                            self.project.arch.bits,
                        ),
                        eq.atom0.size,
                        endness=self.project.arch.memory_endness,
                        **eq.atom1.tags,
                    )
                elif isinstance(eq.atom0, VirtualVariable) and eq.atom0.was_reg:
                    if isinstance(eq.atom1, VirtualVariable):
                        if eq.atom1.was_reg:
                            if self.project.arch.is_artificial_register(eq.atom0.reg_offset, eq.atom0.size):
                                replace_with = eq.atom1
                            else:
                                replace_with = eq.atom0
                        elif eq.atom1.was_stack:
                            replace_with = eq.atom1
                        else:
                            raise AngrRuntimeError(f"Unsupported atom1 vvar type {eq.atom1.category}.")
                    else:
                        raise AngrRuntimeError(f"Unsupported atom1 type {type(eq.atom1)}.")
                else:
                    raise AngrRuntimeError(f"Unsupported atom0 type {type(eq.atom0)}.")

                to_replace_def = the_def

                # check: the definition of expression being replaced should not be a phi variable
                if isinstance(to_replace_def.atom, atoms.VirtualVariable) and rd.is_phi_vvar_id(
                    to_replace_def.atom.varid
                ):
                    continue

                # find all uses of this definition
                # we make a copy of the set since we may touch the set (uses) when replacing expressions
                all_uses = rd.get_vvar_uses_with_expr(to_replace_def.atom)
                # make sure none of these uses are phi nodes (depends on more than one def)
                all_uses_with_unique_def = set()
                for expr_and_use in all_uses:
                    used_expr, use_loc = expr_and_use
                    defs_and_exprs = rd.get_uses_by_location(use_loc, exprs=True)
                    filtered_defs = {
                        def_
                        for def_, expr_ in defs_and_exprs
                        if expr_ is not None and used_expr is not None and expr_.varid == used_expr.varid
                    }
                    if len(filtered_defs) == 1:
                        all_uses_with_unique_def.add(expr_and_use)
                    else:
                        # optimization: break early
                        break

                if len(all_uses) != len(all_uses_with_unique_def):
                    # only when all uses are determined by the same definition will we continue with the simplification
                    continue

                # one more check: there can be at most one assignment in all these use locations if the expression is
                # not going to be replaced with a parameter. the assignment can be an Assignment statement, but may also
                # be a Store if it's a global variable (via Load) that we are replacing with

                if not (isinstance(replace_with, VirtualVariable) and replace_with.was_parameter):
                    assignment_ctr = 0
                    all_use_locs = {use_loc for _, use_loc in all_uses}
                    for use_loc in all_use_locs:
                        if use_loc == eq.codeloc:
                            continue
                        assert use_loc.block_addr is not None
                        assert use_loc.stmt_idx is not None
                        block = addr_and_idx_to_block[(use_loc.block_addr, use_loc.block_idx)]
                        stmt = block.statements[use_loc.stmt_idx]
                        if isinstance(stmt, Assignment) or (isinstance(replace_with, Load) and isinstance(stmt, Store)):
                            assignment_ctr += 1
                    if assignment_ctr > 1:
                        continue

                all_uses_with_def = {(to_replace_def, expr_and_use) for expr_and_use in all_uses}

                remove_initial_assignment = False  # expression folding will take care of it

            assert replace_with is not None

            to_replace_used_in_refs = False
            if isinstance(to_replace, VirtualVariable) and to_replace.was_stack:
                # if the variable being replaced has ever been accessed as a reference, we cannot replace it safely
                for _, (_, use_loc) in all_uses_with_def:
                    assert use_loc.block_addr is not None and use_loc.stmt_idx is not None
                    block = addr_and_idx_to_block[(use_loc.block_addr, use_loc.block_idx)]
                    stmt = block.statements[use_loc.stmt_idx]
                    if self._statement_uses_ref_vvar(stmt, to_replace.varid):
                        to_replace_used_in_refs = True
                        break
            if (
                def_eq_rel == DefEqRelation.DEF_IS_FUNCARG
                and self._keep_referenced_arg_copies
                and not (isinstance(replace_with, VirtualVariable) and replace_with.was_parameter)
            ):
                # A register does not have an address, so we keep a stack copy of an entry register when the address
                # of the copy is taken
                for use_def, (_, use_loc) in all_uses_with_def:
                    assert use_loc.block_addr is not None and use_loc.stmt_idx is not None
                    block = addr_and_idx_to_block[(use_loc.block_addr, use_loc.block_idx)]
                    if self._statement_uses_ref_vvar(block.statements[use_loc.stmt_idx], use_def.atom.varid):
                        to_replace_used_in_refs = True
                        break
            if to_replace_used_in_refs:
                continue

            if any(isinstance(expr_and_use[0], VirtualVariable) for _, expr_and_use in all_uses_with_def):
                # if any of the uses are phi assignments, we skip
                used_in_phi_assignment = False
                for _, expr_and_use in all_uses_with_def:
                    u = expr_and_use[1]
                    assert u.block_addr is not None
                    assert u.stmt_idx is not None
                    block = addr_and_idx_to_block[(u.block_addr, u.block_idx)]
                    stmt = block.statements[u.stmt_idx]
                    if is_phi_assignment(stmt):
                        used_in_phi_assignment = True
                        break
                if used_in_phi_assignment:
                    continue

            # ensure the uses we consider are all after the eq location
            filtered_all_uses_with_def = []
            for def_, expr_and_use in all_uses_with_def:
                u = expr_and_use[1]
                if (
                    u.block_addr == eq.codeloc.block_addr
                    and u.block_idx == eq.codeloc.block_idx
                    and u.stmt_idx < eq.codeloc.stmt_idx
                ):
                    # this use happens before the assignment - ignore it
                    continue
                if def_eq_rel == DefEqRelation.DEF_IN_EQ_PRED_BLOCK:
                    # the definition is in a predecessor block of the eq location, so the eq location must dominate
                    # every use; a use in a sibling block of the eq block would read an unassigned variable
                    use_key = u.block_addr, u.block_idx
                    eq_key = eq.codeloc.block_addr, eq.codeloc.block_idx
                    if use_key != eq_key:
                        if idoms is None:
                            idoms = self._block_idoms(addr_and_idx_to_block)
                        if not dominates(idoms, eq_key, use_key):
                            continue
                filtered_all_uses_with_def.append((def_, expr_and_use))
            all_uses_with_def = filtered_all_uses_with_def

            if not all_uses_with_def:
                # definitions without uses may simply be our data-flow analysis being incorrect. do not remove them.
                continue

            if (
                isinstance(replace_with, VirtualVariable)
                and isinstance(eq.atom0, VirtualVariable)
                and replace_with.varid == eq.atom0.varid
                and self._copy_propagated_after(eq, rd, all_uses_with_def, addr_and_idx_to_block)
            ):
                # expression folding would propagate the unused copy back into every use, so we skip
                continue

            # TODO: We can only replace all these uses with the stack variable if the stack variable isn't
            # TODO: re-assigned of a new value. Perform this check.

            # replace all uses
            all_uses_replaced = True
            for def_, expr_and_use in all_uses_with_def:
                used_expr, u = expr_and_use

                use_expr_defns = []
                for d in rd.get_uses_by_location(u):
                    if (
                        isinstance(d.atom, atoms.VirtualVariable)
                        and d.atom.was_reg
                        and isinstance(def_.atom, atoms.VirtualVariable)
                        and def_.atom.was_reg
                        and d.atom.reg_offset == def_.atom.reg_offset
                    ) or d.atom == def_.atom:
                        use_expr_defns.append(d)
                # you can never replace a use with dependencies from outside the checked defn
                if len(use_expr_defns) != 1 or next(iter(use_expr_defns)) != def_:
                    if not use_expr_defns:
                        _l.warning("There was no use_expr_defns for %s, this is likely a bug", u)
                    # TODO: can you have multiple definitions which can all be eliminated?
                    all_uses_replaced = False
                    continue

                if u == eq.codeloc:
                    # skip the very initial assignment location
                    continue
                old_block = addr_and_idx_to_block.get((u.block_addr, u.block_idx))
                if old_block is None:
                    continue
                if used_expr is None:
                    all_uses_replaced = False
                    continue

                if isinstance(replace_with, VirtualVariable) and replace_with.was_stack:
                    if referenced_stack_vvars is None:
                        referenced_stack_vvars = self._referenced_stack_vvars()
                    if referenced_stack_vvars.referenced(replace_with) and has_call_in_between_stmts(
                        self.func_graph, addr_and_idx_to_block, eq.codeloc, u
                    ):
                        # The address of the slot is taken and a call in between may write to the slot. SSA does not
                        # give the slot a new version at the call.
                        all_uses_replaced = False
                        continue
                    if slot_versions is None:
                        slot_versions = StackSlotVersions(
                            {d.atom.varid: (d.atom, d.codeloc) for d in rd.all_definitions},
                            self.func_graph,
                            addr_and_idx_to_block,
                        )
                    stale = slot_versions.redefined_between(replace_with, u)
                else:
                    stale = False
                if stale:
                    # Another version of the slot is live at the use. The other version comes from a store or from a
                    # call that writes through the escaped address of the slot.
                    all_uses_replaced = False
                    continue

                # if there is an updated block, use it
                the_block = self.blocks.get(old_block, old_block)
                stmt: Statement = the_block.statements[u.stmt_idx]

                replace_with_copy = replace_with.copy()
                if used_expr.size != replace_with_copy.size and not (
                    # an x87 register (modelled as F64 by VEX) loaded from an 80-bit long double holds the same value;
                    # an integer Convert here would turn the copy into a bogus FP->int conversion
                    replace_with_copy.bits == 80 and used_expr.bits == 64
                ):
                    new_idx = self._ail_manager.next_atom()
                    replace_with_copy = Convert(
                        new_idx,
                        replace_with_copy.bits,
                        used_expr.bits,
                        False,
                        replace_with_copy,
                    )

                r, new_block = self._replace_expr_and_update_block(
                    the_block, u.stmt_idx, stmt, used_expr, replace_with_copy
                )
                if r:
                    assert new_block is not None
                    self.blocks[old_block] = new_block
                    updated_locs.add(u)
                else:
                    # failed to replace a use - we need to keep the initial assignment!
                    all_uses_replaced = False
                simplified |= r

            if all_uses_replaced and remove_initial_assignment:
                # the initial statement can be removed
                self._assignments_to_remove.add(eq.codeloc)

        if simplified:
            self._clear_cache()
        return simplified

    def _copy_propagated_after(self, eq: Equivalence, rd, uses_with_def, addr_and_idx_to_block) -> bool:
        """
        Check whether expression folding would undo moving the uses in `uses_with_def` onto the unused copy at
        `eq.codeloc`, which is `eq.atom0 = eq.atom1`.
        Expression folding propagates an unused copy back into all of these uses.
        A copy that already has uses is not restored, because expression folding would rewrite those uses too.
        """
        loc = eq.codeloc
        assert loc.block_addr is not None and loc.stmt_idx is not None
        # `rd` describes the blocks of the graph
        blocks = addr_and_idx_to_block
        stmt = blocks[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx]
        copy = eq.atom0
        if not (
            isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid == copy.varid
        ):
            return False
        if rd.all_vvar_uses.get(copy.varid):
            return False
        uses = [expr_and_use for _, expr_and_use in uses_with_def if expr_and_use[1] != loc]
        deflocs = {}
        if isinstance(stmt.src, VirtualVariable):
            src_loc = rd.all_vvar_definitions.get(stmt.src.varid)
            if src_loc is not None:
                deflocs[stmt.src.varid] = (stmt.src, src_loc)
        return SPropagator.copy_propagated(
            stmt.dst,
            stmt,
            loc,
            uses,
            blocks,
            self.func_graph,
            deflocs,
            self._stackarg_offset_manager.get_stackarg_offsets() if self._stackarg_offset_manager is not None else None,
            self._options.propagate_stack_addresses,
        )

    def _block_idoms(
        self, addr_and_idx_to_block: dict[tuple[int, int], Block]
    ) -> dict[tuple[int, int], tuple[int, int]]:
        """
        Immediate dominators of the function graph, keyed by (block address, block index).
        """
        entry = addr_and_idx_to_block.get((self.func.addr, 0))
        if entry is None or entry not in self.func_graph:
            return {}
        idoms = immediate_dominators(self.func_graph, entry)
        return {(n.addr, n.idx): (d.addr, d.idx) for n, d in idoms.items()}

    def _referenced_stack_vvars(self) -> _ReferencedStackVVars:
        """Return the stack vvars and the stack slots whose addresses are taken somewhere in the function."""
        collector = _ReferencedStackVVars()
        for block in self.func_graph:
            collector.walk(block)
        return collector

    #
    # Folding call expressions
    #

    @staticmethod
    def _is_expr_using_temporaries(expr: Expression) -> bool:
        walker = AILBlockTempCollector()
        walker.walk_expression(expr)
        return len(walker.temps) > 0

    @staticmethod
    def _is_stmt_using_temporaries(stmt: Statement) -> bool:
        walker = AILBlockTempCollector()
        walker.walk_statement(stmt)
        return len(walker.temps) > 0

    @timethis
    def _fold_call_exprs(self) -> bool:
        """
        Fold a call expression (statement) into other statements if the return value of the call expression (statement)
        is only used once, and the use site and the call site belongs to the same supernode.

        Example::

            s1 = func();
            s0 = s1;
            if (s0) ...

        after folding, it will be transformed to::

            s0 = func();
            if (s0) ...

        s0 can be folded into the condition, which means this example can further be transformed to::

            if (func()) ...

        this behavior is controlled by fold_callexprs_into_conditions. This to avoid cases where func() is called more
        than once after simplification and graph structuring where conditions might be duplicated (e.g., in Dream).
        In such cases, the one-use expression folder in RegionSimplifier will perform this transformation.
        """

        # pylint:disable=unreachable
        simplified = False

        equivalence = self._compute_equivalence()
        if not equivalence:
            return simplified

        addr_and_idx_to_block: dict[tuple[int, int], Block] = {}
        for block in self.func_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        def_locations_to_remove: set[AILCodeLocation] = set()
        updated_use_locations: set[AILCodeLocation] = set()

        for eq in sorted(
            equivalence,
            key=lambda x: (
                x.codeloc.block_addr,
                x.codeloc.block_idx if x.codeloc.block_idx is not None else -1,
                x.codeloc.stmt_idx,
            ),
        ):
            # register variable == Call
            if isinstance(eq.atom0, VirtualVariable) and (eq.atom0.was_reg or eq.atom0.was_tmp):
                if isinstance(eq.atom1, Call):
                    # register variable = Call
                    call: Expression = eq.atom1
                    # call_addr = call.target.value if isinstance(call.target, Const) else None
                elif isinstance(eq.atom1, SideEffectStatement):
                    call: Expression = eq.atom1.expr
                elif isinstance(eq.atom1, Convert) and isinstance(eq.atom1.operand, Call):
                    # register variable = Convert(Call)
                    call = eq.atom1
                    # call_addr = call.operand.target.value if isinstance(call.operand.target, Const) else None
                elif (
                    isinstance(eq.atom1, Convert)
                    and isinstance(eq.atom1.operand, UnaryOp)
                    and eq.atom1.operand.op == UnaryOpKind.Reference
                    and isinstance(eq.atom1.operand.operand, Call)
                ):
                    # register variable = Convert(&Call())
                    call = eq.atom1.operand.operand
                    # call_addr = call.target.value if isinstance(call.target, Const) else None
                elif isinstance(eq.atom1, Load) and isinstance(eq.atom1.addr, Call):
                    # register variable = Load(Call)
                    call = eq.atom1.addr
                    # call_addr = call.target.value if isinstance(call.target, Const) else None
                elif eq.is_weakassignment:
                    # variable =w something else
                    call = eq.atom1
                elif isinstance(eq.atom1, Expression) and _is_flags_read_expr(eq.atom1):
                    # a rewritten live-in flags test; folded only within its instruction (see below)
                    call = eq.atom1
                else:
                    continue

                if self._is_expr_using_temporaries(call):
                    continue

                if eq.codeloc in updated_use_locations:
                    # this def is now created by an updated use. the corresponding statement will be updated in the end.
                    # we must rerun Propagator to get an updated definition (and Equivalence)
                    continue

                # find all uses of this virtual register
                rd = self._compute_reaching_definitions()

                the_def: Definition = Definition(
                    atoms.VirtualVariable(
                        eq.atom0.varid, eq.atom0.size, category=eq.atom0.category, oident=eq.atom0.oident
                    ),
                    eq.codeloc,
                )
                assert the_def.codeloc.block_addr is not None
                assert the_def.codeloc.stmt_idx is not None

                # Do not fold a call whose defining statement carries extra_defs (side-effect writes through pointer
                # arguments, e.g. a call that fills a stack buffer) or clobber_defs (caller-saved registers that a
                # later statement reads). Folding moves the call to its single return-value use site, which would
                # move those definitions as well and leave their other uses reading an undefined value.
                def_block = addr_and_idx_to_block.get((the_def.codeloc.block_addr, the_def.codeloc.block_idx))
                # the stack variables that the call may write through their escaped addresses
                stack_clobbers: list[int] = []
                stack_reads: list[int] = []
                stack_kept: list[int] = []
                if def_block is not None:
                    def_block = self.blocks.get(def_block, def_block)
                    def_tags = def_block.statements[the_def.codeloc.stmt_idx].tags
                    if def_tags.get("extra_defs") or def_tags.get("clobber_defs"):
                        continue
                    stack_clobbers = list(def_tags.get("clobber_stack_defs") or ())
                    stack_reads = list(def_tags.get("clobber_stack_reads") or ())
                    stack_kept = list(def_tags.get("clobber_stack_kept") or ())

                all_uses = rd.get_vvar_uses_with_expr(the_def.atom)
                # We count occurrences instead of distinct `(expr, loc)` pairs. A vvar expression that is used twice
                # in a statement means two evaluations of the call.
                n_uses = len(rd.all_vvar_uses.get(the_def.atom.varid, ()))
                if eq.is_weakassignment:
                    # eliminate the "use" at the weak assignment site
                    all_uses = {use for use in all_uses if use[1] != eq.codeloc}
                    n_uses -= sum(1 for use in rd.all_vvar_uses.get(the_def.atom.varid, ()) if use[1] == eq.codeloc)

                if len(all_uses) != 1 or n_uses != 1:
                    continue
                used_expr, u = next(iter(all_uses))
                if used_expr is None:
                    continue
                assert u.block_addr is not None
                assert u.stmt_idx is not None

                if u in def_locations_to_remove:
                    # this use site has been altered by previous folding attempts. the corresponding statement will be
                    # removed in the end. in this case, this Equivalence is probably useless, and we must rerun
                    # Propagator to get an updated Equivalence.
                    continue

                if not self._fold_callexprs_into_conditions:
                    # check the statement and make sure it's not a conditional jump
                    the_block = addr_and_idx_to_block[(u.block_addr, u.block_idx)]
                    if isinstance(the_block.statements[u.stmt_idx], ConditionalJump):
                        continue

                # We keep a call result that a flags thunk reads as a variable. A single masked flag of the call
                # result, e.g. ZF of a logic op, then expands without repeating the call.
                if self._options.keep_flags_thunk_operands and _is_flags_thunk_operand(
                    the_def.atom.varid, addr_and_idx_to_block[(u.block_addr, u.block_idx)].statements[u.stmt_idx]
                ):
                    continue

                if isinstance(call, Expression) and _is_flags_read_expr(call):
                    # a later instruction may change the flags
                    def_ins = (
                        addr_and_idx_to_block[(the_def.codeloc.block_addr, the_def.codeloc.block_idx)]
                        .statements[the_def.codeloc.stmt_idx]
                        .tags.get("ins_addr")
                    )
                    use_ins = (
                        addr_and_idx_to_block[(u.block_addr, u.block_idx)].statements[u.stmt_idx].tags.get("ins_addr")
                    )
                    if def_ins is None or def_ins != use_ins:
                        continue

                # check if the use and the definition is within the same supernode
                # also we do not allow any calls between the def site and the use site
                if not self._loc_within_superblock(
                    addr_and_idx_to_block[(the_def.codeloc.block_addr, the_def.codeloc.block_idx)],
                    u.block_addr,
                    u.block_idx,
                    terminate_with_calls=True,
                ):
                    continue

                # ensure there are no other calls between the def site and the use site.
                # this is because we do not want to alter the order of calls.
                u_inclusive = AILCodeLocation(u.block_addr, u.block_idx, u.stmt_idx + 1)
                # note that the target statement being a store is fine
                if (
                    has_call_in_between_stmts(
                        self.func_graph,
                        addr_and_idx_to_block,
                        the_def.codeloc,
                        u_inclusive,
                        skip_if_contains_vvar=the_def.atom.varid,
                    )
                    or has_store_stmt_in_between_stmts(self.func_graph, addr_and_idx_to_block, the_def.codeloc, u)
                    or has_load_expr_in_between_stmts(
                        self.func_graph,
                        addr_and_idx_to_block,
                        the_def.codeloc,
                        u_inclusive,
                        skip_if_contains_vvar=the_def.atom.varid,
                    )
                ):
                    continue
                if stack_clobbers:
                    clobber_ids = set(stack_clobbers[0::3])
                    if check_in_between_stmts(
                        self.func_graph,
                        addr_and_idx_to_block,
                        the_def.codeloc,
                        u_inclusive,
                        lambda stmt_, clobber_ids=clobber_ids: bool(_vvars_read(stmt_) & clobber_ids),
                    ):
                        # a statement before the use reads a stack variable that the call writes, so we skip
                        continue

                # replace all uses
                old_block = addr_and_idx_to_block.get((u.block_addr, u.block_idx))
                if old_block is None:
                    continue

                # if there is an updated block, use that
                the_block = self.blocks.get(old_block, old_block)
                stmt: Statement = the_block.statements[u.stmt_idx]

                if isinstance(eq.atom0, VirtualVariable):
                    src = used_expr
                    dst: Expression = call.copy()
                    if src.bits != dst.bits and not eq.is_weakassignment:
                        dst = Convert(
                            self._ail_manager.next_atom(),
                            dst.bits,
                            src.bits,
                            False,
                            dst,
                        )
                else:
                    continue

                # ensure what we are going to replace only appears once
                expr_ctr = SingleExpressionCounter(stmt, src)
                if expr_ctr.count > 1:
                    continue

                replaced, new_block = self._replace_expr_and_update_block(the_block, u.stmt_idx, stmt, src, dst)

                if replaced:
                    assert new_block is not None
                    if stack_clobbers:
                        new_stmt = new_block.statements[u.stmt_idx]
                        tags = dict(new_stmt.tags)
                        tags["clobber_stack_defs"] = list(tags.get("clobber_stack_defs") or ()) + stack_clobbers
                        for tag, ids in (("clobber_stack_reads", stack_reads), ("clobber_stack_kept", stack_kept)):
                            if ids:
                                tags[tag] = sorted(set(tags.get(tag) or ()) | set(ids))
                        new_block.statements[u.stmt_idx] = new_stmt.copy_with(tags=tags)
                    self.blocks[old_block] = new_block
                    # this call has been folded to the use site. we can remove this call.
                    self._calls_to_remove.add(eq.codeloc)
                    simplified = True
                    def_locations_to_remove.add(eq.codeloc)
                    updated_use_locations.add(u)

        # no need to clear the cache at the end of this method
        return simplified

    def _get_super_node_blocks(self, start_node: Block) -> list[Block]:
        lst: list[Block] = [start_node]
        while True:
            b = lst[-1]
            successors = list(self.func_graph.successors(b))
            if len(successors) == 0:
                break
            if len(successors) == 1:
                succ = successors[0]
                # check its predecessors
                succ_predecessors = list(self.func_graph.predecessors(succ))
                if len(succ_predecessors) == 1:
                    if succ in lst:
                        # we are about to form a loop - bad!
                        # example: binary ce1897b492c80bf94083dd783aefb413ab1f6d8d4981adce8420f6669d0cb3e1, block
                        # 0x2976EF7.
                        break
                    lst.append(succ)
                else:
                    break
            else:
                # too many successors
                break
        return lst

    def _loc_within_superblock(
        self, start_node: Block, block_addr: int, block_idx: int, terminate_with_calls=False
    ) -> bool:
        b = start_node
        if block_addr == b.addr and block_idx == b.idx:
            return True

        encountered_block_addrs: set[tuple[int, int]] = {(b.addr, b.idx)}
        while True:
            if terminate_with_calls and b.statements and isinstance(b.statements[-1], SideEffectStatement):
                return False

            encountered_block_addrs.add((b.addr, b.idx))
            successors = list(self.func_graph.successors(b))
            if len(successors) == 0:
                # did not encounter the block before running out of successors
                return False
            if len(successors) == 1:
                succ = successors[0]
                # check its predecessors
                succ_predecessors = list(self.func_graph.predecessors(succ))
                if len(succ_predecessors) == 1:
                    if (succ.addr, succ.idx) in encountered_block_addrs:
                        # we are about to form a loop - bad!
                        # example: binary ce1897b492c80bf94083dd783aefb413ab1f6d8d4981adce8420f6669d0cb3e1, block
                        # 0x2976EF7.
                        return False
                    if block_addr == succ.addr and block_idx == succ.idx:
                        return True
                    b = succ
                else:
                    return False
            else:
                # too many successors
                return False

    @staticmethod
    def _replace_expr_and_update_block(block, stmt_idx, stmt, src_expr, dst_expr) -> tuple[bool, Block | None]:
        replaced, new_stmt = stmt.replace(src_expr, dst_expr)
        if replaced:
            new_block = block.copy()
            new_block.statements[stmt_idx] = new_stmt
            return True, new_block

        return False, None

    @timethis
    def _iteratively_remove_dead_assignments(self) -> bool:
        if (
            not self._should_eliminate_dead_assignments
            and not self.blocks
            and not self._calls_to_remove
            and not self._assignments_to_remove
        ):
            # nothing that _remove_dead_assignments() reads has changed since it last reported nothing to remove
            return False
        anything_removed = False
        self._frame_reads_cache = None
        while True:
            removing_calls = bool(self._calls_to_remove)
            r, changed_block_keys = self._remove_dead_assignments()
            if not r:
                break
            anything_removed = True
            self._rebuild_func_graph()
            # Instead of discarding the reaching-definitions cache and recomputing it from scratch on every iteration,
            # incrementally update it: removed statements were replaced in place by NoOp placeholders, so statement
            # indices are stable and we only need to drop the removed vvar definitions and their now-eliminated uses.
            if self._reaching_definitions is not None and changed_block_keys:
                edited_blocks = [
                    block for block in self.func_graph.nodes() if (block.addr, block.idx) in changed_block_keys
                ]
                self._reaching_definitions.update_after_block_edits(edited_blocks)
                if removing_calls:
                    refresh_call_implicit_uses(self._reaching_definitions, self.project, self.func.addr)
                if _VERIFY_INCREMENTAL_RD:
                    self._verify_incremental_reaching_definitions()
            # propagation results are no longer reliable after removing statements
            self._propagator = None

        self._should_eliminate_dead_assignments = False
        self._frame_reads_cache = None

        # NoOp placeholders are left in the graph and the reaching-definitions cache is kept valid: subsequent
        # simplification steps reuse it instead of rebuilding from scratch. The placeholders are compacted away once,
        # at the end of _simplify().
        return anything_removed

    def _compact_noop_statements(self) -> bool:
        found = False
        for block in list(self.func_graph.nodes()):
            if any(isinstance(stmt, NoOp) for stmt in block.statements):
                new_block = block.copy()
                new_block.statements = [stmt for stmt in block.statements if not isinstance(stmt, NoOp)]
                self.blocks[block] = new_block
                found = True
        if found:
            self._rebuild_func_graph()
        return found

    def _verify_incremental_reaching_definitions(self) -> None:
        # Debug-only (env var VERIFY_INCREMENTAL_RD): assert the incrementally-updated model is identical to a full
        # rebuild on the current (NoOp-containing) graph.
        assert self._reaching_definitions is not None
        func_args = {vvar for vvar, _ in self._arg_vvars.values()} if self._arg_vvars else set()
        reference = SReachingDefinitions(
            self.project,
            subject=self.func,
            func_graph=self.func_graph,
            func_args=func_args,
            use_callee_saved_regs_at_return=self._use_callee_saved_regs_at_return,
        ).model
        if self._reaching_definitions.canonical_form() != reference.canonical_form():
            raise AssertionError("Incremental SRDA update diverged from a full rebuild")

    def _find_dead_vvars(
        self, rd: SRDAModel, blocks: dict[Address, Block], retpoints: set[Address]
    ) -> tuple[dict[tuple[int, int], set[int]], dict[tuple[int, int], set[int]], set[int]]:
        """
        Find all vvar definitions whose uses are all located at definition sites that are themselves dead.

        Deadness propagates backwards along use-def edges, so re-scanning every definition until a fixed point is
        reached only retires one link of a use-def chain per scan, which is O(V*E). Instead we count the live uses of
        each vvar once and decrement those counts as definition sites are retired, which is O(V+E).

        :return: Statements to remove per block, statements to keep per block, and the ids of all dead vvars.
        """
        stmts_to_remove_per_block: dict[tuple[int, int], set[int]] = defaultdict(set)
        stmts_to_keep_per_block: dict[tuple[int, int], set[int]] = defaultdict(set)
        dead_vvar_ids: set[int] = self._removed_vvar_ids.copy()
        dead_vvar_codelocs: set[AILCodeLocation] = set()

        # count the uses of every vvar that is a candidate for removal. vvars that are excluded from removal
        # altogether (e.g., non-eliminatable stack variables) are left out and are neither removed nor kept.
        live_use_counts: dict[int, int] = {}
        # when we do not remove dead memory definitions, only stores used as explicit call arguments are removable
        variadic_reads = self._unresolved_variadic_call_reads(blocks) if self._remove_dead_memdefs else set()
        # stack variables that are read through frame pointers that stack SSA did not resolve
        self._frame_read_vvar_ids = (
            self._frame_reads(blocks) if self._remove_dead_memdefs and self._options.computed_frame_reads else set()
        )
        variadic_reads |= self._frame_read_vvar_ids
        # The versions of stack variables that a call may read before the call writes them through an escaped
        # address. No vvar use records these reads.
        call_reads = {
            varid
            for block in blocks.values()
            for stmt in block.statements
            for tag in ("clobber_stack_reads", "clobber_stack_kept")
            for varid in stmt.tags.get(tag) or ()
        }
        for vvar_id, codeloc in rd.all_vvar_definitions.items():
            if vvar_id in dead_vvar_ids or vvar_id in variadic_reads or vvar_id in call_reads:
                continue
            uses = None
            if vvar_id in self._propagator_dead_vvar_ids:
                # we are definitely removing this variable if it has no uses
                uses = rd.all_vvar_uses[vvar_id]

            if uses is None:
                vvar = rd.varid_to_vvar[vvar_id]
                if codeloc.is_extern:
                    def_stmt = None
                else:
                    assert codeloc.block_addr is not None and codeloc.stmt_idx is not None
                    def_stmt = blocks[(codeloc.block_addr, codeloc.block_idx)].statements[codeloc.stmt_idx]
                if isinstance(def_stmt, Store):
                    # a store at an unresolved frame offset may write this version, and we do not remove the store
                    continue
                if is_vvar_eliminatable(vvar, def_stmt):
                    uses = rd.all_vvar_uses[vvar_id]
                elif vvar.was_stack:
                    if not self._remove_dead_memdefs:
                        if rd.is_phi_vvar_id(vvar_id):
                            # we always remove unused phi variables
                            pass
                        elif (codeloc.block_addr, codeloc.block_idx) in retpoints:
                            # stack variable assignments in endpoint blocks are potentially removable.
                            # note that this is a hack! we should rely on more reliable stack variable
                            # eliminatability detection.
                            pass
                        elif self._stackarg_offset_manager is not None:
                            if not self._stackarg_offset_manager.is_stackarg_vvar(vvar.varid):
                                # this stack variable is not a stack argument for any of the call sites that consume
                                # this offset. it is not eliminatable.
                                continue
                        else:
                            continue
                    uses = rd.all_vvar_uses[vvar_id]

                else:
                    uses = set()

            live_use_counts[vvar_id] = len(uses)

        # All vvars defined at each site. A site with extra_defs or multiple return values defines several vvars.
        vvars_by_defloc: dict[AILCodeLocation, list[int]] = defaultdict(list)
        for vvar_id, codeloc in rd.all_vvar_definitions.items():
            if not codeloc.is_extern:
                vvars_by_defloc[codeloc].append(vvar_id)
        self._dead_dst_carriers = {}

        # retire every vvar without live uses. retiring a vvar kills its definition site, which in turn discounts the
        # uses that this site makes of other vvars, potentially retiring them as well.
        worklist = deque(vvar_id for vvar_id, count in live_use_counts.items() if count == 0)
        while worklist:
            vvar_id = worklist.popleft()
            if vvar_id in dead_vvar_ids:
                continue
            dead_vvar_ids.add(vvar_id)
            codeloc = rd.all_vvar_definitions[vvar_id]
            if codeloc.is_extern:
                continue
            block_key = codeloc.block_addr, codeloc.block_idx
            stmts_to_remove_per_block[block_key].add(codeloc.stmt_idx)
            stmt = blocks[block_key].statements[codeloc.stmt_idx]
            if any(other in live_use_counts and other not in dead_vvar_ids for other in vvars_by_defloc[codeloc]):
                # the site also defines another live candidate, so we keep the site and its uses still count
                stmts_to_keep_per_block[block_key].add(codeloc.stmt_idx)
                carrier = self._extra_def_carrier(stmt, vvar_id, vvars_by_defloc[codeloc])
                if carrier is None:
                    continue
                # the site only has to keep the extra definition, so we discount its uses
                self._dead_dst_carriers[(*block_key, codeloc.stmt_idx)] = carrier
            else:
                stmts_to_keep_per_block[block_key].discard(codeloc.stmt_idx)
            if codeloc in dead_vvar_codelocs:
                # we already discounted the uses of this site
                continue
            dead_vvar_codelocs.add(codeloc)
            users = rd.get_vvar_ids_used_at(codeloc)
            if not users:
                continue
            if (self._statement_has_call_exprs(stmt) and not _is_flags_read_assignment(stmt)) or isinstance(
                stmt, (DirtyStatement, SideEffectStatement)
            ):
                # the statement survives for its side effects, so its uses still count
                continue
            for used_vvar_id in users:
                if used_vvar_id in dead_vvar_ids or used_vvar_id not in live_use_counts:
                    continue
                count = live_use_counts[used_vvar_id] - 1
                live_use_counts[used_vvar_id] = count
                if count == 0:
                    worklist.append(used_vvar_id)

        for vvar_id in live_use_counts:
            if vvar_id in dead_vvar_ids:
                continue
            codeloc = rd.all_vvar_definitions[vvar_id]
            if not codeloc.is_extern:
                stmts_to_keep_per_block[(codeloc.block_addr, codeloc.block_idx)].add(codeloc.stmt_idx)

        return stmts_to_remove_per_block, stmts_to_keep_per_block, dead_vvar_ids

    def _extra_def_carrier(self, stmt: Statement, dead_varid: int, defined_varids: list[int]) -> Expression | None:
        """
        Return the Reference that an assignment must keep when the destination of the assignment is dead.
        The Reference is tagged with `extra_def` and defines one stack variable.
        """
        if not (
            isinstance(stmt, Assignment)
            and isinstance(stmt.dst, VirtualVariable)
            and stmt.dst.varid == dead_varid
            and stmt.dst.varid not in self._avoid_vvar_ids
            and not stmt.dst.was_combo_reg
            and len(defined_varids) == 2
        ):
            return None
        src = stmt.src
        if src.tags.get("extra_def", False) or src.bits != stmt.dst.bits or self._statement_has_call_exprs(stmt):
            return None
        finder = _ExtraDefRefFinder()
        finder.walk_expression(src)
        if finder.has_dirty or len(finder.refs) != 1:
            return None
        ref = finder.refs[0]
        if ref.bits != src.bits or [ref.operand.varid] != [v for v in defined_varids if v != dead_varid]:
            return None
        return ref

    def _unresolved_variadic_call_reads(self, blocks: dict[Address, Block]) -> set[int]:
        succs = {
            (node.addr, node.idx): [(succ.addr, succ.idx) for succ in self.func_graph.successors(node)]
            for node in self.func_graph
        }
        return variadic_call_read_vvars(blocks, succs)

    def _frame_reads(self, blocks: dict[Address, Block]) -> set[int]:
        if self._frame_reads_cache is not None:
            return self._frame_reads_cache
        succs = {
            (node.addr, node.idx): [(succ.addr, succ.idx) for succ in self.func_graph.successors(node)]
            for node in self.func_graph
        }
        layout = self._vm_context_layout or None
        # no callee holds an address inside a private VM context
        self._frame_reads_cache = frame_read_vvars_for(
            blocks,
            succs,
            layout,
            lambda: self._current_vm_context().private,
            self._frame_regs(),
        )
        return self._frame_reads_cache

    def _frame_regs(self) -> tuple[int, ...] | None:
        if self.project is None:
            return None
        arch = self.project.arch
        bp_as_gpr = self.func is not None and self.func.info.get("bp_as_gpr", False)
        bp = None if bp_as_gpr else arch.bp_offset
        return tuple(off for off in (arch.sp_offset, bp) if off is not None)

    def _current_vm_context(self):
        """Return the VM-context analysis of the graph in the current round of `_remove_dead_assignments`."""
        if self._vm_context_now is None and self._vm_context_layout:
            self._vm_context_now = analyze_vm_context(self.func_graph, self._vm_context_layout, self.blocks)
        return self._vm_context_now

    def _find_dead_statements(
        self, rd: SRDAModel, blocks: dict[Address, Block], retpoints: set[Address]
    ) -> tuple[dict[tuple[int, int], set[int]], dict[tuple[int, int], set[int]], set[int]]:
        """
        Find the statements that define dead vvars, phi vvars with removed sources, and cyclic vvars.

        :return: Statements to remove per block, statements to keep per block, and the ids of all dead vvars.
        """
        # The Rust search, `rd.current_sites.dead_statements`, does not have the rules that `_find_dead_vvars` has for
        # extra definitions, variadic calls, stack variables with taken addresses and VM contexts
        return self._find_dead_statements_py(rd, blocks, retpoints)

    def _find_dead_statements_py(
        self, rd: SRDAModel, blocks: dict[Address, Block], retpoints: set[Address]
    ) -> tuple[dict[tuple[int, int], set[int]], dict[tuple[int, int], set[int]], set[int]]:
        stmts_to_remove_per_block, stmts_to_keep_per_block, dead_vvar_ids = self._find_dead_vvars(rd, blocks, retpoints)

        # find all phi variables that rely on variables that no longer exist
        removed_vvar_ids = self._removed_vvar_ids
        while True:
            new_removed_vvar_ids = set()
            for phi_varid, phi_use_varids in rd.phivarid_to_varids.items():
                if phi_varid not in dead_vvar_ids and any(vvarid in removed_vvar_ids for vvarid in phi_use_varids):
                    loc = rd.all_vvar_definitions[phi_varid]
                    assert loc.block_addr is not None and loc.stmt_idx is not None
                    if loc.stmt_idx not in stmts_to_remove_per_block[(loc.block_addr, loc.block_idx)]:
                        stmts_to_remove_per_block[(loc.block_addr, loc.block_idx)].add(loc.stmt_idx)
                        new_removed_vvar_ids.add(phi_varid)
                        dead_vvar_ids.add(phi_varid)
            if not new_removed_vvar_ids:
                break
            removed_vvar_ids = new_removed_vvar_ids

        # find all phi variables that are only ever used by other phi variables
        redundant_phi_and_dirty_varids = self._find_cyclic_dependent_phis_and_dirty_vvars(rd, dead_vvar_ids)
        for varid in redundant_phi_and_dirty_varids:
            loc = rd.all_vvar_definitions[varid]
            assert loc.block_addr is not None and loc.stmt_idx is not None
            if loc.stmt_idx not in stmts_to_remove_per_block[(loc.block_addr, loc.block_idx)]:
                stmts_to_remove_per_block[(loc.block_addr, loc.block_idx)].add(loc.stmt_idx)
                stmts_to_keep_per_block[(loc.block_addr, loc.block_idx)].discard(loc.stmt_idx)

        return stmts_to_remove_per_block, stmts_to_keep_per_block, dead_vvar_ids

    def _remove_dead_assignments(self) -> tuple[bool, set[tuple[int, int]]]:
        self._vm_context_now = None
        blocks: dict[Address, Block] = {
            (node.addr, node.idx): self.blocks.get(node, node) for node in self.func_graph.nodes()
        }

        # Find all statements that should be removed
        rd = self._compute_reaching_definitions()
        retpoints: set[Address] = {
            (node.addr, node.idx)
            for node in self.func_graph
            if node.statements and isinstance(node.statements[-1], Return) and self.func_graph.out_degree[node] == 0
        }

        # tracking statements to remove and statements (as well as dead vvars) to keep allows us to handle cases where
        # a statement defines more than one atom, e.g., a call statement that defines both the return value and the
        # floating-point return value.
        stmts_to_remove_per_block, stmts_to_keep_per_block, dead_vvar_ids = self._find_dead_statements(
            rd, blocks, retpoints
        )
        if self._allow_global_dead_ass_elim:
            call_reads = CallGlobalReads(
                self.project, self._ail_manager.variable_map if self._ail_manager is not None else None
            )
            vm_context = self._current_vm_context()
            dead_global_stores = find_dead_global_stores(
                self.func_graph,
                self.blocks,
                call_reads,
                vm_context,
                returns_read_globals=self._options.returns_read_globals,
                frame_read_vvars=self._frame_read_vvar_ids,
            )
            for old_block in self.func_graph if dead_global_stores else ():
                block = self.blocks.get(old_block, old_block)
                for stmt_idx in dead_global_stores.get((block.addr, block.idx), ()):
                    stmts_to_remove_per_block[(block.addr, block.idx)].add(stmt_idx)
                    stmt = block.statements[stmt_idx]
                    if isinstance(stmt, SideEffectStatement):
                        # the statement is an atomic intrinsic on a dead global
                        self._calls_to_remove.add(
                            AILCodeLocation(block.addr, block.idx, stmt_idx, stmt.tags.get("ins_addr"))
                        )

        for codeloc in self._calls_to_remove | self._assignments_to_remove:
            # this call can be removed. make sure it exists in stmts_to_remove_per_block
            assert codeloc.block_addr is not None and codeloc.stmt_idx is not None
            stmts_to_remove_per_block[codeloc.block_addr, codeloc.block_idx].add(codeloc.stmt_idx)

        fp_probes = self._find_fp_exception_probes(blocks, stmts_to_remove_per_block)

        simplified = False
        changed_block_keys: set[tuple[int, int]] = set()

        # Remove the statements
        for old_block in self.func_graph.nodes():
            # if there is an updated block, use it
            block = self.blocks.get(old_block, old_block)

            if not isinstance(block, Block):
                continue

            if (block.addr, block.idx) not in stmts_to_remove_per_block:
                continue

            new_statements: list[Statement] = []
            stmts_to_remove = stmts_to_remove_per_block[(block.addr, block.idx)]
            stmts_to_keep = stmts_to_keep_per_block[(block.addr, block.idx)]

            if not stmts_to_remove:
                continue

            for idx, stmt in enumerate(block.statements):
                if idx in stmts_to_remove and idx in stmts_to_keep:
                    carrier = self._dead_dst_carriers.get((block.addr, block.idx, idx))
                    if carrier is not None:
                        # the destination is dead, so we only keep the definition of the stack variable
                        assert isinstance(stmt, Assignment)
                        stmt = Assignment(stmt.idx, stmt.dst, carrier, **stmt.tags)
                        simplified = True
                if (
                    idx in stmts_to_remove
                    and idx in stmts_to_keep
                    and isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and stmt.dst.varid in dead_vvar_ids
                    and stmt.dst.varid not in self._avoid_vvar_ids
                    and not stmt.dst.was_combo_reg
                ):
                    # the call's return value is dead, but the statement must stay for the registers that the call
                    # clobbers.
                    # keep the call without the assignment
                    if isinstance(stmt.src, (Call, FunctionLikeMacro)):
                        stmt = SideEffectStatement(stmt.idx, stmt.src, **stmt.tags)
                        simplified = True
                    elif isinstance(stmt.src, Convert) and isinstance(stmt.src.operand, (Call, FunctionLikeMacro)):
                        stmt = SideEffectStatement(stmt.idx, stmt.src.operand, **stmt.tags)
                        simplified = True
                if idx in stmts_to_remove and idx in stmts_to_keep and isinstance(stmt, SideEffectStatement):
                    # this statement declares more than one variable. we should handle it surgically
                    # case 1: stmt.ret_expr and stmt.fp_ret_expr are both set, but one of them is not used
                    if isinstance(stmt.ret_expr, VirtualVariable) and stmt.ret_expr.varid in dead_vvar_ids:
                        stmt = SideEffectStatement(
                            self._ail_manager.next_atom(),
                            stmt.expr,
                            ret_expr=None,
                            fp_ret_expr=stmt.fp_ret_expr,
                            **stmt.tags,
                        )
                        simplified = True
                    if isinstance(stmt.fp_ret_expr, VirtualVariable) and stmt.fp_ret_expr.varid in dead_vvar_ids:
                        stmt = SideEffectStatement(
                            self._ail_manager.next_atom(),
                            stmt.expr,
                            ret_expr=stmt.ret_expr,
                            fp_ret_expr=None,
                            **stmt.tags,
                        )
                        simplified = True

                if (
                    idx in stmts_to_remove
                    and isinstance(stmt, Assignment)
                    and isinstance(stmt.src, DirtyExpression)
                    and dirty_has_side_effects(stmt.src)
                ):
                    # the result is dead but the helper touches memory; keep it as a statement
                    new_statements.append(DirtyStatement(stmt.idx, stmt.src, **stmt.tags))
                    simplified = True
                    continue

                if idx in stmts_to_remove and idx not in stmts_to_keep and not isinstance(stmt, DirtyStatement):
                    if isinstance(stmt, (Assignment, WeakAssignment, Store)):
                        # Special logic for Assignment and Store statements

                        # if this statement writes to a virtual variable that must be preserved, we ignore it
                        if (
                            isinstance(stmt, Assignment)
                            and isinstance(stmt.dst, VirtualVariable)
                            and (stmt.dst.varid in self._avoid_vvar_ids or stmt.dst.was_combo_reg)
                        ):
                            new_statements.append(stmt)
                            continue

                        # if this statement triggers a call, it should only be removed if it's in self._calls_to_remove
                        codeloc = AILCodeLocation(block.addr, block.idx, idx, stmt.tags.get("ins_addr"))
                        if codeloc in self._assignments_to_remove:
                            # it should be removed
                            new_statements.append(NoOp(stmt.idx, ins_addr=stmt.tags.get("ins_addr", -1)))
                            simplified = True
                            continue

                        if self._statement_has_call_exprs(stmt) and not _is_flags_read_assignment(stmt):
                            if codeloc in self._calls_to_remove:
                                # it has a call and must be removed
                                new_statements.append(NoOp(stmt.idx, ins_addr=stmt.tags.get("ins_addr", -1)))
                                simplified = True
                                continue
                            if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                                # no one is using the returned virtual variable.
                                # now the things are a bit tricky here
                                if isinstance(stmt.src, (Call, FunctionLikeMacro)):
                                    # replace this assignment statement with a call statement
                                    stmt = SideEffectStatement(stmt.idx, stmt.src, **stmt.tags)
                                    simplified = True
                                elif isinstance(stmt.src, Convert) and isinstance(
                                    stmt.src.operand, (Call, FunctionLikeMacro)
                                ):
                                    # the convert is useless now
                                    stmt = SideEffectStatement(stmt.idx, stmt.src.operand, **stmt.tags)
                                    simplified = True
                                else:
                                    # we can't change this stmt at all because it has an expression with Calls inside
                                    pass
                        elif (block.addr, block.idx, idx) in fp_probes:
                            # keep the FP op for the exception it raises
                            assert isinstance(stmt, Assignment)
                            if not stmt.tags.get("fp_exception_probe", False):
                                stmt = Assignment(stmt.idx, stmt.dst, stmt.src, **stmt.tags, fp_exception_probe=True)
                                simplified = True
                        else:
                            # no calls. remove it
                            new_statements.append(NoOp(stmt.idx, ins_addr=stmt.tags.get("ins_addr", -1)))
                            simplified = True
                            continue
                    elif isinstance(stmt, SideEffectStatement):
                        codeloc = AILCodeLocation(block.addr, block.idx, idx, stmt.tags.get("ins_addr"))
                        if codeloc in self._calls_to_remove:
                            # this call can be removed
                            new_statements.append(NoOp(stmt.idx, ins_addr=stmt.tags.get("ins_addr", -1)))
                            simplified = True
                            continue

                        if (stmt.ret_expr is not None or stmt.fp_ret_expr is not None) and not (
                            isinstance(stmt.ret_expr, VirtualVariable) and stmt.ret_expr.was_combo_reg
                        ):
                            # both the return expr and the fp_ret_expr are not used
                            stmt = SideEffectStatement(
                                self._ail_manager.next_atom(), stmt.expr, ret_expr=None, fp_ret_expr=None, **stmt.tags
                            )
                            simplified = True
                    else:
                        # Should not happen!
                        raise NotImplementedError

                new_statements.append(stmt)

            new_block = block.copy()
            if not same_statements(new_statements, block.statements):
                new_block.statements = new_statements
            self.blocks[old_block] = new_block
            changed_block_keys.add((new_block.addr, new_block.idx))

        # we can only use calls_to_remove and assignments_to_remove once; if any statements in blocks are removed, then
        # the statement IDs in calls_to_remove and assignments_to_remove no longer match!
        self._calls_to_remove.clear()
        self._assignments_to_remove.clear()

        return simplified, changed_block_keys

    @staticmethod
    def _is_fp_exception_probe(stmt: Statement) -> bool:
        """
        A register write of an FP arithmetic op on constants only (e.g., 1.0 / 0.0) that originates at its own
        instruction. When dead, such an op only exists to raise an FPU exception, so it must not be removed.
        """
        if stmt.tags.get("fp_exception_probe", False):
            return True
        if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_reg):
            return False
        src = stmt.src
        return (
            isinstance(src, BinaryOp)
            and src.op in {BinaryOpKind.AddF, BinaryOpKind.SubF, BinaryOpKind.MulF, BinaryOpKind.DivF}
            and all(isinstance(op, Const) and isinstance(op.value, float) for op in src.operands)
            # a copy propagated from another instruction is not the original op
            and src.tags.get("ins_addr") == stmt.tags.get("ins_addr")
        )

    def _find_fp_exception_probes(
        self, blocks: dict[Address, Block], stmts_to_remove_per_block: dict[tuple[int, int], set[int]]
    ) -> set[tuple[int, int | None, int]]:
        candidates: dict[tuple[int, int | None, int], Assignment] = {}
        for (block_addr, block_idx), stmt_ids in stmts_to_remove_per_block.items():
            block = blocks[(block_addr, block_idx)]
            for stmt_idx in stmt_ids:
                stmt = block.statements[stmt_idx]
                if self._is_fp_exception_probe(stmt):
                    assert isinstance(stmt, Assignment)
                    candidates[(block_addr, block_idx, stmt_idx)] = stmt
        if not candidates:
            return set()

        # the op is not a probe if its result was propagated into a surviving statement. propagated copies may be
        # rebuilt with new atom ids, so match them by their origin.
        origins = {
            (stmt.src.tags.get("ins_addr"), stmt.src.tags.get("vex_stmt_idx"))
            for stmt in candidates.values()
            if not stmt.tags.get("fp_exception_probe", False)
        }
        finder = _FPOpOriginFinder(origins)
        if origins:
            for block_key, block in blocks.items():
                stmt_ids = stmts_to_remove_per_block.get(block_key, set())
                for stmt_idx, stmt in enumerate(block.statements):
                    if stmt_idx not in stmt_ids:
                        finder.walk_statement(stmt, block=block, stmt_idx=stmt_idx)
        return {
            key
            for key, stmt in candidates.items()
            if stmt.tags.get("fp_exception_probe", False)
            or (stmt.src.tags.get("ins_addr"), stmt.src.tags.get("vex_stmt_idx")) not in finder.found
        }

    @staticmethod
    def _get_vvar_used_by(vvar_id: int, rd: SRDAModel, blocks_dict: dict[tuple[int, int], Block]) -> set[int | None]:
        """
        Get all atoms that use a specified virtual variable. The atoms are in the form of virtual variable ID or None
        (indicating the virtual variable is used by another statement like Store).

        :param vvar_id:     ID of the virtual variable.
        :param rd:          The SRDA model.
        :return:            The set of vvar use atoms.
        """

        used_by: set[int | None] = set()
        for used_vvar, loc in rd.all_vvar_uses[vvar_id]:
            if used_vvar is None:
                # no explicit reference
                used_by.add(None)
            elif loc.block_addr is not None:
                assert loc.stmt_idx is not None
                stmt = blocks_dict[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx]
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    used_by.add(stmt.dst.varid)
                else:
                    used_by.add(None)
        return used_by

    def _find_cyclic_dependent_phis_and_dirty_vvars(self, rd: SRDAModel, dead_vvar_ids: set[int]) -> set[int]:
        """
        Find the phi, dirty, register, and temporary vvars that only depend on each other in cycles.

        :param rd:              The SRDA model.
        :param dead_vvar_ids:   IDs of the vvars that are already dead.
        :return:                IDs of the vvars on cycles that nothing outside the cycles uses.
        """
        sites = rd.current_sites
        if sites is None:
            sites = UsesDefs(self.func_graph)
        frame_reads = self._frame_read_vvar_ids if self._options.refine_dead_cycles else None
        return sites.cyclic_phi_and_dirty_vvars(dead_vvar_ids, rd.implicit_use_ids, frame_reads)

    def _find_cyclic_dependent_phis_and_dirty_vvars_py(self, rd: SRDAModel, dead_vvar_ids: set[int]) -> set[int]:
        blocks_dict: dict[tuple[int, int], Block] = {(bb.addr, bb.idx): bb for bb in self.func_graph}

        dirty_vvar_ids = set()
        # cache dirty or ccall vvar IDs per block to avoid re-scanning
        # TODO: Move this cache to ailment.Block once per-block defs/uses cache lands on master.
        cache = self._dirty_vvar_scan_cache
        for bb in self.func_graph:
            key = bb.addr, bb.idx
            entry = cache.get(key)
            if entry is not None and entry[0] is bb:
                block_dirty_ids = entry[1]
            else:
                block_dirty_ids = set()
                for stmt in bb.statements:
                    # reg/tmp = ccall(...)
                    # we see tmps when it's used in a cycle;
                    # see binary ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95 function 0x18001722c
                    # block 0x18001724c
                    if (
                        isinstance(stmt, Assignment)
                        and isinstance(stmt.dst, VirtualVariable)
                        and (stmt.dst.was_reg or stmt.dst.was_tmp)
                        and isinstance(stmt.src, (DirtyExpression, VEXCCallExpression))
                    ):
                        block_dirty_ids.add(stmt.dst.varid)
                cache[key] = bb, block_dirty_ids
            if block_dirty_ids:
                dirty_vvar_ids |= block_dirty_ids

        phi_and_dirty_vvar_ids = (set(rd.phi_vvar_ids) | dirty_vvar_ids).difference(dead_vvar_ids)

        vvar_used_by: dict[int, set[int | None]] = defaultdict(set)
        for var_id in phi_and_dirty_vvar_ids:
            if var_id in rd.phivarid_to_varids:
                for used_by_varid in rd.phivarid_to_varids[var_id]:
                    if used_by_varid in dead_vvar_ids:
                        # this variable no longer exists
                        continue
                    if used_by_varid not in vvar_used_by:
                        vvar_used_by[used_by_varid] |= self._get_vvar_used_by(
                            used_by_varid, rd, blocks_dict
                        ).difference(dead_vvar_ids)
                    vvar_used_by[used_by_varid].add(var_id)  # probably unnecessary
            vvar_used_by[var_id] |= self._get_vvar_used_by(var_id, rd, blocks_dict).difference(dead_vvar_ids)

        # a cycle may also pass through register or temporary assignments that are neither phis nor phi operands, e.g.
        # v1 = phi(v0, v3); v2 = f(v1); v3 = g(v2). follow them so that such cycles are closed. assignments with calls
        # are not followed: their statements are kept for the side effects.
        worklist = [u for used_by in vvar_used_by.values() for u in used_by if u is not None and u not in vvar_used_by]
        while worklist:
            varid = worklist.pop()
            vvar = rd.varid_to_vvar[varid]
            if varid in vvar_used_by or varid in dead_vvar_ids or not (vvar.was_reg or vvar.was_tmp):
                continue
            loc = rd.all_vvar_definitions[varid]
            if loc.is_extern:
                continue
            assert loc.block_addr is not None and loc.stmt_idx is not None
            if self._statement_has_call_exprs(blocks_dict[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx]):
                continue
            used_by = self._get_vvar_used_by(varid, rd, blocks_dict).difference(dead_vvar_ids)
            vvar_used_by[varid] = used_by
            worklist.extend(u for u in used_by if u is not None and u not in vvar_used_by)

        # build a plain adjacency map instead of a throwaway networkx DiGraph for better performance. the performance
        # improvement is observable on notepad.exe:NPInit
        # TODO: Investigate if switching to rustworkx eliminates the need for this optimization.
        dummy_vvar_id = -1
        succs_map: dict[int, set[int]] = {}
        for var_id, used_by_initial in vvar_used_by.items():
            if not used_by_initial:
                continue
            targets = {dummy_vvar_id if u is None else u for u in used_by_initial}
            if var_id in succs_map:
                succs_map[var_id] |= targets
            else:
                succs_map[var_id] = set(targets)
            for target in targets:
                if target not in succs_map:
                    succs_map[target] = set()

        cyclic_dependent_phi_varids = set()
        for scc in _strongly_connected_components(succs_map):
            if len(scc) == 1:
                continue

            bail = False
            for varid in scc:
                # ensure this vvar is not used by anything else outside the scc (regardless of whether this vvar is a
                # phi variable or not)
                if varid in vvar_used_by and None in vvar_used_by[varid]:
                    bail = True
                    break
                if any(succ_varid not in scc for succ_varid in succs_map[varid]):
                    bail = True
                    break
                # a call or a dirty helper with side effects is kept as a statement that reads the other members
                loc = rd.all_vvar_definitions[varid]
                if loc.is_extern:
                    continue
                assert loc.block_addr is not None and loc.stmt_idx is not None
                stmt = blocks_dict[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx]
                if (self._statement_has_call_exprs(stmt) and not _is_flags_read_assignment(stmt)) or (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.src, DirtyExpression)
                    and dirty_has_side_effects(stmt.src)
                ):
                    bail = True
                    break
            if bail or (self._options.refine_dead_cycles and not self._frame_read_vvar_ids.isdisjoint(scc)):
                continue

            if all(
                varid in phi_and_dirty_vvar_ids or rd.varid_to_vvar[varid].was_reg or rd.varid_to_vvar[varid].was_tmp
                for varid in scc
            ):
                cyclic_dependent_phi_varids |= set(scc)

        return cyclic_dependent_phi_varids

    #
    # Rewriting ccalls
    #

    def _rewrite_ccalls(self):
        rewriter_cls = CCALL_REWRITERS.get(self.project.arch.name, None)
        if rewriter_cls is None:
            return False
        if not any(block_has_ccalls(self.blocks.get(node, node)) for node in self.func_graph.nodes()):
            return False

        walker = AILBlockRewriter(update_block=False)

        any_update = False

        def _handle_VEXCCallExpression(
            expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
        ) -> Expression:
            nonlocal livein_vvar_ids, any_update
            r_expr = AILBlockRewriter._handle_VEXCCallExpression(  # pylint:disable=protected-access
                walker,
                expr_idx,
                expr,
                stmt_idx,
                stmt,
                block,
            )
            if livein_vvar_ids is None:
                livein_vvar_ids = self._livein_vvar_ids()
            rewriter = rewriter_cls(
                r_expr,
                self.project,
                self._ail_manager,
                rename_ccalls=self._should_rename_ccalls,
                livein_vvar_ids=livein_vvar_ids,
                rewrite_flags_all=self._options.rewrite_flags_all,
            )
            if rewriter.result is not None:
                any_update = True
                return rewriter.result
            return r_expr

        livein_vvar_ids: set[int] | None = None
        walker.expr_handlers[VEXCCallExpression] = _handle_VEXCCallExpression

        updated = False
        for node in self.func_graph.nodes():
            # key by the graph node (not a pre-walk copy, which equals no node once rewritten) so _rebuild_func_graph
            # replaces the node and records the block in simplified_blocks
            block = self.blocks.get(node, node)
            any_update = False
            new_block = walker.walk(block)
            if any_update:
                self.blocks[node] = new_block
                updated = True

        # The handlers refer to the walker.
        walker.expr_handlers.clear()
        return updated

    def _livein_vvar_ids(self) -> set[int]:
        """Ids of vvars that hold their function-entry value: no definition in the function, or a phi over such vvars
        only."""
        rd = self._compute_reaching_definitions()
        livein = set(rd.extern_vvar_ids())
        # optimistic fixed point so that loop phis over a live-in value qualify
        phis = {vid: srcs for vid, srcs in rd.get_all_phi_sources(with_unknown=True).items() if None not in srcs}
        changed = True
        while changed:
            changed = False
            for vid in list(phis):
                if any(src not in livein and src not in phis for src in phis[vid]):
                    del phis[vid]
                    changed = True
        return livein | set(phis)

    #
    # Rewriting dirty calls
    #

    def _rewrite_dirty_calls(self):
        rewriter_cls = DIRTY_REWRITERS.get(self.project.arch.name, None)
        if rewriter_cls is None:
            return False
        if not any(block_has_dirty_or_reinterpret(self.blocks.get(node, node)) for node in self.func_graph.nodes()):
            return False

        walker = AILBlockRewriter(update_block=False)

        any_update = False

        def _handle_DirtyStatement(  # pylint:disable=unused-argument
            stmt_idx: int, stmt: DirtyStatement, block: Block | None
        ) -> Statement:
            nonlocal any_update
            # rewrite nested dirty expressions (e.g. IN as an operand of OUT) without dispatching the top-level one
            # to _handle_DirtyExpression, which would turn the statement's dirty into an expression
            assert isinstance(stmt.dirty, DirtyExpression)
            r_expr = AILBlockRewriter._handle_DirtyExpression(  # pylint:disable=protected-access
                walker, 0, stmt.dirty, stmt_idx, stmt, block
            )
            assert isinstance(r_expr, DirtyExpression)
            if r_expr is not stmt.dirty:
                stmt = DirtyStatement(stmt.idx, r_expr, **stmt.tags)
            rewriter = rewriter_cls(stmt, self.project.arch, self._ail_manager)
            result = rewriter.result if rewriter.result is not None else stmt
            assert isinstance(result, Statement)
            if rewriter.result is not None or r_expr is not stmt.dirty:
                any_update = True
            return result

        def _handle_DirtyExpression(
            expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
        ):
            nonlocal any_update
            r_expr = AILBlockRewriter._handle_DirtyExpression(  # pylint:disable=protected-access
                walker,
                expr_idx,
                expr,
                stmt_idx,
                stmt,
                block,
            )
            assert isinstance(r_expr, DirtyExpression)
            rewriter = rewriter_cls(r_expr, self.project.arch, self._ail_manager)
            if rewriter.result is not None:
                any_update = True
                result = rewriter.result
                assert isinstance(result, Expression)
                # loadF80le returns the double bits of a long double; when the rewritten Load is wider than the tmp
                # it defines, keep the tmp width by narrowing the long double
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, Tmp)
                    and expr_idx == 1
                    and isinstance(stmt.src, DirtyExpression)
                    and isinstance(result, Load)
                    and result.bits != stmt.dst.bits
                ):
                    result = Convert(
                        self._ail_manager.next_atom(),
                        result.bits,
                        stmt.dst.bits,
                        False,
                        result,
                        from_type=Convert.TYPE_FP,
                        to_type=Convert.TYPE_FP,
                        **result.tags,
                    )
                return result
            return r_expr

        def _handle_Reinterpret(
            expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement | None, block: Block | None
        ):
            nonlocal any_update
            new_expr = AILBlockRewriter._handle_Reinterpret(walker, expr_idx, expr, stmt_idx, stmt, block)
            # After dirty rewriting, Reinterpret(I->F, Load) is a VEX artifact:
            # the dirty helper (e.g. loadF80le) returned I64 which VEX wrapped in
            # ReinterpI64asF64, but the Load already contains the float bits.
            # Strip the Reinterpret so the type system infers float from usage.
            if isinstance(new_expr, Reinterpret) and new_expr.from_type == "I" and new_expr.to_type == "F":
                operand = new_expr.operand
                if isinstance(operand, Load) or (
                    isinstance(operand, Convert)
                    and operand.from_type == Convert.TYPE_FP
                    and operand.to_type == Convert.TYPE_FP
                    and isinstance(operand.operand, Load)
                ):
                    any_update = True
                    return operand
            return new_expr

        walker.expr_handlers[DirtyExpression] = _handle_DirtyExpression
        walker.expr_handlers[Reinterpret] = _handle_Reinterpret
        walker.stmt_handlers[DirtyStatement] = _handle_DirtyStatement

        updated = False
        for node in self.func_graph.nodes():
            # rewrite the current version of the block: an earlier step of this round may have replaced it already,
            # and keying the result by the graph node is what the other steps expect
            block = self.blocks.get(node, node)
            any_update = False
            new_block = walker.walk(block)
            if any_update:
                self.blocks[node] = new_block
                updated = True

        # The handlers refer to the walker.
        walker.expr_handlers.clear()
        walker.stmt_handlers.clear()
        return updated

    #
    # Util functions
    #

    @staticmethod
    def _statement_has_call_exprs(stmt: Statement) -> bool:
        try:
            _HAS_CALL_EXPRS_WALKER.walk_statement(stmt)
        except HasCallNotification:
            return True
        return False

    @staticmethod
    def _expression_has_call_exprs(expr: Expression) -> bool:
        try:
            _HAS_CALL_EXPRS_WALKER.walk_expression(expr)
        except HasCallNotification:
            return True
        return False

    @staticmethod
    def _exprs_contain_vvar(exprs: Iterable[Expression], vvar_ids: set[int]) -> bool:
        def _handle_VirtualVariable(expr_idx, expr, stmt_idx, stmt, block):  # pylint:disable=unused-argument
            if expr.varid in vvar_ids:
                raise HasVVarNotification

        walker = AILBlockViewer()
        walker.expr_handlers[VirtualVariable] = _handle_VirtualVariable

        for expr in exprs:
            try:
                walker.walk_expression(expr)
            except HasVVarNotification:
                return True
        return False

    @staticmethod
    def _statement_uses_ref_vvar(stmt: Statement, vvar_id: int) -> bool:
        def _handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block):  # pylint:disable=unused-argument
            if (
                expr.op == UnaryOpKind.Reference
                and isinstance(expr.operand, VirtualVariable)
                and expr.operand.varid == vvar_id
            ):
                raise HasRefVVarNotification

        walker = AILBlockViewer()
        walker.expr_handlers[UnaryOp] = _handle_UnaryOp
        try:
            walker.walk_statement(stmt)
        except HasRefVVarNotification:
            return True

        return False


AnalysesHub.register_default("AILSimplifier", AILSimplifier)
