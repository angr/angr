"""
Drivers that run the peephole optimizations over the expressions and statements of an AIL block.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from types import FunctionType
from typing import TYPE_CHECKING

from angr import ailment
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .peephole_optimizations import PeepholeOptimizationExprBase, PeepholeOptimizationMultiStmtBase

if TYPE_CHECKING:
    from angr.ailment.block import Block

_l = logging.getLogger(name=__name__)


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

    def _leave_expr(
        self,
        expr_idx: int,
        expr: ailment.Expr.Expression,
        result: ailment.Expr.Expression,
        stmt_idx: int,
        stmt: ailment.Stmt.Statement | None,
        block,
    ) -> ailment.Expression:
        # the expr is processed; now optimize the result
        expr = result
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
