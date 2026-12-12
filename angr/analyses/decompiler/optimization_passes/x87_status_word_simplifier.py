from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping

import networkx

from angr.ailment.block import Block
from angr.ailment.block_walker import AILBlockRewriter, AILBlockViewer
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Call,
    Convert,
    DirtyExpression,
    Expression,
    Load,
    MultiStatementExpression,
    Phi,
    Register,
    UnaryOp,
    VEXCCallExpression,
    VirtualVariable,
)
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, Statement, Store
from angr.analyses.decompiler.peephole_optimizations.x87_cmpf import X87CmpF
from angr.rustylib.ailment import UsesDefs, block_fp_source_stmts  # pylint:disable=import-error
from angr.utils.ail import BlockDefs, GraphVVarDefs, has_call
from angr.utils.ssa import get_dirty_exprs

from .optimization_pass import OptimizationPass, OptimizationPassStage

_BlockKey = tuple[int, int | None]
_StmtKey = tuple[_BlockKey, int]


class _LoadCollector(AILBlockViewer):
    """Collects the AIL indices of the Loads of a block."""

    def __init__(self):
        super().__init__()
        self.found: set[int] = set()

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.idx is not None:
            self.found.add(expr.idx)
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)


class _LocalExprCollector(AILBlockViewer):
    """Collects the sub-expressions whose value depends on where they are evaluated."""

    def __init__(self):
        super().__init__()
        self.found: list[Expression] = []

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self.found.append(expr)

    def _handle_Register(
        self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found.append(expr)

    def _handle_Call(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self.found.append(expr)

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found.append(expr)

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found.append(expr)

    def _handle_MultiStatementExpression(
        self, expr_idx: int, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found.append(expr)


def _local_exprs(expr: Expression) -> list[Expression]:
    collector = _LocalExprCollector()
    collector.walk_expression(expr)
    return collector.found


def _valid_in_place_of(new: Expression, old: Expression, available: list[Expression]) -> bool:
    """
    The rewrite copies the operands of a comparison from its source statement. Loads, calls, raw registers and the
    like are only valid in the rewritten expression if the replaced expression already holds them, or if they are in
    `available`.
    """
    new_local = _local_exprs(new)
    if not new_local:
        return True
    old_local = _local_exprs(old)
    return all(any(n.likes(o) for o in old_local) or any(n.likes(a) for a in available) for n in new_local)


def _may_write(stmt: Statement) -> bool:
    """
    Check if `stmt` may change the memory or the registers. Labels, jumps and assignments to vvars do not, unless they
    hold a call.
    """
    if isinstance(stmt, Label):
        return False
    if isinstance(stmt, Assignment):
        if not isinstance(stmt.dst, VirtualVariable):
            return True
    elif not isinstance(stmt, (Jump, ConditionalJump)):
        return True
    return has_call(stmt) or bool(get_dirty_exprs(stmt))


class _StatusWordRewriter(AILBlockRewriter):
    """
    Rewrites the expressions of some statements of a block with X87CmpF over whole-function definitions. The outermost
    expression that X87CmpF rewrites wins, so a combination of status word tests becomes one comparison.
    """

    def __init__(
        self,
        x87_cmpf: X87CmpF,
        graph_defs: GraphVVarDefs,
        graph: networkx.DiGraph[Block],
        blocks: Mapping[_BlockKey, Block],
    ):
        super().__init__(update_block=False)
        self._x87_cmpf = x87_cmpf
        self._graph_defs = graph_defs
        self._graph = graph
        self._blocks = blocks
        self._block_key: _BlockKey = (0, None)
        self._stmt_sources: Mapping[int, set[_StmtKey]] = {}
        self._block_defs = BlockDefs()
        self._vvar_defs: Mapping[int, Expression] = {}
        self._block_loads: set[int] = set()
        self._available: dict[int, list[Expression]] = {}
        self._write_idxs: dict[_BlockKey, list[int]] = {}
        self._depth = 0
        self._stmt_idx = 0
        self.rewrites = 0

    def rewrite(self, block: Block, stmt_sources: Mapping[int, set[_StmtKey]]) -> Block:
        """
        :param stmt_sources: The statements of the block to rewrite, each with the source statements that reach it.
        """
        self._block_key = block.addr, block.idx
        self._stmt_sources = stmt_sources
        self._block_defs = BlockDefs(block.statements, all_defs=self._graph_defs)
        self._vvar_defs = self._block_defs.vvar_defs()
        loads = _LoadCollector()
        loads.walk(block)
        self._block_loads = loads.found
        self._available = {}
        return self.walk(block)

    def _writes_in(self, key: _BlockKey, start: int, end: int | None = None) -> bool:
        """Check if a statement of the block in [start, end) may change the memory or the registers."""
        idxs = self._write_idxs.get(key)
        if idxs is None:
            idxs = [i for i, stmt in enumerate(self._blocks[key].statements) if _may_write(stmt)]
            self._write_idxs[key] = idxs
        return any(start <= i and (end is None or i < end) for i in idxs)

    def _writes_between(self, source: _StmtKey, stmt_idx: int) -> bool:
        """
        Check if a statement that may change the memory or the registers runs after the last run of the source
        statement and before the statement at `stmt_idx` of the current block. A source statement dominates the
        statements that it reaches.
        """
        source_key, source_idx = source
        if source_key == self._block_key and source_idx < stmt_idx:
            return self._writes_in(source_key, source_idx + 1, stmt_idx)
        if self._writes_in(self._block_key, 0, stmt_idx):
            return True
        # a loop may lead back to the current block, so we do not mark the current block as seen
        seen: set[_BlockKey] = set()
        queue = list(self._graph.predecessors(self._blocks[self._block_key]))
        while queue:
            block = queue.pop()
            key = block.addr, block.idx
            if key in seen:
                continue
            seen.add(key)
            if key == source_key:
                if self._writes_in(key, source_idx + 1):
                    return True
                continue
            if self._writes_in(key, 0):
                return True
            queue.extend(self._graph.predecessors(block))
        return False

    def _available_at(self, stmt_idx: int) -> list[Expression]:
        """
        The Loads and raw registers of the source statements that still hold the same value at `stmt_idx`. They hold
        the same value when nothing between the source statement and `stmt_idx` changes the memory or the registers.
        """
        if stmt_idx not in self._available:
            found: list[Expression] = []
            stale: list[Expression] = []
            for source in self._stmt_sources.get(stmt_idx, ()):
                source_key, source_idx = source
                stmt = self._blocks[source_key].statements[source_idx]
                collector = _LocalExprCollector()
                collector.walk_statement(stmt)
                exprs = [e for e in collector.found if isinstance(e, (Load, Register))]
                if not exprs:
                    continue
                if source == (self._block_key, stmt_idx):
                    found.extend(exprs)
                elif _may_write(stmt) or self._writes_between(source, stmt_idx):
                    stale.extend(exprs)
                else:
                    found.extend(exprs)
            # another source statement may hold the same Load with an older value
            self._available[stmt_idx] = [e for e in found if not any(e.likes(o) for o in stale)]
        return self._available[stmt_idx]

    def _handle_stmt(self, stmt_idx: int, stmt: Statement, block: Block | None) -> Statement:
        # statements nested in a MultiStatementExpression belong to the enclosing statement
        if self._depth == 0:
            if stmt_idx not in self._stmt_sources:
                return stmt
            self._stmt_idx = stmt_idx
        self._depth += 1
        try:
            return super()._handle_stmt(stmt_idx, stmt, block)
        finally:
            self._depth -= 1

    def _try(self, expr: Expression, stmt_idx: int, block: Block | None) -> Expression | None:
        if isinstance(expr, (BinaryOp, UnaryOp)):
            if expr.op not in X87CmpF.expr_ops:
                return None
        elif isinstance(expr, Convert):
            if expr.to_bits != 1:
                return None
        elif not isinstance(expr, ITE):
            return None
        r = self._x87_cmpf.optimize(
            expr,
            stmt_idx=stmt_idx,
            block=block,
            block_defs=self._block_defs,
            vvar_defs=self._vvar_defs,
            block_loads=self._block_loads,
        )
        if r is None or r.bits != expr.bits or not _valid_in_place_of(r, expr, self._available_at(self._stmt_idx)):
            return None
        self.rewrites += 1
        return r

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        if (r := self._try(expr, stmt_idx, block)) is not None:
            return r
        new_expr = super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
        if new_expr is not expr and (r := self._try(new_expr, stmt_idx, block)) is not None:
            # the rewritten operands may fold together, e.g., a < b || isunordered(a, b)
            return r
        return new_expr


class X87StatusWordSimplifier(OptimizationPass):
    """
    Rewrites tests of x87 status words, fxam classifications and comparison flags into float comparisons and
    classification tests. Starts from the statements with a CmpF, fxam, fprem or C2 boolean source, or a float
    comparison or NaN test, and follows the vvars they define to every use. The uses are rewritten by X87CmpF, which
    sees through the definitions of the whole function.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_SSA_LEVEL1_TRANSFORMATION
    NAME = "Simplify x87 status word tests"
    DESCRIPTION = (__doc__ or "").strip()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rewrites = 0
        self.analyze()

    def _check(self):
        seeds: list[tuple[Block, int]] = []
        for block in self._graph:
            seeds.extend((block, stmt_idx) for stmt_idx, _ in block_fp_source_stmts(block))
        if not seeds:
            return False, None
        return True, {"seeds": seeds}

    def _analyze(self, cache=None):
        assert cache is not None
        blocks: list[Block] = list(self._graph)
        blocks_by_key: dict[_BlockKey, Block] = {(block.addr, block.idx): block for block in blocks}
        uses = UsesDefs(blocks).all_vvar_uses()

        # the statements that each source statement reaches through vvars
        reached: dict[_BlockKey, dict[int, set[_StmtKey]]] = defaultdict(dict)
        worklist: list[tuple[Block, int, _StmtKey]] = [
            (block, stmt_idx, ((block.addr, block.idx), stmt_idx)) for block, stmt_idx in cache["seeds"]
        ]
        while worklist:
            block, stmt_idx, source = worklist.pop()
            sources = reached[block.addr, block.idx].setdefault(stmt_idx, set())
            if source in sources:
                continue
            sources.add(source)
            stmt = block.statements[stmt_idx]
            if isinstance(stmt, Store):
                # a later Load of the block may read the stored value
                worklist.extend((block, i, source) for i in range(stmt_idx + 1, len(block.statements)))
                continue
            if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)):
                continue
            if isinstance(stmt.src, Phi):
                # the evaluation does not see through phis
                continue
            for _, loc in uses.get(stmt.dst.varid, ()):
                use_block = blocks_by_key.get((loc.addr, loc.block_idx))
                if use_block is not None:
                    worklist.append((use_block, loc.stmt_idx, source))

        graph_defs = GraphVVarDefs(self._graph, portable=False)
        x87_cmpf = X87CmpF(self.project, self.kb, self.manager, func_addr=self._func.addr)
        rewriter = _StatusWordRewriter(x87_cmpf, graph_defs, self._graph, blocks_by_key)
        updates: list[tuple[Block, Block]] = []
        for key, stmt_sources in reached.items():
            block = blocks_by_key[key]
            new_block = rewriter.rewrite(block, stmt_sources)
            if new_block is not block:
                updates.append((block, new_block))
        # update after rewriting every block, so that each rewrite sees the original definitions
        for block, new_block in updates:
            self._update_block(block, new_block)
        self.rewrites = rewriter.rewrites
