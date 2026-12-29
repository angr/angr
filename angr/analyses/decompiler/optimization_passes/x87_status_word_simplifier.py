from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence

import networkx

from angr.ailment.block import Block
from angr.ailment.block_walker import AILBlockRewriter, AILBlockViewer, _ExprHandled
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    DirtyExpression,
    Expression,
    Extract,
    Insert,
    Load,
    MultiStatementExpression,
    Phi,
    Register,
    UnaryOp,
    UnaryOpKind,
    VEXCCallExpression,
    VirtualVariable,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, Statement, Store
from angr.ailment.utils import is_lsb_extract, is_lsb_overwrite
from angr.analyses.decompiler.x87_fsw import (
    LOGIC_OPS,
    LoadResolver,
    evaluate_over_fsw,
    fsw_predicate,
    ordered_eq,
    resolve_vvar,
    simplify_fp_logic,
    store_forwarder,
)
from angr.rustylib.ailment import UsesDefs, block_fp_source_stmts  # pylint:disable=import-error
from angr.utils.ail import BlockDefs, GraphVVarDefs, has_call
from angr.utils.ssa import get_dirty_exprs

from .optimization_pass import OptimizationPass, OptimizationPassStage

_BlockKey = tuple[int, int | None]
_StmtKey = tuple[_BlockKey, int]


_STATUS_WORD_TEST_OPS = frozenset(
    {*LOGIC_OPS, BinaryOpKind.CmpUN, BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE, UnaryOpKind.IsNaN, UnaryOpKind.Not}
)


def _match_masked_cmpf(expr: Expression, mask: int, vvar_defs: Mapping[int, Expression]) -> Sequence[Expression] | None:
    """
    Match `CmpF(a, b) & mask`, which may be widened to 64 bits or truncated to 8 bits on AMD64.

    :return: The operands of the CmpF, or None.
    """
    expr = resolve_vvar(expr, vvar_defs)
    if isinstance(expr, Convert):
        expr = resolve_vvar(expr.operand, vvar_defs)
    if not (
        isinstance(expr, BinaryOp)
        and expr.op == BinaryOpKind.And
        and isinstance(expr.operands[1], Const)
        and expr.operands[1].value == mask
    ):
        return None
    cmpf = resolve_vvar(expr.operands[0], vvar_defs)
    if isinstance(cmpf, BinaryOp) and cmpf.op == BinaryOpKind.CmpF:
        return cmpf.operands
    return None


def _match_masked_and_shifted(
    masked: Expression, shifted: Expression, vvar_defs: Mapping[int, Expression]
) -> tuple[Sequence[Expression], Sequence[Expression]] | None:
    """
    Match `CmpF & 0x45` as `masked` and `(CmpF & 0x45) >> 6` as `shifted`, which may be truncated on AMD64.

    :return: The operands of the two CmpFs, or None.
    """
    cmpf_ops_masked = _match_masked_cmpf(masked, 0x45, vvar_defs)
    if cmpf_ops_masked is None:
        return None
    if isinstance(shifted, Convert):
        shifted = resolve_vvar(shifted.operand, vvar_defs)
    if not (
        isinstance(shifted, BinaryOp)
        and shifted.op == BinaryOpKind.Shr
        and isinstance(shifted.operands[1], Const)
        and shifted.operands[1].value == 6
    ):
        return None
    cmpf_ops_shifted = _match_masked_cmpf(shifted.operands[0], 0x45, vvar_defs)
    if cmpf_ops_shifted is None:
        return None
    return cmpf_ops_masked, cmpf_ops_shifted


def _match_not_gt_pattern(expr: Expression, vvar_defs: Mapping[int, Expression]) -> Sequence[Expression] | None:
    """
    Match `(CmpF(a, b) & 0x45 | (CmpF(a, b) & 0x45) >> 6) & 1`.

    :return: The operands of the CmpF, or None.
    """
    if not (
        isinstance(expr, BinaryOp)
        and expr.op == BinaryOpKind.And
        and isinstance(expr.operands[1], Const)
        and expr.operands[1].value == 1
    ):
        return None
    or_expr = resolve_vvar(expr.operands[0], vvar_defs)
    if not (isinstance(or_expr, BinaryOp) and or_expr.op == BinaryOpKind.Or):
        return None
    masked = resolve_vvar(or_expr.operands[0], vvar_defs)
    shifted = resolve_vvar(or_expr.operands[1], vvar_defs)
    result = _match_masked_and_shifted(masked, shifted, vvar_defs)
    if result is None:
        result = _match_masked_and_shifted(shifted, masked, vvar_defs)
    if result is None:
        return None
    cmpf_ops_left, cmpf_ops_right = result
    if not (cmpf_ops_left[0].likes(cmpf_ops_right[0]) and cmpf_ops_left[1].likes(cmpf_ops_right[1])):
        return None
    return cmpf_ops_left


def _match_bit_extraction(expr: Expression, mask: int, shift: int) -> Sequence[Expression] | None:
    """
    Match `(CmpF(a, b) & mask) >> shift & 1`.

    :return: The operands of the CmpF, or None.
    """
    if not (
        isinstance(expr, BinaryOp)
        and expr.op == BinaryOpKind.And
        and isinstance(expr.operands[1], Const)
        and expr.operands[1].value == 1
    ):
        return None
    shifted = expr.operands[0]
    if not (
        isinstance(shifted, BinaryOp)
        and shifted.op == BinaryOpKind.Shr
        and isinstance(shifted.operands[1], Const)
        and shifted.operands[1].value == shift
    ):
        return None
    return _match_masked_cmpf(shifted.operands[0], mask, {})


def _match_double_masked_cmpf(expr: Expression, outer_mask: int, inner_mask: int) -> Sequence[Expression] | None:
    """
    Match `(CmpF(a, b) & inner_mask) & outer_mask`, which is how the AMD64 ccall rewriter extracts a bit.

    :return: The operands of the CmpF, or None.
    """
    if not (
        isinstance(expr, BinaryOp)
        and expr.op == BinaryOpKind.And
        and isinstance(expr.operands[1], Const)
        and expr.operands[1].value == outer_mask
    ):
        return None
    return _match_masked_cmpf(expr.operands[0], inner_mask, {})


def _ieee_eq_of_status_bits(expr: ITE, manager: Manager) -> Expression | None:
    """
    Match `ITE((CmpF & 0x45) >> 6 & 1 == 0, 0, !((CmpF & 0x45) >> 2 & 1))`, which is how GCC tests that two floats
    are equal and ordered, and rewrite it into `a == b`.
    """
    cond = expr.cond
    if not (
        isinstance(expr.iftrue, Const)
        and expr.iftrue.value == 0
        and isinstance(cond, BinaryOp)
        and cond.op == BinaryOpKind.CmpEQ
        and isinstance(cond.operands[1], Const)
        and cond.operands[1].value == 0
    ):
        return None
    cond_operand = cond.operands[0]
    if isinstance(cond_operand, Extract) and is_lsb_extract(cond_operand):
        cond_operand = cond_operand.base
    bit6_cmpf = _match_bit_extraction(cond_operand, 0x45, 6)
    if bit6_cmpf is None:
        return None

    # The parity test may be zero-extended, e.g., Conv(64->32, Insert(0, 0, Conv(1->8, ...))) on AMD64 at -O0
    iffalse = expr.iffalse
    for _ in range(4):
        if isinstance(iffalse, Convert):
            iffalse = iffalse.operand
        elif isinstance(iffalse, Insert) and is_lsb_overwrite(iffalse):
            iffalse = iffalse.value
        elif isinstance(iffalse, Extract) and is_lsb_extract(iffalse):
            iffalse = iffalse.base
        else:
            break
    if not (
        isinstance(iffalse, BinaryOp)
        and iffalse.op == BinaryOpKind.CmpEQ
        and isinstance(iffalse.operands[1], Const)
        and iffalse.operands[1].value == 0
    ):
        return None
    bit2_cmpf = _match_bit_extraction(iffalse.operands[0], 0x45, 2)
    if bit2_cmpf is None:
        bit2_cmpf = _match_double_masked_cmpf(iffalse.operands[0], 0x4, 0x45)
    if bit2_cmpf is None:
        return None
    if not (bit6_cmpf[0].likes(bit2_cmpf[0]) and bit6_cmpf[1].likes(bit2_cmpf[1])):
        return None
    return ordered_eq(expr, bit6_cmpf[0], bit6_cmpf[1], manager)


def _compare_status_word_to_const(
    expr: BinaryOp, const_val: float, vvar_defs: Mapping[int, Expression]
) -> Expression | None:
    """Rewrite the comparisons of `CmpF(a, b) & 0x45` to a constant that GCC emits most often."""
    is_eq = expr.op == BinaryOpKind.CmpEQ
    if const_val in (0, 1):
        # ((CmpF & 0x45 | (CmpF & 0x45) >> 6) & 1) is 1 unless a > b
        operands = _match_not_gt_pattern(expr.operands[0], vvar_defs)
        if operands is not None and all(o.bits for o in operands):
            op = BinaryOpKind.CmpLEF if is_eq == (const_val == 1) else BinaryOpKind.CmpGTF
            return BinaryOp(expr.idx, op, list(operands), False, **expr.tags)
    if const_val in (0, 0x40):
        operands = _match_masked_cmpf(expr.operands[0], 0x45, vvar_defs)
        if operands is not None:
            if const_val == 0:
                op = BinaryOpKind.CmpGTF if is_eq else BinaryOpKind.CmpLEF
            else:
                op = BinaryOpKind.CmpEQF if is_eq else BinaryOpKind.CmpNEF
            return BinaryOp(expr.idx, op, list(operands), False, **expr.tags)
    return None


def _status_word_predicate(
    expr: Expression,
    manager: Manager,
    vvar_defs: Mapping[int, Expression],
    tmp_defs: dict[int, Expression] | None,
    load_resolver: LoadResolver | None,
) -> Expression | None:
    if isinstance(expr, Convert):
        if expr.to_bits != 1 or expr.from_type != Convert.TYPE_INT:
            return None
        # a truncation to a boolean, e.g., of an NZCV value shifted to its tested bit
        table = evaluate_over_fsw([expr], vvar_defs, load_resolver, tmp_defs, fp_compare_leaves=True)
        if table is None:
            return None
        true_set = table.true_set(lambda vals: vals[0] == 1)
        return fsw_predicate(table, true_set, expr.idx, manager, 1, expr.tags.copy())
    if isinstance(expr, ITE) and (r := _ieee_eq_of_status_bits(expr, manager)) is not None:
        return r
    r = simplify_fp_logic(expr, manager, vvar_defs, tmp_defs)
    if r is not None or not isinstance(expr, BinaryOp):
        return r

    if expr.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
        const = expr.operands[1]
        if not isinstance(const, Const):
            return None
        const_val = const.value
        if (r := _compare_status_word_to_const(expr, const_val, vvar_defs)) is not None:
            return r
        if not isinstance(const_val, int):
            return None
        # We evaluate the tested value for each outcome of the source, which sees through fnstsw and sahf
        table = evaluate_over_fsw([expr.operands[0]], vvar_defs, load_resolver, tmp_defs, fp_compare_leaves=True)
        if table is None:
            return None
        is_eq = expr.op == BinaryOpKind.CmpEQ
        true_set = table.true_set(lambda vals: (vals[0] == const_val) == is_eq)
        return fsw_predicate(table, true_set, expr.idx, manager, expr.bits, expr.tags.copy())

    if expr.op == BinaryOpKind.And and isinstance(expr.operands[1], Const) and expr.operands[1].value in (1, 4, 0x40):
        # a test of one bit
        table = evaluate_over_fsw([expr], vvar_defs, load_resolver, tmp_defs, fp_compare_leaves=True)
        if table is None or any(vals[0] not in (0, 1) for vals in table.values.values()):
            return None
        true_set = table.true_set(lambda vals: vals[0] == 1)
        return fsw_predicate(table, true_set, expr.idx, manager, expr.bits, expr.tags.copy())
    return None


def simplify_status_word_test(
    expr: Expression,
    manager: Manager,
    vvar_defs: Mapping[int, Expression],
    tmp_defs: dict[int, Expression] | None = None,
    load_resolver: LoadResolver | None = None,
) -> Expression | None:
    """
    Rewrite a test of an x87 status word, an fxam classification or comparison flags into a float comparison or a
    classification test, e.g., `(CmpF(a, b) & 0x45) == 0x40` into `a == b`. Combinations of float comparisons and
    NaN tests are folded as well.

    :param vvar_defs:       The VirtualVariable definitions to see through.
    :param tmp_defs:        The Tmp definitions to see through.
    :param load_resolver:   Returns the expression that a Load reads, e.g., a status word that is stored earlier.
    :return:                The new expression of the same width, or None.
    """
    r = _status_word_predicate(expr, manager, vvar_defs, tmp_defs, load_resolver)
    if r is None or r.bits == expr.bits:
        return r
    if r.bits != 1:
        return None
    # a predicate in place of a wider test, e.g., of an 8-bit setcc value
    if isinstance(r, Const):
        return Const(r.idx, r.value, expr.bits, **r.tags)
    return Convert(manager.next_atom(), 1, expr.bits, False, r, **expr.tags)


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
    Rewrites the status word tests in some statements of a block over whole-function definitions. The outermost
    expression that can be rewritten wins, so a combination of status word tests becomes one comparison.
    """

    def __init__(
        self,
        manager: Manager,
        graph_defs: GraphVVarDefs,
        graph: networkx.DiGraph[Block],
        blocks: Mapping[_BlockKey, Block],
    ):
        super().__init__(update_block=False)
        self._manager = manager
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
        load_resolver = None
        if isinstance(expr, (BinaryOp, UnaryOp)):
            if expr.op not in _STATUS_WORD_TEST_OPS:
                return None
        elif isinstance(expr, Convert):
            if expr.to_bits != 1:
                return None
        elif not isinstance(expr, ITE):
            return None
        if block is not None and not isinstance(expr, UnaryOp):
            load_resolver = self._load_resolver(block, stmt_idx)
        r = simplify_status_word_test(expr, self._manager, self._vvar_defs, self._block_defs.tmps, load_resolver)
        if r is None or r.bits != expr.bits or not _valid_in_place_of(r, expr, self._available_at(self._stmt_idx)):
            return None
        self.rewrites += 1
        return r

    def _load_resolver(self, block: Block, stmt_idx: int) -> LoadResolver:
        """
        Resolve a Load of the current block to the data of an earlier Store in the block. The definitions may hold
        Loads of other blocks, which we do not resolve.
        """
        forward = store_forwarder(block.statements, stmt_idx, self._block_defs.stmt_has_call)
        block_loads = self._block_loads

        def resolve(load: Load) -> Expression | None:
            return forward(load) if load.idx is not None and load.idx in block_loads else None

        return resolve

    def _enter_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression | _ExprHandled:
        if (r := self._try(expr, stmt_idx, block)) is not None:
            return _ExprHandled(r)
        return expr

    def _leave_expr(
        self,
        expr_idx: int,
        expr: Expression,
        result: Expression,
        stmt_idx: int,
        stmt: Statement | None,
        block: Block | None,
    ) -> Expression:
        if result is not expr and (r := self._try(result, stmt_idx, block)) is not None:
            # the rewritten operands may fold together, e.g., a < b || isunordered(a, b)
            return r
        return result


class X87StatusWordSimplifier(OptimizationPass):
    """
    Rewrites tests of x87 status words, fxam classifications and comparison flags into float comparisons and
    classification tests. Starts from the statements with a CmpF, fxam, fprem or C2 boolean source, or a float
    comparison or NaN test, and follows the vvars they define to every use. The uses are rewritten by
    `simplify_status_word_test` with the definitions of the whole function.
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
        rewriter = _StatusWordRewriter(self.manager, graph_defs, self._graph, blocks_by_key)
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
