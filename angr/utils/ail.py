from __future__ import annotations

from collections import ChainMap
from collections.abc import Iterator, Mapping, Sequence
from typing import TYPE_CHECKING

from angr.ailment import AILBlockRewriter, AILBlockViewer, UnaryOp, UnaryOpKind
from angr.ailment.block import Block
from angr.ailment.expression import (
    ITE,
    BasePointerOffset,
    BinaryOp,
    BinaryOpKind,
    Call,
    ComboRegister,
    Const,
    Convert,
    DirtyExpression,
    Expression,
    Extract,
    FunctionLikeMacro,
    Insert,
    IRegister,
    Load,
    MultiStatementExpression,
    Phi,
    Register,
    Reinterpret,
    StackBaseOffset,
    StringLiteral,
    Tmp,
    VEXCCallExpression,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import CAS, Assignment, ConditionalJump, Statement, Store
from angr.rustylib.ailment import Statement as _RustStatement  # pylint:disable=import-error,no-name-in-module

if TYPE_CHECKING:
    import networkx

    from angr.analyses.s_reaching_definitions import SRDAModel


# dirty helpers lifted from VEX Dirty statements that are pure functions of their operands and memory
_PURE_DIRTY_HELPERS = frozenset({"x86g_dirtyhelper_loadF80le", "amd64g_dirtyhelper_loadF80le"})


class BlockDefs:
    """Same-block definition maps: VirtualVariable id and Tmp index -> defining expression (last assignment wins)."""

    __slots__ = ("all_defs", "stmt_has_call", "tmps", "vvars")

    def __init__(self, statements: Sequence[Statement] = (), all_defs: GraphVVarDefs | None = None):
        self.vvars: dict[int, Expression] = {}
        self.tmps: dict[int, Expression] = {}
        # by statement index; memo for scans that must stop at calls
        self.stmt_has_call: dict[int, bool] = {}
        # whole-graph definitions, consulted after the block-local ones
        self.all_defs = all_defs
        for stmt in statements:
            if isinstance(stmt, Assignment):
                if isinstance(stmt.dst, VirtualVariable):
                    self.vvars[stmt.dst.varid] = stmt.src
                elif isinstance(stmt.dst, Tmp):
                    self.tmps[stmt.dst.tmp_idx] = stmt.src

    @staticmethod
    def of(block: Block | None, block_defs: BlockDefs | None = None) -> BlockDefs:
        """Return the precomputed defs when the caller passed them, otherwise build them for block."""
        if block_defs is not None:
            return block_defs
        return BlockDefs(block.statements if block is not None else ())

    def vvar_defs(self, reg_offsets: frozenset[int] | None = None) -> Mapping[int, Expression]:
        """
        VirtualVariable definitions: block-local first, then the unique whole-graph ones (if available), optionally
        limited to the register vvars at ``reg_offsets``.
        """
        if self.all_defs is None:
            return self.vvars
        return ChainMap(self.vvars, self.all_defs if reg_offsets is None else self.all_defs.restrict(reg_offsets))


class _TmpInliner(AILBlockRewriter):
    """Substitute Tmps by their definitions; ``unresolved`` is set when a Tmp has none (or the chain is too deep)."""

    MAX_DEPTH = 16

    def __init__(self, tmps: dict[int, Expression]):
        super().__init__(update_block=False)
        self._tmps = tmps
        self._depth = 0
        self.unresolved = False

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        src = self._tmps.get(expr.tmp_idx)
        if src is None or self._depth >= self.MAX_DEPTH:
            self.unresolved = True
            return expr
        self._depth += 1
        try:
            return self._handle_expr(0, src, stmt_idx, stmt, block)
        finally:
            self._depth -= 1


class _BlockBoundFinder(AILBlockViewer):
    """Finds sub-expressions whose value is only meaningful where they are evaluated (memory, calls, ...)."""

    def __init__(self):
        super().__init__()
        self.found = False

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self.found = True

    def _handle_Register(
        self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found = True

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self.found = True

    def _handle_Call(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self.found = True

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found = True

    def _handle_MultiStatementExpression(
        self, expr_idx: int, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.found = True

    def _handle_Phi(self, expr_idx: int, expr: Phi, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self.found = True


class GraphVVarDefs(Mapping[int, Expression]):
    """
    VirtualVariable id -> defining expression for the vvars that are defined exactly once in an AIL graph, by
    something other than a phi. The defining block's Tmps are inlined; definitions that still depend on where they are
    evaluated (memory loads, calls, leftover Tmps, raw registers) are left out, so every expression returned is valid in
    any block the vvar is used in. Built on first lookup.

    With `portable=False`, the definitions that depend on where they are evaluated are kept (leftover Tmps excepted).
    Use it to reason about the value of a vvar, not to copy its definition elsewhere.
    """

    __slots__ = (
        "_deflocs",
        "_defs",
        "_frame_info",
        "_graph",
        "_multi",
        "_philocs",
        "_phis",
        "_portable",
        "_resolved",
        "_stmt_pos",
        "bool_value_memo",
        "known_bits_memo",
        "phi_known_bits",
    )

    def __init__(self, graph: networkx.DiGraph, portable: bool = True):
        self._graph = graph
        self._portable = portable
        # varid -> (definition, Tmp definitions of its block, register offset of the vvar or None)
        self._defs: dict[int, tuple[Expression, dict[int, Expression], int | None]] | None = None
        self._resolved: dict[int, Expression | None] = {}
        # varid -> `(bits, source vvars)` of the vvars whose only definition is a phi. An undefined source is None.
        self._phis: dict[int, tuple[int, list[VirtualVariable | None]]] = {}
        # varid -> `(known zeros, known ones)`, which value-level analyses fill
        self.known_bits_memo: dict[int, tuple[int, int]] = {}
        # varid -> `(known zeros, known ones)` of the vvars defined by a phi
        self.phi_known_bits: dict[int, tuple[int, int]] | None = None
        # varid -> the defined value as a function of one boolean for SingleBoolToITE, or a failure marker
        self.bool_value_memo: dict[int, object] = {}
        # varid -> `(block, statement index)` of the definitions in `_defs`
        self._deflocs: dict[int, tuple[Block, int]] = {}
        # varid -> `(block, statement index, source blocks)` of the phis in `_phis`
        self._philocs: dict[int, tuple[Block, int, list[Block | None]]] = {}
        # ids of the vvars defined more than once
        self._multi: set[int] = set()
        self._frame_info = None
        # node -> id of each of its statements -> index
        self._stmt_pos: dict[Block, dict[int, int]] = {}

    def def_location(self, varid: int) -> tuple[Block, int] | None:
        self._build()
        return self._deflocs.get(varid)

    def phi_location(self, varid: int) -> tuple[Block, int] | None:
        """Return `(block, statement index)` of the phi that is the only definition of the vvar."""
        self._build()
        loc = self._philocs.get(varid)
        return None if loc is None else loc[:2]

    def on_every_path(self, loc: tuple[Block, int], block: Block, stmt_idx: int) -> bool:
        """Check whether every path from the function entry to `(block, stmt_idx)` runs through `loc`."""
        def_block, def_idx = loc
        if block is def_block and def_idx < stmt_idx:
            return True
        seen = {block}
        work = [block]
        while work:
            preds = list(self._graph.predecessors(work.pop()))
            if not preds:
                return False
            for pred in preds:
                if pred is not def_block and pred not in seen:
                    seen.add(pred)
                    work.append(pred)
        return True

    def stack_read_holds(self, vvar: VirtualVariable, block: Block, stmt_idx: int, frame_regs) -> bool:
        """
        Check whether the stack variable read at `(block, stmt_idx)` still holds the value from its definition or phi.
        The definition must be on every path to the read, and no statement in between may write the stack variable.
        """
        loc = self.def_location(vvar.varid) or self.phi_location(vvar.varid)
        return (
            frame_regs is not None
            and loc is not None
            and self.on_every_path(loc, block, stmt_idx)
            and not self.stack_read_clobbered(vvar, block, stmt_idx, frame_regs, phi=True)
        )

    def redefined(self, varid: int) -> bool:
        """Check whether the vvar has more than one definition, so the graph is not in SSA form for the vvar."""
        self._build()
        return varid in self._multi

    def phi_source_ends(self, varid: int) -> list[tuple[Block, int] | None]:
        """Return where each source of a phi in `phi_sources()` is read, which is the end of the source block."""
        self._build()
        return [None if b is None else (b, len(b.statements)) for b in self._philocs[varid][2]]

    def _frame_writes(self, frame_regs):
        """Return `(escape sites, wild writers, frame writes, nodes by key)` of the graph for `stack_read_clobbered`."""
        if self._frame_info is None:
            # pylint:disable=import-outside-toplevel
            from angr.analyses.decompiler.block_walkers import PURE_INTRINSIC_CALLS
            from angr.analyses.s_propagator import (
                _FLAG_HELPER_CALLS,
                _addr_region,
                _frame_addr,
                _FrameEscapeCollector,
            )

            collector = _FrameEscapeCollector(frame_regs, PURE_INTRINSIC_CALLS | _FLAG_HELPER_CALLS)
            sites: dict[Block, list[tuple[int, tuple[float, float]]]] = {}
            # statements that may write any slot whose address escaped
            writers: dict[Block, list[int]] = {}
            # `(statement index, start, end, full)` of the frame bytes that a statement writes.
            # `full` tells whether the statement writes all of `[start, end)` with its value.
            frame_writes: dict[Block, list[tuple[int, float, float, bool]]] = {}
            # `(varid, depth)` -> known bits of the register variables in store indices
            index_bits: dict[tuple[int, int], tuple[int, int]] = {}
            for block in self._graph.nodes():
                for idx, stmt in enumerate(block.statements):
                    collector.reset()
                    collector.walk_statement(stmt, block, idx)
                    for addr in collector.escaped:
                        # object bounds are unknown, so the address may reach its whole side of the frame base
                        for off in set(addr) - {None} or {None}:
                            sites.setdefault(block, []).append((idx, self._side(off, _addr_region)))
                    wild = collector.writes
                    if isinstance(stmt, (Store, CAS)):
                        addr = _frame_addr(stmt.addr, frame_regs)
                        if addr is not None:
                            size = stmt.size if isinstance(stmt, Store) else None
                            offsets = None if addr[0] is not None or size is None else self._frame_offsets(stmt.addr)
                            if offsets is None:
                                bound = None if size is None else self._indexed_region(stmt.addr, size, index_bits)
                                if bound is not None:
                                    regions = [(*bound, False)]
                                elif addr[0] is None:
                                    regions = [(*self._side(addr[1], _addr_region), False)]
                                else:
                                    regions = [(*_addr_region(addr, size), False)]
                            else:
                                regions = [(off, off + size, True) for off in offsets]
                            frame_writes.setdefault(block, []).extend((idx, *region) for region in regions)
                        elif not isinstance(stmt.addr, Const):
                            # the store goes through a pointer that may hold any escaped frame address
                            wild = True
                    elif (
                        isinstance(stmt, Assignment)
                        and isinstance(stmt.dst, VirtualVariable)
                        and stmt.dst.was_stack
                        and not isinstance(stmt.src, Phi)
                    ):
                        dst = stmt.dst
                        frame_writes.setdefault(block, []).append(
                            (idx, dst.stack_offset, dst.stack_offset + dst.size, True)
                        )
                    if wild:
                        writers.setdefault(block, []).append(idx)
            self._frame_info = (
                sites,
                writers,
                frame_writes,
                {(block.addr, block.idx): block for block in self._graph.nodes()},
            )
        return self._frame_info

    def stack_read_clobbered(
        self,
        vvar: VirtualVariable,
        use_block: Block,
        use_idx: int,
        frame_regs,
        phi: bool = False,
        start: tuple[Block, int] | None = None,
    ) -> bool:
        """
        Check whether a statement on some path from the definition of the stack variable to its read at
        `(use_block, use_idx)` may write the slot.
        A store to a frame address that overlaps the slot may write the slot, and so may the definition of a stack
        variable that overlaps the slot. A call or a store through a pointer may write the slot when a frame address
        on the same side of the frame base has escaped.
        When `phi` is True, a variable defined by a phi counts as defined at the phi.
        `start` is the `(block, statement index)` of a statement that replaces the definition as the beginning of the
        paths, which must be on every path to the read.
        """
        loc = start if start is not None else self.def_location(vvar.varid)
        if loc is None and phi and vvar.varid in self._philocs:
            loc = self._philocs[vvar.varid][:2]
        if loc is None:
            return True
        self._frame_writes(frame_regs)
        sites, writers, frame_writes, nodes = self._frame_info
        if not writers and not frame_writes:
            return False
        use_node = nodes.get((use_block.addr, use_block.idx))
        if use_node is None:
            return True
        if use_node is not use_block:
            # `use_block` is a rewritten copy of the node with statements removed or replaced. We place the read
            # before the first statement at or after the read that the node still holds.
            pos = self._stmt_pos.get(use_node)
            if pos is None:
                pos = self._stmt_pos[use_node] = {id(stmt): i for i, stmt in enumerate(use_node.statements)}
            use_idx = next(
                (pos[id(stmt)] for stmt in use_block.statements[use_idx:] if id(stmt) in pos), len(use_node.statements)
            )
        def_block, def_idx = loc
        lo, hi = vvar.stack_offset, vvar.stack_offset + vvar.size
        # writers between the definition and the read, plus writers after the read when a loop runs the read again
        between = []
        visited = set()
        queue = [(use_node, True)]
        while queue:
            block, initial = queue.pop()
            if initial:
                end = use_idx
            else:
                if block in visited:
                    continue
                visited.add(block)
                end = len(block.statements)
            start = def_idx + 1 if block is def_block else 0
            for i, wlo, whi, _ in frame_writes.get(block, ()):
                if start <= i < end and wlo < hi and lo < whi:
                    return True
            between += [(block, i) for i in writers.get(block, ()) if start <= i < end]
            if block is not def_block:
                queue.extend((pred, False) for pred in self._graph.predecessors(block))
        if not between:
            return False
        first_escape = {}
        for block, block_sites in sites.items():
            idxs = [idx for idx, (rlo, rhi) in block_sites if rlo < hi and lo < rhi]
            if idxs:
                first_escape[block] = min(idxs)
        if not first_escape:
            return False
        if any(first_escape.get(block, i + 1) <= i for block, i in between):
            return True
        # look for an escape in a block that can reach a writer
        seen = set()
        queue = [pred for block, _ in between for pred in self._graph.predecessors(block)]
        while queue:
            block = queue.pop()
            if block in seen:
                continue
            seen.add(block)
            if block in first_escape:
                return True
            queue.extend(self._graph.predecessors(block))
        return False

    def stack_slot_writers(
        self, vvar: VirtualVariable, use_block: Block, use_idx: int, frame_regs, may_write_frame=None
    ) -> list[tuple[Block, int]] | None:
        """
        Return the statements between the definition or phi of the stack variable and its read at
        `(use_block, use_idx)` that may write the slot. Each returned statement writes the whole slot with its own
        value, as a definition of the same slot or a store at exactly the offset and size of the slot.
        Return None when the slot may hold anything else. This happens with a partial write, a store whose reach
        covers the slot, a call or a store through a pointer after the address of the slot escaped, or a path to the
        read that misses the definition.
        `may_write_frame(block, idx, lo, hi)` tells whether a call or store may write the bytes `[lo, hi)` of the frame.
        """
        loc = self.def_location(vvar.varid) or self.phi_location(vvar.varid)
        if frame_regs is None or loc is None or not self.on_every_path(loc, use_block, use_idx):
            return None
        sites, writers, frame_writes, nodes = self._frame_writes(frame_regs)
        use_node = nodes.get((use_block.addr, use_block.idx))
        if use_node is not use_block:
            return None
        def_block, def_idx = loc
        lo, hi = vvar.stack_offset, vvar.stack_offset + vvar.size
        found: list[tuple[Block, int]] = []
        between = []
        visited = set()
        queue = [(use_node, True)]
        while queue:
            block, initial = queue.pop()
            if initial:
                end = use_idx
            else:
                if block in visited:
                    continue
                visited.add(block)
                end = len(block.statements)
            start = def_idx + 1 if block is def_block else 0
            for i, wlo, whi, exact in frame_writes.get(block, ()):
                if start <= i < end and wlo < hi and lo < whi:
                    if not (exact and (wlo, whi) == (lo, hi)):
                        return None
                    found.append((block, i))
            between += [
                (block, i)
                for i in writers.get(block, ())
                if start <= i < end and (may_write_frame is None or may_write_frame(block, i, lo, hi))
            ]
            if block is not def_block:
                queue.extend((pred, False) for pred in self._graph.predecessors(block))
        if between and self._escape_reaches(between, lo, hi, sites):
            return None
        return found

    def _escape_reaches(self, between, lo: int, hi: int, sites) -> bool:
        """Check whether an address of a slot overlapping `[lo, hi)` escapes before one of the writers in `between`."""
        first_escape = {}
        for block, block_sites in sites.items():
            idxs = [idx for idx, (rlo, rhi) in block_sites if rlo < hi and lo < rhi]
            if idxs:
                first_escape[block] = min(idxs)
        if not first_escape:
            return False
        if any(first_escape.get(block, i + 1) <= i for block, i in between):
            return True
        seen = set()
        queue = [pred for block, _ in between for pred in self._graph.predecessors(block)]
        while queue:
            block = queue.pop()
            if block in seen:
                continue
            seen.add(block)
            if block in first_escape:
                return True
            queue.extend(self._graph.predecessors(block))
        return False

    @staticmethod
    def _side(off: int | None, addr_region) -> tuple[float, float]:
        """
        Return the side of the frame base that an address at frame offset `off` may point into. `off` is None when
        the offset is unknown. The frame base is one past the last local and also the first incoming argument, so
        the frame base belongs to both sides.
        """
        return addr_region((None, off or None), None)

    def _indexed_region(
        self, addr: Expression, size: int, memo: dict[tuple[int, int], tuple[int, int]]
    ) -> tuple[int, int] | None:
        """
        Return the frame bytes that a store at a frame address plus an index may write, when the known bits of the
        index give a bound. An index whose top bit is clear writes nothing below the address that the index is added
        to. Return None when there is no bound.
        `memo` holds the bits of the register variables already walked, by the depth at which they were reached.
        """
        from angr.analyses.decompiler.peephole_optimizations.known_bits import (  # pylint:disable=import-outside-toplevel
            known_bits,
        )

        bits = addr.bits
        mask = (1 << bits) - 1

        def resolve(vvar: VirtualVariable, depth: int) -> tuple[int, int]:
            key = vvar.varid, depth
            found = memo.get(key)
            if found is None:
                src = None if vvar.was_stack else self.get(vvar.varid)
                found = memo[key] = (0, 0) if src is None or src.bits != vvar.bits else known_bits(src, resolve, depth)
            return found

        def split(expr: Expression) -> tuple[int | None, int] | None:
            # return `(frame offset including constant terms, largest sum of the other terms)`
            if isinstance(expr, StackBaseOffset):
                return expr.offset, 0
            if isinstance(expr, UnaryOp):
                if (
                    expr.op == UnaryOpKind.Reference
                    and isinstance(expr.operand, VirtualVariable)
                    and expr.operand.was_stack
                ):
                    return expr.operand.stack_offset, 0
                return None
            if expr.bits != bits:
                return None
            if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Add:
                a, b = (split(op) for op in expr.operands)
                if a is None or b is None or (a[0] is not None and b[0] is not None):
                    return None
                return (b[0] if a[0] is None else a[0]), a[1] + b[1]
            zeros, _ = known_bits(expr, resolve)
            return None, ~zeros & mask

        found = split(addr)
        if found is None or found[0] is None or found[1] >> (bits - 1):
            return None
        return found[0], found[0] + found[1] + size

    def _frame_offsets(self, addr: Expression) -> set[int] | None:
        """
        Return the frame offsets that an indexed frame address may take when its index is one of finitely many
        constants. We accept sums of constants, selects of constants, and register variables defined as sums or
        selects of constants. Return None when the offsets are unknown.
        """
        bits = addr.bits
        mask = (1 << bits) - 1

        def values(expr: Expression, seen: frozenset[int]) -> set[int] | None:
            if isinstance(expr, Const):
                return {expr.value_int & mask} if isinstance(expr.value, int) else None
            if isinstance(expr, StackBaseOffset):
                return {expr.offset & mask}
            if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Reference:
                operand = expr.operand
                if isinstance(operand, VirtualVariable) and operand.was_stack:
                    return {operand.stack_offset & mask}
                return None
            if expr.bits != bits:
                return None
            if isinstance(expr, ITE):
                t, f = values(expr.iftrue, seen), values(expr.iffalse, seen)
                return None if t is None or f is None else t | f
            if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
                a, b = (values(op, seen) for op in expr.operands)
                if a is None or b is None:
                    return None
                sign = 1 if expr.op == BinaryOpKind.Add else -1
                return {(x + sign * y) & mask for x in a for y in b}
            if isinstance(expr, VirtualVariable) and not expr.was_stack and expr.varid not in seen:
                src = self.get(expr.varid)
                if src is not None:
                    return values(src, seen | {expr.varid})
            return None

        found = values(addr, frozenset())
        if found is None:
            return None
        return {v - (1 << bits) if v >> (bits - 1) else v for v in found}

    def _build(self) -> dict[int, tuple[Expression, dict[int, Expression], int | None]]:
        if self._defs is None:
            defs: dict[int, tuple[Expression, dict[int, Expression], int | None] | None] = {}
            phis: dict[int, tuple[int, list[VirtualVariable | None]] | None] = {}
            nodes = {(block.addr, block.idx): block for block in self._graph.nodes()}
            for block in self._graph.nodes():
                tmps = BlockDefs(block.statements).tmps
                for idx, stmt in enumerate(block.statements):
                    if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                        dst = stmt.dst
                        if dst.varid in defs:
                            phis[dst.varid] = None
                            self._multi.add(dst.varid)
                        elif isinstance(stmt.src, Phi):
                            phis[dst.varid] = (dst.bits, [v for _, v in stmt.src.src_and_vvars])
                            self._philocs[dst.varid] = block, idx, [nodes.get(k) for k, _ in stmt.src.src_and_vvars]
                        # a second definition (even within one block) disqualifies the vvar
                        if dst.varid in defs or isinstance(stmt.src, Phi):
                            defs[dst.varid] = None
                        else:
                            reg = dst.oident if dst.category == VirtualVariableCategory.REGISTER else None
                            defs[dst.varid] = (stmt.src, tmps, reg)
                            self._deflocs[dst.varid] = block, idx
            self._defs = {varid: d for varid, d in defs.items() if d is not None}
            self._phis = {varid: srcs for varid, srcs in phis.items() if srcs is not None}
            # we only keep the locations of the unique definitions
            self._deflocs = {varid: loc for varid, loc in self._deflocs.items() if varid in self._defs}
            self._philocs = {varid: loc for varid, loc in self._philocs.items() if varid in self._phis}
        return self._defs

    def phi_sources(self) -> Mapping[int, tuple[int, list[VirtualVariable | None]]]:
        """Return a mapping from varid to `(bits, source vvars)` for the vvars whose only definition is a phi."""
        self._build()
        return self._phis

    def _resolve(self, varid: int) -> Expression | None:
        if varid in self._resolved:
            return self._resolved[varid]
        expr: Expression | None = None
        d = self._build().get(varid)
        if d is not None:
            src, tmps, _ = d
            inliner = _TmpInliner(tmps)
            src = inliner.walk_expression(src)
            if not inliner.unresolved:
                if self._portable:
                    finder = _BlockBoundFinder()
                    finder.walk_expression(src)
                    if not finder.found:
                        expr = src
                else:
                    expr = src
        self._resolved[varid] = expr
        return expr

    def value_def(self, varid: int) -> Expression | None:
        """
        Return the defining expression as written.
        The expression is only good for properties of the defined value such as known bits. Do not move the
        expression elsewhere.
        """
        d = self._build().get(varid)
        return None if d is None else d[0]

    def definition(self, varid: int) -> tuple[Expression, dict[int, Expression]] | None:
        """Return the defining expression as written and the Tmp definitions of its block."""
        d = self._build().get(varid)
        return None if d is None else (d[0], d[1])

    def register_offset(self, varid: int) -> int | None:
        d = self._build().get(varid)
        return None if d is None else d[2]

    def restrict(self, reg_offsets: frozenset[int]) -> Mapping[int, Expression]:
        """The definitions of the register vvars at the given offsets only."""
        return _RegisterVVarDefs(self, reg_offsets)

    def __getitem__(self, varid: int) -> Expression:
        expr = self._resolve(varid)
        if expr is None:
            raise KeyError(varid)
        return expr

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._resolve(varid) is not None

    def __iter__(self) -> Iterator[int]:
        return (varid for varid in self._build() if self._resolve(varid) is not None)

    def __len__(self) -> int:
        return sum(1 for _ in self)


class _RegisterVVarDefs(Mapping[int, Expression]):
    """A view of GraphVVarDefs limited to the register vvars at the given offsets (e.g., the flag registers)."""

    __slots__ = ("_defs", "_reg_offsets")

    def __init__(self, defs: GraphVVarDefs, reg_offsets: frozenset[int]):
        self._defs = defs
        self._reg_offsets = reg_offsets

    def _wanted(self, varid: int) -> bool:
        reg = self._defs.register_offset(varid)
        return reg is not None and reg in self._reg_offsets

    def __getitem__(self, varid: int) -> Expression:
        if not self._wanted(varid):
            raise KeyError(varid)
        return self._defs[varid]

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._wanted(varid) and varid in self._defs

    def __iter__(self) -> Iterator[int]:
        return (varid for varid in self._defs if self._wanted(varid))

    def __len__(self) -> int:
        return sum(1 for _ in self)


def dirty_has_side_effects(expr: DirtyExpression) -> bool:
    """
    A dirty helper lifted from a VEX Dirty statement (mfx is set) may write memory or guest state (FLDENV, FSTENV, ...)
    or observe the outside world (IN, RDTSC): it must survive even when its result is dead, and must neither be
    duplicated nor moved. Placeholders for unsupported operations and the 80-bit load are pure.
    """
    return expr.mfx is not None and expr.callee not in _PURE_DIRTY_HELPERS


_SIDE_EFFECT_FREE_ATOMS = (
    Const,
    VirtualVariable,
    Tmp,
    Register,
    ComboRegister,
    IRegister,
    StackBaseOffset,
    StringLiteral,
    Phi,
)
_pure_call_targets: frozenset[str] | None = None


def is_side_effect_free(expr: Expression) -> bool:
    """
    Check whether evaluating `expr` zero, one or two times in one statement makes no observable difference.
    We reject calls other than pure intrinsics and flag helpers, dirty helpers with side effects, and expression
    classes that we do not know.
    """
    global _pure_call_targets  # pylint:disable=global-statement
    if isinstance(expr, _SIDE_EFFECT_FREE_ATOMS):
        return True
    if isinstance(expr, BinaryOp):
        return is_side_effect_free(expr.operands[0]) and is_side_effect_free(expr.operands[1])
    if isinstance(expr, (UnaryOp, Convert, Reinterpret)):
        return is_side_effect_free(expr.operand)
    if isinstance(expr, Load):
        return (
            is_side_effect_free(expr.addr)
            and (expr.guard is None or is_side_effect_free(expr.guard))
            and (expr.alt is None or is_side_effect_free(expr.alt))
        )
    if isinstance(expr, ITE):
        return is_side_effect_free(expr.cond) and is_side_effect_free(expr.iftrue) and is_side_effect_free(expr.iffalse)
    if isinstance(expr, Extract):
        return is_side_effect_free(expr.base) and is_side_effect_free(expr.offset)
    if isinstance(expr, Insert):
        return is_side_effect_free(expr.base) and is_side_effect_free(expr.offset) and is_side_effect_free(expr.value)
    if isinstance(expr, VEXCCallExpression):
        return all(is_side_effect_free(o) for o in expr.operands)
    if isinstance(expr, BasePointerOffset):
        return not isinstance(expr.base, Expression) or is_side_effect_free(expr.base)
    if isinstance(expr, DirtyExpression):
        return (
            not dirty_has_side_effects(expr)
            and (expr.guard is None or is_side_effect_free(expr.guard))
            and all(is_side_effect_free(o) for o in expr.operands)
        )
    if isinstance(expr, Call):
        if _pure_call_targets is None:
            # pylint:disable=import-outside-toplevel
            from angr.analyses.decompiler.block_walkers import PURE_INTRINSIC_CALLS
            from angr.analyses.s_propagator import _FLAG_HELPER_CALLS

            _pure_call_targets = PURE_INTRINSIC_CALLS | _FLAG_HELPER_CALLS
        return (
            isinstance(expr.target, str)
            and expr.target in _pure_call_targets
            and all(is_side_effect_free(a) for a in expr.args or ())
        )
    return False


def is_phi_assignment(stmt: Statement) -> bool:
    return isinstance(stmt, _RustStatement) and stmt.is_phi_assignment


def is_scalar_int_convert(expr: Convert) -> bool:
    """
    True for a plain integer width conversion: not lane-wise (vector_count is None) and neither side is floating
    point. Only these converts admit the usual integer rewrites (folding cascaded conversions, masking, etc.).
    """
    return expr.vector_count is None and expr.from_type == Convert.TYPE_INT and expr.to_type == Convert.TYPE_INT


class HasExprWalker(AILBlockViewer):
    """
    Test if any expressions in exprs_to_check is used in another AIL expression.
    """

    def __init__(self, exprs_to_check: set[Expression]) -> None:
        super().__init__()

        self.exprs_to_check: set[Expression] = exprs_to_check
        self.contains_exprs: bool = False

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> None:
        if expr in self.exprs_to_check:
            self.contains_exprs = True
        if not self.contains_exprs:
            super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)


def is_head_controlled_loop_block(block: Block) -> bool:
    """
    Determine if the block is a "head-controlled loop." A head-controlled loop (for the lack of a better term) is a
    single-block that contains a conditional jump towards the beginning of the block. This conditional jump controls
    whether the loop body (the remaining statements after the conditional jump) will be executed or not. It is usually
    the result of lifting rep stosX instructions on x86 and amd64.

    A head-controlled loop block looks like the following (lifted from rep stosq qword ptr [rdi], rax):

    ## Block 4036df
    00 | 0x4036df | LABEL_4036df:
    01 | 0x4036df | vvar_27{reg 72} = 𝜙@64b []
    02 | 0x4036df | vvar_28{reg 24} = 𝜙@64b []
    03 | 0x4036df | t1 = rcx<8>
    04 | 0x4036df | t4 = (t1 == 0x0<64>)
    05 | 0x4036df | if (t4) { Goto 0x4036e2<64> } else { Goto 0x4036df<64> }
    06 | 0x4036df | t5 = (t1 - 0x1<64>)
    07 | 0x4036df | rcx<8> = t5
    08 | 0x4036df | t7 = d<8>
    09 | 0x4036df | t6 = (t7 << 0x3<8>)
    10 | 0x4036df | t2 = rax<8>
    11 | 0x4036df | t3 = rdi<8>
    12 | 0x4036df | STORE(addr=t3, data=t2, size=8, endness=Iend_LE, guard=None)
    13 | 0x4036df | t8 = (t3 + t6)
    14 | 0x4036df | rdi<8> = t8

    Where statement 5 is the conditional jump that controls the execution of the remaining statements of this block.

    :param block:   An AIL block.
    :return:        True if the block represents a head-controlled loop block, False otherwise.
    """

    if not block.statements:
        return False
    last_stmt = block.statements[-1]
    if isinstance(last_stmt, ConditionalJump):
        return False
    return any(
        isinstance(stmt, ConditionalJump) and is_head_controlled_loop_jump(block, stmt)
        for stmt in block.statements[:-1]
    )


def is_head_controlled_loop_jump(block: Block, stmt: ConditionalJump) -> bool:
    """
    Determine if a conditional jump in the middle of a block controls a head-controlled loop, i.e., it can leave the
    block. Jumps whose concrete targets all lie inside the block (e.g., libVEX alignment-check exits emitted for
    AArch64 ldar/stlr) cannot, and the SSA rewriting engine does not record a side-exit state for them.
    A jump that retries its own instruction cannot either, e.g., the jump that libVEX emits for an x86 `xchg` with a
    memory operand. The false target of this jump is where the block goes after its last statement.
    """
    if isinstance(stmt.true_target, Const) and stmt.true_target.value == stmt.tags.get("ins_addr"):
        return False
    targets = [t.value for t in (stmt.true_target, stmt.false_target) if isinstance(t, Const)]
    if not targets:
        return False
    assert block.original_size is not None
    return not all(block.addr <= t < block.addr + block.original_size for t in targets)


def extract_partial_expr(base_expr: Expression, off: int, size: int, ail_manager, byte_width: int = 8) -> Expression:
    bits = size * byte_width
    if off == 0 and bits == base_expr.bits:
        return base_expr
    if off * byte_width >= base_expr.bits:
        raise ValueError("Offset is greater than or equal to expression size")
    if base_expr.bits - off * byte_width < bits:
        raise ValueError("Insufficient expression bits")

    base_mask = ((1 << bits) - 1) << (off * byte_width)
    base_mask = Const(ail_manager.next_atom(), base_mask, base_expr.bits)
    masked_base_expr = BinaryOp(
        ail_manager.next_atom(),
        BinaryOpKind.And,
        [base_expr, base_mask],
        False,
        bits=base_expr.bits,
        **base_expr.tags,
    )
    if off > 0:
        shift_amount = Const(ail_manager.next_atom(), off * byte_width, byte_width)
        shifted_vvar = BinaryOp(
            ail_manager.next_atom(),
            BinaryOpKind.Shr,
            [
                masked_base_expr,
                shift_amount,
            ],
            bits=masked_base_expr.bits,
            **masked_base_expr.tags,
        )
    else:
        shifted_vvar = masked_base_expr
    truncated_expr = Convert(
        ail_manager.next_atom(),
        shifted_vvar.bits,
        bits,
        False,
        shifted_vvar,
        **shifted_vvar.tags,
    )
    assert truncated_expr.bits == bits
    return truncated_expr


def is_expr_used_as_reg_base_value(stmt: Statement, expr: Expression, srda: SRDAModel) -> bool:
    """
    Determine if the expression `expr` is used as the base value of an assignment of a full register in `stmt`.

    This method returns True if the following conditions hold:
    - The statement is an assignment to a reg vvar A;
    - The src of the assignment statement is a bitwise-or expression;
    - One of the operands of the src expr is the high bits of `expr`;
    - `expr` is a phi var that relies on reg vvar A.
    """

    if not isinstance(stmt, Assignment):
        return False
    if not isinstance(stmt.dst, VirtualVariable):
        return False
    if not stmt.dst.was_reg:
        return False
    if not isinstance(expr, VirtualVariable):
        return False
    if not expr.was_reg:
        return False
    phi_sources = srda.get_phi_sources(expr.varid)
    if phi_sources is None or stmt.dst.varid not in phi_sources:
        return False

    if not (isinstance(stmt.src, BinaryOp) and stmt.src.op == BinaryOpKind.Or):
        return False

    operands = stmt.src.operands
    for op0 in operands:
        op1 = operands[0] if op0.idx == operands[1].idx else operands[1]
        if (
            isinstance(op1, Convert)
            and op1.from_type == Convert.TYPE_INT
            and op1.to_type == Convert.TYPE_INT
            and op1.from_bits < op1.to_bits
        ):
            expected_mask = ((1 << op1.to_bits) - 1) ^ ((1 << op1.from_bits) - 1)
            if isinstance(op0, BinaryOp) and op0.op == BinaryOpKind.And:
                if (
                    isinstance(op0.operands[0], Const)
                    and op0.operands[0].value == expected_mask
                    and isinstance(op0.operands[1], VirtualVariable)
                    and op0.operands[1].varid == expr.varid
                ):
                    return True
                if (
                    isinstance(op0.operands[1], Const)
                    and op0.operands[1].value == expected_mask
                    and isinstance(op0.operands[0], VirtualVariable)
                    and op0.operands[0].varid == expr.varid
                ):
                    return True

    return False


class CallFinder(AILBlockViewer):
    """Find the first Call statement or expression in a block."""

    def __init__(self, include_macro=False):
        super().__init__()
        self.call = None
        self.include_macro = include_macro

    def _handle_Call(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None):  # pylint: disable=unused-argument
        if not self.call:
            self.call = expr

    def _handle_FunctionLikeMacro(
        self, expr_idx: int, expr: FunctionLikeMacro, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if not self.call and self.include_macro:
            self.call = expr


def find_call(obj: Block | Statement | Expression, include_macro=False):
    walker = CallFinder(include_macro)
    if isinstance(obj, Block):
        walker.walk(obj)
    elif isinstance(obj, Statement):
        walker.walk_statement(obj)
    elif isinstance(obj, Expression):
        walker.walk_expression(obj)
    return walker.call


def has_call(obj: Block | Statement | Expression, include_macro=False):
    return find_call(obj, include_macro) is not None


def get_terminal_call(block: Block):
    if block.statements:
        terminal = block.statements[-1]
        if isinstance(terminal, Call):
            return terminal
        finder = CallFinder()
        finder.walk_statement(terminal)
        return finder.call
    return None


def unwrap_stack_vvar_reference(expr) -> VirtualVariable | None:
    if (
        isinstance(expr, UnaryOp)
        and expr.op == UnaryOpKind.Reference
        and isinstance(expr.operand, VirtualVariable)
        and expr.operand.was_stack
    ):
        return expr.operand
    return None


def unwrap_combo_reg_vvar_reference(expr) -> VirtualVariable | None:
    if (
        isinstance(expr, UnaryOp)
        and expr.op == UnaryOpKind.Reference
        and isinstance(expr.operand, VirtualVariable)
        and expr.operand.was_combo_reg
    ):
        return expr.operand
    return None


def deref_vvar_and_offset(expr) -> tuple[VirtualVariable, int] | tuple[None, None]:
    """
    If expr is a dereference of a VirtualVariable (possibly with an offset), return the VirtualVariable and offset.
    Otherwise, return (None, None).
    """
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable):
        return expr.operand, 0
    if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Add:
        op0, op1 = expr.operands
        if (
            isinstance(op0, UnaryOp)
            and op0.op == UnaryOpKind.Reference
            and isinstance(op0.operand, VirtualVariable)
            and isinstance(op1, Const)
        ):
            return op0.operand, op1.value_int
    return None, None


def extract_vvar_and_offset(expr) -> tuple[VirtualVariable, int] | tuple[None, None]:
    """
    If expr is a VirtualVariable (possibly with an offset), return the VirtualVariable and offset.
    Otherwise, return (None, None).
    """
    if isinstance(expr, VirtualVariable):
        return expr, 0
    if (
        isinstance(expr, BinaryOp)
        and isinstance(expr.operands[0], VirtualVariable)
        and isinstance(expr.operands[1], Const)
    ):
        return expr.operands[0], expr.operands[1].value_int
    return None, None


def unwrap_stack_vvar_reference_with_offset(expr) -> tuple[VirtualVariable, int] | tuple[None, None]:
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Reference:
        if isinstance(expr.operand, VirtualVariable) and expr.operand.was_stack:
            return expr.operand, 0
        if (
            isinstance(expr.operand, BinaryOp)
            and expr.operand.op == BinaryOpKind.Add
            and isinstance(expr.operand.operands[0], VirtualVariable)
            and expr.operand.operands[0].was_stack
            and isinstance(expr.operand.operands[1], Const)
        ):
            return expr.operand.operands[0], expr.operand.operands[1].value_int
    return None, None


class CallVisitor(AILBlockViewer):
    """Visit all Call statements and expressions in a graph, invoking a callback."""

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def _handle_Call(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None):  # pylint: disable=unused-argument
        self.callback(expr, block, stmt, is_expr=True)

    def visit(self, graph):
        for block in graph.nodes:
            self.walk(block)


def same_statements(stmts0, stmts1) -> bool:
    """
    Whether two statement lists hold the very same statement objects, in order. Statements are immutable, so a pass
    that ends up with the list it started from has not changed the block and should leave ``block.statements`` alone.
    """
    return len(stmts0) == len(stmts1) and all(stmt0 is stmt1 for stmt0, stmt1 in zip(stmts0, stmts1))
