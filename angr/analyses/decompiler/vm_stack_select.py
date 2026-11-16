"""
A devirtualized VM branches by loading one of two stack slots through a computed offset.

    slot0 = A; slot1 = B; ...; x = *(S + &slot0)        with S in {0, d}, slot1 at slot0 + d

The load does not name a single slot, so SSA sees no use of the definition of slot1 and removes that definition.
We rewrite the load as `x = S == 0 ? slot0 : slot1`, which reads both slot variables.
When the known bits of S give a single value, we rewrite the load as a read of one slot.

The slot definitions, the address computation and the load may be in different blocks, so we look up definitions
across the graph.

We replace a stack variable with its definition only when the definition is on every path to the read and nothing
in between may write the slot of the stack variable.
We check this at every read that we follow the address through.
We do not rely on stack SSA because a join may lack its phi. We assume that register variables are in SSA form.

The address chain may read the selector before the slot of the selector gets its next version.
When the slot of the selector still holds the selector at the load, the condition uses the selector variable.
Otherwise we build the condition from the definition of the selector.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping

import networkx

from angr.ailment import Block
from angr.ailment.block_walker import AILBlockRewriter, AILBlockViewer
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Const,
    Convert,
    Expression,
    Load,
    Phi,
    Tmp,
    UnaryOp,
    VirtualVariable,
)
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, NoOp, Store
from angr.utils.ail import BlockDefs, GraphVVarDefs

from .peephole_optimizations.known_bits import block_defs_resolver, known_bits

# flag helpers from the ccall rewriters that only read their arguments
_PURE_CALLS = frozenset({"__CFADD__", "__CFSUB__", "__OFADD__", "__OFSUB__"})


class _ImpureCall(AILBlockViewer):
    def __init__(self):
        super().__init__()
        self.found = False

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if not (isinstance(expr.target, str) and expr.target in _PURE_CALLS):
            self.found = True
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)


class _VVars(AILBlockViewer):
    def __init__(self):
        super().__init__()
        self.vvars: list[VirtualVariable] = []

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        self.vvars.append(expr)


def _may_write_memory(stmt) -> bool:
    if isinstance(stmt, Store):
        return True
    if isinstance(stmt, (Assignment, Label, Jump, ConditionalJump, NoOp)):
        viewer = _ImpureCall()
        viewer.walk_statement(stmt)
        return viewer.found
    # calls, CAS, dirty statements, etc.
    return True


def _movable(expr: Expression) -> bool:
    """Check whether an expression only reads virtual variables and constants."""
    if isinstance(expr, (VirtualVariable, Const)):
        return True
    if isinstance(expr, BinaryOp):
        return all(_movable(op) for op in expr.operands)
    if isinstance(expr, (UnaryOp, Convert)):
        return _movable(expr.operand)
    return False


def _vvars_in(expr: Expression, tmps: Mapping[int, Expression]) -> list[VirtualVariable]:
    """Collect the variables that an address reads through Add, Sub and the Tmps of the block."""
    out = []
    work = [expr]
    while work:
        e = work.pop()
        if isinstance(e, VirtualVariable):
            out.append(e)
        elif isinstance(e, Tmp):
            src = tmps.get(e.tmp_idx)
            if src is not None:
                work.append(src)
        elif isinstance(e, BinaryOp) and e.op in ("Add", "Sub"):
            work.extend(e.operands)
    return out


def _stack_reads(expr: Expression, tmps: Mapping[int, Expression]) -> list[VirtualVariable] | None:
    """Collect the stack variables that an expression reads, or return None if it reads anything else."""
    out = []
    work = [expr]
    while work:
        e = work.pop()
        if isinstance(e, VirtualVariable):
            if e.was_stack:
                out.append(e)
        elif isinstance(e, Tmp):
            src = tmps.get(e.tmp_idx)
            if src is None:
                return None
            work.append(src)
        elif isinstance(e, BinaryOp):
            work.extend(e.operands)
        elif isinstance(e, UnaryOp):
            # a reference is an address, not a read
            if e.op != "Reference":
                work.append(e.operand)
        elif isinstance(e, Convert):
            work.append(e.operand)
        elif not isinstance(e, Const):
            return None
    return out


def _is_affine_step(expr: Expression) -> bool:
    """Check whether a definition is a copy, a constant, a stack reference, an Add or a Sub."""
    if isinstance(expr, (VirtualVariable, Tmp, Const)):
        return True
    if isinstance(expr, BinaryOp):
        return expr.op in ("Add", "Sub")
    return isinstance(expr, UnaryOp) and expr.op == "Reference"


class _Sum:
    """An address as a sum of stack references, leaves and a constant modulo `2**bits`."""

    __slots__ = ("bits", "const", "leaves", "refs")

    def __init__(self, bits: int):
        self.bits = bits
        self.const = 0
        self.refs: list[UnaryOp] = []
        self.leaves: list[Expression] = []

    def add(self, other: _Sum, negate_const: bool = False) -> None:
        self.refs += other.refs
        self.leaves += other.leaves
        self.const = (self.const + (-other.const if negate_const else other.const)) & ((1 << self.bits) - 1)

    def key(self):
        """Return a hashable key, or None when a leaf is not a virtual variable."""
        if not all(isinstance(t, VirtualVariable) for t in self.leaves):
            return None
        return (
            tuple(sorted(r.operand.varid for r in self.refs)),
            tuple(sorted(t.varid for t in self.leaves)),
            self.const,
        )


class _GraphSelectFolder:
    def __init__(self, graph: networkx.DiGraph, ail_manager, frame_regs=None):
        self.frame_regs = frame_regs
        self.graph = graph
        self.manager = ail_manager
        self.defs = GraphVVarDefs(graph)
        self.phis = self.defs.phi_sources()
        # a map from each varid to the value of the variable as a sum
        self._sums: dict[int, _Sum] = {}

    # reads of stack variables

    def _on_every_path(self, loc: tuple[Block, int], block: Block, stmt_idx: int) -> bool:
        """Check whether every path from the function entry to `(block, stmt_idx)` runs through `loc`."""
        def_block, def_idx = loc
        if block is def_block and def_idx < stmt_idx:
            return True
        seen = {block}
        work = [block]
        while work:
            preds = list(self.graph.predecessors(work.pop()))
            if not preds:
                return False
            for pred in preds:
                if pred is not def_block and pred not in seen:
                    seen.add(pred)
                    work.append(pred)
        return True

    def _reads_hold(self, vvars: list[VirtualVariable] | None, block: Block | None, stmt_idx: int) -> bool:
        """Check whether each stack variable read at `(block, stmt_idx)` still holds the value from its definition."""
        if vvars is None:
            return False
        for v in vvars:
            if self.frame_regs is None or block is None:
                return False
            loc = self.defs.def_location(v.varid) or self.defs.phi_location(v.varid)
            if (
                loc is None
                or not self._on_every_path(loc, block, stmt_idx)
                or self.defs.stack_read_clobbered(v, block, stmt_idx, self.frame_regs, phi=True)
            ):
                return False
        return True

    # address flattening

    def _flatten(self, expr: Expression, tmps: Mapping[int, Expression]) -> _Sum:
        """Convert `expr` into a sum, using the sums of variables that `_vvar_sum` computed."""
        s = _Sum(expr.bits)
        if isinstance(expr, Const) and isinstance(expr.value, int):
            s.const = expr.value_int & ((1 << expr.bits) - 1)
            return s
        if isinstance(expr, Tmp):
            src = tmps.get(expr.tmp_idx)
            if src is not None and src.bits == expr.bits:
                return self._flatten(src, tmps)
        elif isinstance(expr, BinaryOp) and len(expr.operands) == 2 and all(
            op.bits == expr.bits for op in expr.operands
        ):
            if expr.op == "Add":
                s.add(self._flatten(expr.operands[0], tmps))
                s.add(self._flatten(expr.operands[1], tmps))
                return s
            if expr.op == "Sub" and isinstance(expr.operands[1], Const) and isinstance(expr.operands[1].value, int):
                s.add(self._flatten(expr.operands[0], tmps))
                s.const = (s.const - expr.operands[1].value_int) & ((1 << expr.bits) - 1)
                return s
        elif (
            isinstance(expr, UnaryOp)
            and expr.op == "Reference"
            and isinstance(expr.operand, VirtualVariable)
            and expr.operand.was_stack
        ):
            s.refs.append(expr)
            return s
        elif isinstance(expr, VirtualVariable):
            r = self._sums.get(expr.varid)
            if r is not None:
                return r
        s.leaves.append(expr)
        return s

    def _vvar_deps(self, vvar: VirtualVariable) -> list[VirtualVariable]:
        """Collect the variables that the sum of `vvar` reads."""
        if vvar.varid in self.phis:
            bits, srcs = self.phis[vvar.varid]
            return [v for v in srcs if v is not None and v.bits == bits and v.varid != vvar.varid]
        d = self.defs.definition(vvar.varid)
        if d is None or d[0].bits != vvar.bits or not _is_affine_step(d[0]):
            return []
        out = []
        work = [d[0]]
        while work:
            e = work.pop()
            if isinstance(e, VirtualVariable):
                out.append(e)
            elif isinstance(e, Tmp):
                src = d[1].get(e.tmp_idx)
                if src is not None:
                    work.append(src)
            elif isinstance(e, BinaryOp) and e.op in ("Add", "Sub"):
                work.extend(e.operands)
        return out

    def _vvar_sum(self, vvar: VirtualVariable) -> None:
        """
        Fill `self._sums` for `vvar` and the variables that the value of `vvar` is built from.
        We do not use recursion because a VM stack pointer is a chain of thousands of definitions.
        A variable in a cycle through phis stands for itself.
        """
        stack = [vvar]
        active: set[int] = set()
        while stack:
            v = stack[-1]
            if v.varid in self._sums:
                stack.pop()
                continue
            if v.varid not in active:
                active.add(v.varid)
                stack.extend(d for d in self._vvar_deps(v) if d.varid not in self._sums and d.varid not in active)
                continue
            stack.pop()
            active.discard(v.varid)
            self._sums[v.varid] = self._compute_sum(v)

    def _compute_sum(self, vvar: VirtualVariable) -> _Sum:
        leaf = _Sum(vvar.bits)
        leaf.leaves.append(vvar)
        if vvar.varid in self.phis:
            r = self._flatten_phi(vvar)
            return r if r is not None else leaf
        d = self.defs.definition(vvar.varid)
        if d is None or d[0].bits != vvar.bits or not _is_affine_step(d[0]):
            return leaf
        s = self._flatten(d[0], d[1])
        # we keep the variable when its definition has a term that is not movable, or reads a slot that may have
        # been rewritten
        loc = self.defs.def_location(vvar.varid)
        if loc is None or not all(_movable(t) for t in s.leaves) or not self._reads_hold(_stack_reads(*d), *loc):
            return leaf
        return s

    def _flatten_phi(self, vvar: VirtualVariable) -> _Sum | None:
        """Return the sum shared by all sources of a phi, ignoring a source that is the phi itself plus 0."""
        bits, srcs = self.phis[vvar.varid]
        rep = None
        for src, end in zip(srcs, self.defs.phi_source_ends(vvar.varid), strict=True):
            if src is None or src.bits != bits:
                return None
            # a source is read at the end of the block it comes from
            if src.was_stack and (end is None or not self._reads_hold([src], *end)):
                return None
            if src.varid == vvar.varid:
                continue
            s = self._flatten(src, {})
            if not s.refs and s.const == 0 and len(s.leaves) == 1 and getattr(s.leaves[0], "varid", None) == vvar.varid:
                continue
            key = s.key()
            if key is None:
                return None
            if rep is None:
                rep = (key, s)
            elif rep[0] != key:
                return None
        return rep[1] if rep is not None else None

    # slot definitions

    @staticmethod
    def _scan_back(block: Block, end: int, offset: int, size: int, start: int = 0):
        """
        Scan `block.statements[start:end]` backwards for a definition of the stack slot.
        Return `('def', vvar)`, `('none', None)` or `('fail', None)`.
        """
        for idx in range(end - 1, start - 1, -1):
            stmt = block.statements[idx]
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_stack:
                dst = stmt.dst
                lo, hi = dst.stack_offset, dst.stack_offset + dst.size
                if lo == offset and dst.size == size:
                    return ("fail", None) if isinstance(stmt.src, Phi) else ("def", dst)
                if lo < offset + size and offset < hi:
                    # the definition partially overlaps the slot
                    return "fail", None
            elif _may_write_memory(stmt):
                return "fail", None
        return "none", None

    def _slot_def(self, block: Block, stmt_idx: int, offset: int, size: int) -> VirtualVariable | None:
        """Find the one definition of exactly this stack slot that reaches `(block, stmt_idx)` on every path."""
        kind, v = self._scan_back(block, stmt_idx, offset, size)
        if kind != "none":
            return v
        found: VirtualVariable | None = None
        seen = {block}
        work = deque(self.graph.predecessors(block))
        if not work:
            return None
        while work:
            b = work.popleft()
            if b in seen:
                if b is block:
                    # a loop leads back to the block of the load, so we scan the part after the load
                    kind, v = self._scan_back(block, len(block.statements), offset, size, start=stmt_idx + 1)
                    if kind == "fail" or (kind == "def" and found is not None and found.varid != v.varid):
                        return None
                    if kind == "def":
                        found = v
                continue
            seen.add(b)
            kind, v = self._scan_back(b, len(b.statements), offset, size)
            if kind == "fail":
                return None
            if kind == "def":
                if found is not None and found.varid != v.varid:
                    return None
                found = v
                continue
            preds = list(self.graph.predecessors(b))
            if not preds:
                # we reached the function entry, so the slot is not defined on this path
                return None
            work.extend(preds)
        return found

    # the rewrite

    def fold(self, load: Load, block: Block, stmt_idx: int, block_defs: BlockDefs) -> Expression | None:
        if load.guard is not None or load.endness != "Iend_LE":
            return None
        if not self._reads_hold(_stack_reads(load.addr, block_defs.tmps), block, stmt_idx):
            return None
        for v in _vvars_in(load.addr, block_defs.tmps):
            self._vvar_sum(v)
        addr = self._flatten(load.addr, block_defs.tmps)
        if len(addr.refs) != 1 or len(addr.leaves) != 1:
            return None
        ref, sel = addr.refs[0], addr.leaves[0]
        if not _movable(sel):
            return None
        if not (isinstance(sel, VirtualVariable) and sel.was_stack and self._reads_hold([sel], block, stmt_idx)):
            if isinstance(sel, VirtualVariable) and sel.was_stack:
                # the slot no longer holds the selector here, so we take the definition of the selector
                sel = self.defs.get(sel.varid)
                if sel is None or sel.bits != addr.bits:
                    return None
            viewer = _VVars()
            viewer.walk_expression(sel)
            if any(v.was_stack or self.defs.redefined(v.varid) for v in viewer.vvars):
                return None
        resolver = block_defs_resolver(block_defs, (block, stmt_idx), self.frame_regs)
        zeros, ones = known_bits(sel, resolver, tmps=block_defs.tmps)
        full = (1 << sel.bits) - 1
        const = addr.const - (1 << addr.bits) if addr.const >> (addr.bits - 1) else addr.const
        offset = ref.operand.stack_offset + const
        if (zeros | ones) & full == full:
            # the index is a constant, so the load reads one slot
            index = ones - (1 << sel.bits) if ones >> (sel.bits - 1) else ones
            v = self._slot_def(block, stmt_idx, offset + index, load.size)
            if v is None or v.bits != load.bits:
                return None
            return VirtualVariable(load.idx, v.varid, v.bits, category=v.category, oident=v.oident, **load.tags)
        delta = full & ~zeros
        # sel is 0 or delta
        if ones or not delta or delta & (delta - 1):
            return None
        slots = [
            self._slot_def(block, stmt_idx, offset, load.size),
            self._slot_def(block, stmt_idx, offset + delta, load.size),
        ]
        if None in slots or any(v.bits != load.bits for v in slots):
            return None
        reads = [
            VirtualVariable(self.manager.next_atom(), v.varid, v.bits, category=v.category, oident=v.oident, **v.tags)
            for v in slots
        ]
        cond = BinaryOp(
            self.manager.next_atom(), "CmpEQ", [sel, Const(self.manager.next_atom(), 0, sel.bits)], False, bits=1
        )
        return ITE(load.idx, cond, reads[0], reads[1], **load.tags)


def fold_stack_select_loads(graph: networkx.DiGraph, ail_manager, frame_regs=None) -> int:
    """
    Rewrite two-slot stack selections into ITEs in place. Return the number of rewritten loads.
    `frame_regs` are the registers that hold frame addresses. Without `frame_regs`, we know nothing about an address
    or a selector that is read from a stack variable.
    """
    folder = _GraphSelectFolder(graph, ail_manager, frame_regs)
    count = 0

    for block in list(graph):
        block_defs = BlockDefs(block.statements, all_defs=folder.defs)

        class _Rewriter(AILBlockRewriter):
            def __init__(self):
                super().__init__(update_block=False)
                self.count = 0

            def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
                rebuilt = super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)
                repl = folder.fold(rebuilt if rebuilt is not None else expr, block, stmt_idx, block_defs)
                if repl is None:
                    return rebuilt
                self.count += 1
                return repl

        rewriter = _Rewriter()
        new_block = rewriter.walk(block)
        if rewriter.count and new_block is not None:
            block.statements = list(new_block.statements)
            count += rewriter.count
    return count
