"""Function-level optimization pass that collapses Insert/Extract round-trips.

On i386 cdecl at O0, double parameters are decomposed into 4-byte halves and
reassembled via Insert/Extract chains that may span multiple blocks::

    Block A:
        vvar_56 = Extract(a1, 32bits@0)
        vvar_57 = Extract(a1, 32bits@4)

    Block B:
        vvar_61 = Insert(base, 0x4, vvar_57)
        vvar_62 = Insert(vvar_61, 0x0, vvar_56)
        call(vvar_62)

This pass resolves VVar references to their definitions across blocks and
replaces the Insert chain with a direct reference to the source variable::

    Block B:
        call(a1)

When the two Inserts overwrite the whole base but their values are not halves of one source (MSVC spilling two
dword arguments into a qword slot for ``fild qword``), the pair becomes ``hi Concat lo`` (except in Go binaries).

The Extract definitions (and any copies between them and the Inserts, or the overwritten base) are dropped once the
collapse leaves them without uses. They are O0 spills of the parameter halves into stack locals; the generic dead-assignment removal keeps
unused stack variables, so they would otherwise survive as ``v0 = *((unsigned int *)&a0)``.
"""

from __future__ import annotations

import archinfo
import networkx

from angr.ailment.block import Block
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Expression,
    Extract,
    Insert,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.ailment.statement import Assignment, Statement
from angr.utils.ail import has_call
from angr.utils.ssa import get_dirty_exprs, get_vvar_uselocs, has_load_expr

from .optimization_pass import OptimizationPass, OptimizationPassStage


class _StackAddressFinder(AILBlockViewer):
    """Checks if the address of a stack variable is taken."""

    def __init__(self):
        super().__init__()
        self.found = False

    def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if isinstance(expr, StackBaseOffset) or (
            isinstance(expr, UnaryOp)
            and expr.op == UnaryOpKind.Reference
            and isinstance(expr.operand, VirtualVariable)
            and expr.operand.was_stack
        ):
            self.found = True
            return None
        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)


class InsertExtractReverter(OptimizationPass):
    """Collapse cross-block Insert(Extract()) round-trips into direct variable references."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_MAKING_CALLSITES
    NAME = "Collapse Insert/Extract round-trips"
    DESCRIPTION = __doc__

    def __init__(self, func, manager=None, **kwargs):
        super().__init__(func, manager, **kwargs)
        # Whether the function takes the address of any stack variable. None if unknown.
        self._stack_address_taken: bool | None = None
        self.analyze()

    def _check(self):
        return True, None

    def _analyze(self, cache=None):
        graph: networkx.DiGraph = self._graph
        if graph is None:
            return

        self._stack_address_taken = None
        blocks = [node for node in graph.nodes() if isinstance(node, Block)]
        # Go's passes read the words of a multi-word value (string, slice, interface) built in a stack slot from its
        # Insert chain; a Concat would hide them
        concat_whole = not self.project.is_go_binary
        vvar_defs = self._collect_vvar_defs(blocks)
        use_counts = {varid: len(uses) for varid, uses in get_vvar_uselocs(blocks).items()}

        changed = False
        # vvars whose uses a collapse removed; their definitions are dropped below if nothing else uses them
        orphan_candidates: set[int] = set()
        for node in blocks:
            new_stmts = list(node.statements)
            node_changed = False
            leaves_inserts = self._leaves_inserts(new_stmts, use_counts, concat_whole)
            j = 1
            while j < len(new_stmts):
                i = j - 1
                if self._is_insert_assignment(new_stmts[j]):
                    # Effect-free assignments, e.g., of the next half to a register, may separate the two Inserts
                    loads_may_alias = self._is_aliased_stack_vvar(new_stmts[j].src.base)
                    while i > 0 and self._is_transparent(new_stmts[i], loads_may_alias):
                        i -= 1
                    if has_load_expr(new_stmts[i]) and any(self._is_stack_def(s) for s in new_stmts[i + 1 : j]):
                        # The load may read the slot of a stack variable that is assigned between the two Inserts
                        j += 1
                        continue
                    if i < j - 1 and (leaves_inserts or not self._can_merge_apart(new_stmts[i], new_stmts[j])):
                        j += 1
                        continue
                result = self._try_collapse(
                    new_stmts[i], new_stmts[j], vvar_defs, use_counts, orphan_candidates, concat_whole
                )
                if result is not None:
                    new_stmts[j : j + 1] = result
                    del new_stmts[i]
                    changed = node_changed = True
                    # Don't advance -- re-check at the same position
                    j = max(i, 1)
                else:
                    j += 1
            if node_changed:
                node.statements = new_stmts

        if changed:
            self._remove_orphaned_defs(blocks, orphan_candidates)
            self.out_graph = graph

    @staticmethod
    def _collect_vvar_defs(blocks: list[Block]) -> dict[int, tuple[Block, int, Assignment]]:
        vvar_defs: dict[int, tuple[Block, int, Assignment]] = {}
        for node in blocks:
            for stmt_idx, s in enumerate(node.statements):
                if isinstance(s, Assignment) and isinstance(s.dst, VirtualVariable):
                    vvar_defs[s.dst.varid] = (node, stmt_idx, s)
        return vvar_defs

    @staticmethod
    def _is_insert_assignment(stmt: Statement) -> bool:
        return isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and isinstance(stmt.src, Insert)

    def _can_merge_apart(self, stmt0: Statement, stmt1: Statement) -> bool:
        """
        Check if we may merge two Inserts that other statements separate.

        In a devirtualized VM body, we only merge the Inserts of variables and constants. We leave the Inserts of
        computed values to AILSimplifier, because AILSimplifier folds the operands of these values first.
        """
        return not self._vm_deobfuscation or all(
            isinstance(stmt, Assignment)
            and isinstance(stmt.src, Insert)
            and isinstance(stmt.src.value, (Const, VirtualVariable))
            for stmt in (stmt0, stmt1)
        )

    def _leaves_inserts(self, stmts: list[Statement], use_counts: dict[int, int], concat_whole: bool) -> bool:
        """
        Check if a block has two separated Inserts that we leave to AILSimplifier.

        We do not merge any separated Inserts in such a block, because a changed block is simplified before
        AILSimplifier runs, and the simplification may rewrite the Inserts that we leave.
        """
        if not self._vm_deobfuscation:
            return False
        inserts: dict[int, tuple[int, Statement]] = {}
        for j, stmt in enumerate(stmts):
            if not self._is_insert_assignment(stmt):
                continue
            base = stmt.src.base
            i, first = inserts.get(base.varid, (j, stmt)) if isinstance(base, VirtualVariable) else (j, stmt)
            if (
                i < j - 1
                and not self._can_merge_apart(first, stmt)
                and self._try_collapse(first, stmt, {}, use_counts, set(), concat_whole) is not None
            ):
                return True
            inserts[stmt.dst.varid] = j, stmt
        return False

    def _is_aliased_stack_vvar(self, expr: Expression) -> bool:
        """Check if a load through a pointer may read the stack variable `expr`."""
        if not (isinstance(expr, VirtualVariable) and expr.was_stack):
            return False
        if self._stack_address_taken is None:
            finder = _StackAddressFinder()
            for block in self._graph:
                finder.walk(block)
            self._stack_address_taken = finder.found
        return self._stack_address_taken

    @staticmethod
    def _is_stack_def(stmt: Statement) -> bool:
        return isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_stack

    @staticmethod
    def _is_transparent(stmt: Statement, loads_may_alias: bool) -> bool:
        """
        Check if an Insert value can move past `stmt`, which is an assignment to a vvar.

        :param loads_may_alias: Whether loads may read the variable that holds the Insert value.
        """
        return (
            isinstance(stmt, Assignment)
            and isinstance(stmt.dst, VirtualVariable)
            and not isinstance(stmt.src, Insert)
            and not has_call(stmt)
            and not get_dirty_exprs(stmt)
            and not (loads_may_alias and has_load_expr(stmt))
        )

    @staticmethod
    def _pure_copy_sources(expr) -> list[VirtualVariable] | None:
        """Return the vvars an effect-free copy expression (vvar, Const, Extract of such) reads, or None."""
        if isinstance(expr, VirtualVariable):
            return [expr]
        if isinstance(expr, Const):
            return []
        if isinstance(expr, Extract) and isinstance(expr.offset, Const):
            return InsertExtractReverter._pure_copy_sources(expr.base)
        return None

    def _remove_orphaned_defs(self, blocks: list[Block], candidates: set[int]) -> None:
        """Drop pure-copy definitions of ``candidates`` that no longer have any use, transitively."""
        while candidates:
            vvar_defs = self._collect_vvar_defs(blocks)
            use_counts = {varid: len(uses) for varid, uses in get_vvar_uselocs(blocks).items()}
            removed: dict[Block, set[int]] = {}
            next_candidates: set[int] = set()
            for varid in candidates:
                if varid not in vvar_defs or use_counts.get(varid, 0) > 0:
                    continue
                block, stmt_idx, stmt = vvar_defs[varid]
                srcs = self._pure_copy_sources(stmt.src)
                if srcs is None:
                    continue
                removed.setdefault(block, set()).add(stmt_idx)
                next_candidates.update(src.varid for src in srcs)
            if not removed:
                break
            for block, stmt_idxs in removed.items():
                block.statements = [s for idx, s in enumerate(block.statements) if idx not in stmt_idxs]
            candidates = next_candidates

    @staticmethod
    def _try_collapse(
        stmt0: Statement,
        stmt1: Statement,
        vvar_defs: dict[int, tuple[Block, int, Assignment]],
        use_counts: dict[int, int],
        orphan_candidates: set[int],
        concat_whole: bool = True,
    ) -> list[Statement] | None:
        """Try to collapse a pair of Insert assignments into a single assignment.

        Returns a replacement statement list or None if not matched.
        """
        if not (
            isinstance(stmt0, Assignment)
            and isinstance(stmt1, Assignment)
            and isinstance(stmt0.dst, VirtualVariable)
            and isinstance(stmt1.dst, VirtualVariable)
        ):
            return None

        inner_insert = stmt0.src
        outer_insert = stmt1.src
        if not (isinstance(inner_insert, Insert) and isinstance(outer_insert, Insert)):
            return None
        if not (
            isinstance(inner_insert.offset, Const)
            and isinstance(outer_insert.offset, Const)
            and isinstance(inner_insert.offset.value, int)
            and isinstance(outer_insert.offset.value, int)
        ):
            return None

        # Outer Insert's base must reference the inner Insert's destination, and be its only use
        if not (isinstance(outer_insert.base, VirtualVariable) and outer_insert.base.varid == stmt0.dst.varid):
            return None
        if use_counts.get(stmt0.dst.varid, 0) != 1:
            return None

        inner_off = inner_insert.offset.value
        outer_off = outer_insert.offset.value
        if inner_insert.endness != outer_insert.endness:
            return None

        # The two inserts must cover the full width
        (lo_off, lo_ins), (hi_off, hi_ins) = sorted(
            [(inner_off, inner_insert), (outer_off, outer_insert)], key=lambda item: item[0]
        )
        lo_bits = lo_ins.value.bits
        hi_bits = hi_ins.value.bits
        if lo_bits % 8 or hi_bits % 8:
            return None
        if lo_off != 0 or lo_bits // 8 != hi_off or lo_bits + hi_bits != outer_insert.bits:
            return None

        # Resolve values through VVar definitions (follow chains to a fixed point)
        inner_val = InsertExtractReverter._resolve(inner_insert.value, vvar_defs)
        outer_val = InsertExtractReverter._resolve(outer_insert.value, vvar_defs)

        if (
            isinstance(inner_val, Extract)
            and isinstance(outer_val, Extract)
            and isinstance(inner_val.offset, Const)
            and isinstance(outer_val.offset, Const)
            and inner_val.base.likes(outer_val.base)
            and inner_val.offset.value == inner_off
            and outer_val.offset.value == outer_off
            and inner_val.base.bits == outer_insert.bits
        ):
            for val in (inner_insert.value, outer_insert.value):
                if isinstance(val, VirtualVariable):
                    orphan_candidates.add(val.varid)
            # Replace both with: vvar_B = source
            return [Assignment(stmt1.idx, stmt1.dst, inner_val.base, **stmt1.tags)]

        if not concat_whole:
            return None

        # Otherwise the two pieces still overwrite the whole base: vvar_B = hi Concat lo
        orphan_candidates.update(vvar.varid for vvar in InsertExtractReverter._vvars_in(inner_insert.base))
        # (offset 0 is the least significant piece on little-endian)
        if outer_insert.endness == archinfo.Endness.LE:
            high, low = hi_ins.value, lo_ins.value
        else:
            high, low = lo_ins.value, hi_ins.value
        concat = BinaryOp(
            outer_insert.idx, BinaryOpKind.Concat, [high, low], False, bits=outer_insert.bits, **outer_insert.tags
        )
        return [Assignment(stmt1.idx, stmt1.dst, concat, **stmt1.tags)]

    @staticmethod
    def _vvars_in(expr: Expression) -> list[VirtualVariable]:
        """The vvars of an Insert base built by ssailification (a vvar, possibly widened with a Concat)."""
        if isinstance(expr, VirtualVariable):
            return [expr]
        if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Concat:
            return [vvar for op in expr.operands for vvar in InsertExtractReverter._vvars_in(op)]
        return []

    @staticmethod
    def _resolve(expr: Expression, vvar_defs: dict[int, tuple[Block, int, Assignment]]) -> Expression:
        seen: set[int] = set()
        while isinstance(expr, VirtualVariable) and expr.varid in vvar_defs and expr.varid not in seen:
            seen.add(expr.varid)
            expr = vvar_defs[expr.varid][2].src
        return expr
