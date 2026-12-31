"""
Stack initializations the compiler expands inline.

``make(map[K]V)`` of a map that does not escape (go1.24+ swiss maps): the compiler places the ``maps.Map`` header and
one group on the stack, zeroes both, marks the group's control word empty, points ``dirPtr`` at the group and seeds
the hash with ``runtime.rand()``. The whole sequence becomes ``m := make(map[K]V)`` and ``&header`` becomes ``m``.

Large zero values are cleared by a loop over the variable (plus stores for the tail); that is one ``memset``.
"""

from __future__ import annotations

import contextlib
import logging
from typing import TYPE_CHECKING, cast

import networkx

from angr.ailment import AILBlockRewriter, AILBlockViewer, BinaryOpKind, UnaryOpKind
from angr.ailment.expression import (
    BinaryOp,
    Call,
    Const,
    Expression,
    Extract,
    Insert,
    Phi,
    Symbol,
    UnaryOp,
    VirtualVariable,
)
from angr.ailment.expression import VirtualVariableCategory as VVC
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, SideEffectStatement, Store
from angr.analyses.decompiler.mixins.cfg_transformation_mixin import CFGTransformationMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.enums import Flavors
from angr.go.sim_type import GoSimTypeFunction, GoSimTypeMap
from angr.go.utils.names import call_target_name
from angr.go.utils.types import go_type_at, go_type_name_at
from angr.utils.go_runtime import normalize_go_func_name

if TYPE_CHECKING:
    from angr.ailment.block import Block

l = logging.getLogger(__name__)

_CTRL_EMPTY = 0x8080808080808080
_HEADER_SIZE = 48  # internal/runtime/maps.Map on 64-bit targets
_SLOT_INDIRECT = 128  # larger keys/elems are stored through a pointer


def _dst(stmt: Assignment) -> VirtualVariable:
    """The destination of an assignment indexed in ``defs`` (always a virtual variable)."""
    return cast(VirtualVariable, stmt.dst)


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a if a > 1 else n


def _stack_ref(expr: Expression) -> VirtualVariable | None:
    if (
        isinstance(expr, UnaryOp)
        and expr.op == UnaryOpKind.Reference
        and isinstance(expr.operand, VirtualVariable)
        and expr.operand.was_stack
    ):
        return expr.operand
    return None


class _Index(AILBlockViewer):
    """Use counts of every variable and the stack variables whose address is taken (with where)."""

    def __init__(self):
        super().__init__()
        self.counts: dict[int, int] = {}
        self.refs: dict[int, list] = {}  # varid -> [(block, stmt_idx)]
        self.reads: dict[int, list] = {}  # varid -> [(block, stmt_idx)] of plain value reads
        self.calls: list[Call] = []
        self.first_words: dict[int, int] = {}  # varid -> reads of its first word through Extract
        self._in_ref = False

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        self.counts[expr.varid] = self.counts.get(expr.varid, 0) + 1
        is_dst = isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid == expr.varid
        if not self._in_ref and not (is_dst and expr_idx == 0):
            self.reads.setdefault(expr.varid, []).append((block, stmt_idx))

    def _handle_Phi(self, expr_idx, expr: Phi, stmt_idx, stmt, block):
        for _, vvar in expr.src_and_vvars:
            if vvar is not None:
                self.counts[vvar.varid] = self.counts.get(vvar.varid, 0) + 1

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        ref = _stack_ref(expr)
        if ref is not None:
            self.refs.setdefault(ref.varid, []).append((block, stmt_idx))
        self._in_ref, saved = ref is not None, self._in_ref
        super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)
        self._in_ref = saved

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        self.calls.append(expr)
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Extract(self, expr_idx, expr, stmt_idx, stmt, block):
        if _first_word(expr) is not None:
            self.first_words[expr.base.varid] = self.first_words.get(expr.base.varid, 0) + 1
        super()._handle_Extract(expr_idx, expr, stmt_idx, stmt, block)


def _first_word(expr) -> VirtualVariable | None:
    """``v`` for ``Extract(v, 64 bits at 0)``: the first word of a wider stack variable."""
    if (
        isinstance(expr, Extract)
        and expr.bits == 64
        and isinstance(expr.base, VirtualVariable)
        and isinstance(expr.offset, Const)
        and expr.offset.value_int == 0
    ):
        return expr.base
    return None


class _RefReplacer(AILBlockRewriter):
    """``&header`` -> ``m``; reads of the header's first word (``m.used``) -> ``len(m)``."""

    def __init__(self, varids: set[int], new: VirtualVariable, len_ids: set[int] | None = None):
        super().__init__()
        self._varids = varids
        self._new = new
        self._len_ids = len_ids or set()

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.varid in self._len_ids:
            return Call(expr.idx, Symbol(None, "len"), [self._new], bits=expr.bits, go_result_type="int", **expr.tags)
        return expr

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        ref = _stack_ref(expr)
        if ref is not None and ref.varid in self._varids:
            return self._new
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Extract(self, expr_idx, expr, stmt_idx, stmt, block):
        v = _first_word(expr)
        if v is not None and v.varid in self._len_ids:
            return Call(expr.idx, Symbol(None, "len"), [self._new], bits=64, go_result_type="int", **expr.tags)
        return super()._handle_Extract(expr_idx, expr, stmt_idx, stmt, block)


class _ZeroLoop:
    """A self-loop clearing ``iters * stride`` bytes from ``ptr0`` (``ptr_final`` points past them)."""

    __slots__ = ("body", "exit", "iters", "pred", "ptr0", "ptr_final", "stride")

    def __init__(self, body, pred, exit_, ptr0, ptr_final, stride, iters):
        self.body = body
        self.pred = pred
        self.exit = exit_
        self.ptr0 = ptr0
        self.ptr_final = ptr_final
        self.stride = stride
        self.iters = iters


class _StackScan:
    """Stack-variable definitions, use counts and the zero-filling loops of a function graph."""

    def __init__(self, pass_):
        self.p = pass_
        self.graph = pass_._graph
        self.defs: dict[int, tuple[Block, int, Assignment]] = {}
        self.index = _Index()

    def _reindex(self) -> None:
        self.defs = {}
        self.index = _Index()
        for block in self.graph.nodes:
            self.index.walk(block)
            for i, stmt in enumerate(block.statements):
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    self.defs[stmt.dst.varid] = (block, i, stmt)

    def _zero_loops(self):
        for block in list(self.graph.nodes):
            if self.graph.has_edge(block, block):
                loop = self._zero_loop(block)
                if loop is not None:
                    yield loop

    def _zero_loop(self, body: Block) -> _ZeroLoop | None:
        preds = [b for b in self.graph.predecessors(body) if b is not body]
        succs = [b for b in self.graph.successors(body) if b is not body]
        if len(preds) != 1 or len(succs) != 1 or self.graph.in_degree(body) != 2:
            return None
        pred, exit_ = preds[0], succs[0]
        last = pred.statements[-1] if pred.statements else None
        if not (isinstance(last, Jump) and isinstance(last.target, Const) and last.target.value_int == body.addr):
            return None
        phis = {}
        covered: list[tuple[int, int]] = []
        stmts = body.statements
        k = 0
        while k < len(stmts):
            st = stmts[k]
            if not (isinstance(st, Assignment) and isinstance(st.src, Phi)):
                break
            srcs = dict(st.src.src_and_vvars)
            if set(srcs) != {(pred.addr, pred.idx), (body.addr, body.idx)}:
                return None
            phis[_dst(st).varid] = (srcs[(pred.addr, pred.idx)], srcs[(body.addr, body.idx)])
            k += 1
        if len(phis) != 2:
            return None
        offsets: dict[int, int] = {}  # pointer variables -> offset from the loop's pointer

        def ptr_off(e):
            if isinstance(e, VirtualVariable):
                return offsets.get(e.varid)
            base, off = _base_off(e)
            if base is e:
                return None
            inner = ptr_off(base)
            return None if inner is None else inner + off

        # the pointer is the phi whose next value is itself plus a constant
        ptr_phi = None
        for varid, (_, nxt) in phis.items():
            offsets = {varid: 0}
            for st in stmts[k:]:
                if isinstance(st, Assignment) and isinstance(st.dst, VirtualVariable):
                    off = ptr_off(st.src)
                    if off is not None:
                        offsets[st.dst.varid] = off
            if nxt is not None and (offsets.get(nxt.varid) or 0) > 0:
                ptr_phi = varid
                break
        if ptr_phi is None:
            return None
        cnt_phi = next(v for v in phis if v != ptr_phi)
        offsets = {ptr_phi: 0}
        counts = {cnt_phi: 0}  # counter variables -> decrements so far
        cond = None
        for st in stmts[k:]:
            if isinstance(st, Label):
                continue
            if isinstance(st, Assignment) and isinstance(st.dst, VirtualVariable):
                off = ptr_off(st.src)
                if off is not None:
                    offsets[st.dst.varid] = off
                    continue
                src = st.src
                if (
                    isinstance(src, BinaryOp)
                    and src.op == BinaryOpKind.Sub
                    and isinstance(src.operands[0], VirtualVariable)
                    and src.operands[0].varid in counts
                    and _value(src.operands[1]) == 1
                ):
                    counts[st.dst.varid] = counts[src.operands[0].varid] + 1
                    continue
                return None
            if isinstance(st, Store) and _value(st.data) == 0:
                off = ptr_off(st.addr)
                if off is None:
                    return None
                covered.append((off, off + st.size))
                continue
            if (
                isinstance(st, SideEffectStatement)
                and isinstance(st.expr, Call)
                and isinstance(st.expr.target, Symbol)
                and st.expr.target.name == "memset"
            ):
                args = list(st.expr.args or [])
                off = ptr_off(args[0]) if len(args) == 3 else None
                if off is None or _value(args[1]) != 0 or (n := _value(args[2])) is None:
                    return None
                covered.append((off, off + n))
                continue
            if isinstance(st, ConditionalJump) and st is stmts[-1]:
                cond = st
                continue
            return None
        nxt_ptr, nxt_cnt = phis[ptr_phi][1], phis[cnt_phi][1]
        if nxt_ptr is None or nxt_cnt is None or counts.get(nxt_cnt.varid) != 1:
            return None
        stride = offsets.get(nxt_ptr.varid)
        if not stride or not _covers(covered, stride):
            return None
        # the trip count: the counter starts at a constant and the loop runs while counter != c
        cnt0_def = self.defs.get(phis[cnt_phi][0].varid) if phis[cnt_phi][0] is not None else None
        cnt0 = _value(cnt0_def[2].src) if cnt0_def is not None else None
        if cnt0 is None or cond is None:
            return None
        c = cond.condition
        if not (
            isinstance(c, BinaryOp)
            and c.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE)
            and isinstance(c.operands[1], Const)
        ):
            return None
        x = c.operands[0]
        if not (isinstance(x, VirtualVariable) and x.varid in counts):
            return None
        loops_on = cond.true_target if c.op == BinaryOpKind.CmpNE else cond.false_target
        if not (isinstance(loops_on, Const) and loops_on.value_int == body.addr):
            return None
        iters = cnt0 - c.operands[1].value_int + (1 - counts[x.varid])
        if iters < 1:
            return None
        ptr0 = phis[ptr_phi][0]
        ptr0_def = self.defs.get(ptr0.varid) if ptr0 is not None else None
        ref = _stack_ref(ptr0_def[2].src) if ptr0_def is not None else None
        return _ZeroLoop(body, pred, exit_, (ptr0, ref), nxt_ptr, stride, iters)

    def _tail_stores(self, loop: _ZeroLoop) -> list[tuple[int, int, int]] | None:
        """
        The exit block's zero stores through the loop's final pointer, as (statement index, start, end) relative to
        the loop's first byte; None when the loop's variables are read in any other way after it.
        """
        out = []
        start = loop.iters * loop.stride
        final = loop.ptr_final.varid
        loop_vars = {
            st.dst.varid
            for st in loop.body.statements
            if isinstance(st, Assignment) and isinstance(st.dst, VirtualVariable)
        }
        for i, st in enumerate(loop.exit.statements):
            if isinstance(st, Store):
                base, off = _base_off(st.addr)
                if isinstance(base, VirtualVariable) and base.varid == final:
                    if _value(st.data) != 0:
                        return None
                    out.append((i, start + off, start + off + st.size))
        uses = sum(self.index.counts.get(v, 0) for v in loop_vars)
        inside = _Index()
        inside.walk(loop.body)
        uses -= sum(inside.counts.get(v, 0) for v in loop_vars)
        if uses != len(out):
            return None
        if any(isinstance(st, Assignment) and isinstance(st.src, Phi) for st in loop.exit.statements):
            return None
        return out

    def _remove_loop(self, loop: _ZeroLoop) -> None:
        p = self.p
        p.replace_jump_target(loop.pred, loop.body.addr, loop.body.idx, loop.exit.addr, loop.exit.idx)
        self.graph.remove_node(loop.body)
        p._block_by_addr_and_idx.pop((loop.body.addr, loop.body.idx), None)
        # the loop's pointer and counter set-up are dead now
        dead = {
            v.varid
            for st in loop.body.statements
            if isinstance(st, Assignment) and isinstance(st.src, Phi)
            for src, v in st.src.src_and_vvars
            if v is not None and src == (loop.pred.addr, loop.pred.idx)
        }
        idx = _Index()
        for b in self.graph.nodes:
            idx.walk(b)
        loop.pred.statements = [
            st
            for st in loop.pred.statements
            if not (
                isinstance(st, Assignment)
                and isinstance(st.dst, VirtualVariable)
                and st.dst.varid in dead
                and idx.counts.get(st.dst.varid, 0) == 1
            )
        ]


class SmallMapFolder(_StackScan):
    """See the module docstring."""

    def run(self) -> list[Block]:
        if self.p.project.arch.bytes != 8:
            return []
        touched: list[Block] = []
        while True:
            self._reindex()
            done = None
            for block, i, stmt in list(self._seed_candidates()):
                done = self._fold(block, i, stmt)
                if done:
                    break
            if not done:
                for block, i, stmt, call in list(self._hinted_candidates()):
                    done = self._fold_hinted(block, i, stmt, call)
                    if done:
                        break
            if not done:
                return touched
            touched.extend(b for b in done if b not in touched)

    def _seed_candidates(self):
        for block, i, stmt in list(self.defs.values()):
            if _dst(stmt).was_stack and self._seed_offset(stmt) is not None:
                yield block, i, stmt

    def _seed_offset(self, stmt: Assignment) -> int | None:
        """
        The stack offset of the hash seed this assignment writes: ``seed = rand()``, or ``hdr = Insert(hdr0, 8,
        rand())`` when the header's first two words are one 16-byte variable.
        """
        v, src = _dst(stmt), stmt.src
        if v.size == 8 and self._is_rand(src):
            return v.stack_offset
        if (
            v.size == 16
            and isinstance(src, Insert)
            and isinstance(src.base, VirtualVariable)
            and isinstance(src.offset, Const)
            and src.offset.value_int == 8
            and src.value.bits == 64
            and self._is_rand(src.value)
        ):
            return v.stack_offset + 8
        return None

    def _is_rand(self, expr: Expression) -> bool:
        """``runtime.rand()``, or a register holding its result."""
        if isinstance(expr, VirtualVariable) and not expr.was_stack and expr.varid in self.defs:
            expr = self.defs[expr.varid][2].src
        return isinstance(expr, Call) and self.p.callee_name(expr) == "runtime.rand"

    def _stack_defs_in(self, lo: int, hi: int) -> list[tuple[Block, int, Assignment]]:
        return [
            d
            for d in self.defs.values()
            if _dst(d[2]).was_stack
            and lo <= _dst(d[2]).stack_offset
            and _dst(d[2]).stack_offset + _dst(d[2]).size <= hi
        ]

    def _overlapping_stack_vars(self, lo: int, hi: int) -> list[VirtualVariable]:
        out = []
        for _, _, stmt in self.defs.values():
            v = _dst(stmt)
            if v.was_stack and v.stack_offset < hi and lo < v.stack_offset + v.size:
                out.append(v)
        return out

    #
    # The fold
    #

    def _fold(self, seed_block: Block, seed_i: int, seed: Assignment) -> list[Block] | None:
        seed_off = self._seed_offset(seed)
        if seed_off is None:
            return None
        header = seed_off - 8
        seed_var = _dst(seed)
        # the Insert form: the seed's variable is the header's first two words, built on their zeroed value
        merged = seed_var.size == 16
        zero_base = cast(Insert, seed.src).base if merged else None
        hdr_end = header + _HEADER_SIZE
        # dirPtr = &group, group.ctrl = empty
        dir_defs = [
            d
            for d in self._stack_defs_in(header + 16, header + 24)
            if d[2].dst.size == 8 and _stack_ref(d[2].src) is not None
        ]
        if len(dir_defs) != 1:
            return None
        dir_def = dir_defs[0][2]
        group_var = _stack_ref(dir_def.src)
        if group_var is None:
            return None
        group = group_var.stack_offset
        ctrl = self.defs.get(group_var.varid)
        if ctrl is None or not (isinstance(ctrl[2].src, Const) and ctrl[2].src.value == _CTRL_EMPTY):
            return None
        # every address taken inside the header is &header itself
        base_ids = set()
        for v in self._overlapping_stack_vars(header, hdr_end):
            if v.varid in self.index.refs:
                if v.stack_offset != header:
                    return None
                base_ids.add(v.varid)
        if not base_ids:
            return None
        found = self._map_type(base_ids)
        if found is None:
            return None
        map_name, map_ty = found
        gsize = self._group_size(map_ty)
        if gsize is None or not map_name:
            return None
        g_end = group + gsize
        if g_end > header and group < hdr_end:
            return None

        drop: dict[Block, set[int]] = {}  # block -> statement indexes to drop
        len_ids: set[int] = set()

        def mark(block, i):
            drop.setdefault(block, set()).add(i)

        # header: zeroed words, dirPtr and the seed; read only through &header
        for block, i, st in self._stack_defs_in(header, hdr_end):
            v = _dst(st)
            if v.varid == seed_var.varid:
                continue
            if zero_base is not None and v.varid == zero_base.varid:
                # read only by the seed's Insert
                if not (isinstance(st.src, Const) and st.src.value == 0) or self.index.counts.get(v.varid, 0) != 2:
                    return None
                mark(block, i)
                continue
            if not (isinstance(st.src, Const) and st.src.value == 0) and v.varid != _dst(dir_def).varid:
                return None
            reads = self.index.reads.get(v.varid, [])
            if self.index.counts.get(v.varid, 0) - len(self.index.refs.get(v.varid, ())) - len(reads) != 1:
                return None
            if reads:
                # the element count is the header's first word: len(m)
                if v.stack_offset != header or v.size != 8:
                    return None
                len_ids.add(v.varid)
            mark(block, i)
        rand_value = cast(Insert, seed.src).value if merged else seed.src
        if isinstance(rand_value, VirtualVariable):
            # the rand() result parked in a register: read only by the seed
            if self.index.counts.get(rand_value.varid, 0) != 2:
                return None
            mark(*self.defs[rand_value.varid][:2])
        if merged:
            # &header and len(m) (its first word) only
            refs = len(self.index.refs.get(seed_var.varid, ()))
            words = self.index.first_words.get(seed_var.varid, 0)
            if words != len(self.index.reads.get(seed_var.varid, ())):
                return None
            if self.index.counts.get(seed_var.varid, 0) != 1 + refs + words:
                return None
            if words:
                len_ids.add(seed_var.varid)
        elif self.index.counts.get(seed_var.varid, 0) != 1:
            return None
        group_ok, loop = self._group_parts(group_var, g_end, dir_defs[0], mark)
        if not group_ok:
            return None
        # the m := make(...) at the seed must come before every use of &header
        uses = [loc for varid in base_ids for loc in self.index.refs.get(varid, [])]
        uses += [loc for varid in len_ids for loc in self.index.reads.get(varid, [])]
        if not self._dominates(seed_block, seed_i, uses):
            return None

        touched = set(drop)
        if loop is not None:
            touched.add(loop.exit)
            touched.add(loop.pred)
        m = self._make_call(seed, map_name)
        seed_block.statements[seed_i] = m
        for block, idxs in drop.items():
            block.statements = [st for k, st in enumerate(block.statements) if k not in idxs]
        if loop is not None:
            self._remove_loop(loop)
        replacer = _RefReplacer(base_ids, _dst(m), len_ids)
        for block in list(self.graph.nodes):
            replacer.walk(block)
        touched.add(seed_block)
        return [b for b in touched if b in self.graph]

    def _group_parts(self, group_var: VirtualVariable, g_end: int, dir_site, mark) -> tuple[bool, _ZeroLoop | None]:
        """
        The group: zeroed words or a clearing loop (plus its tail stores), then the control word; read only through
        dirPtr. Marks its statements; returns (matched, the clearing loop).
        """
        group = group_var.stack_offset
        loop = self._group_loop(group, g_end)
        loop_ptr_def = None
        if loop is not None:
            ptr0_vvar = loop.ptr0[1]
            loop_ptr_def = self.defs.get(ptr0_vvar.varid) if ptr0_vvar is not None else None
        for v in self._overlapping_stack_vars(group, g_end):
            if v.stack_offset < group or v.stack_offset + v.size > g_end:
                return False, None
            refs = self.index.refs.get(v.varid, [])
            allowed = 0
            for rb, ri in refs:
                if (rb, ri) == (dir_site[0], dir_site[1]) or (
                    loop_ptr_def is not None and (rb, ri) == (loop_ptr_def[0], loop_ptr_def[1])
                ):
                    allowed += 1
            if allowed != len(refs) or self.index.counts.get(v.varid, 0) - len(refs) != 1:
                return False, None
            block, i, st = self.defs[v.varid]
            if not isinstance(st.src, Const) or (st.src.value != 0 and v.varid != group_var.varid):
                return False, None
            mark(block, i)
        if loop is not None:
            tail = self._tail_stores(loop)
            if tail is None or any(lo < 0 or group + hi > g_end for _, lo, hi in tail):
                return False, None
            for i, _, _ in tail:
                mark(loop.exit, i)
        return True, loop

    #
    # make(map[K]V, hint) of a non-escaping map: makemap(type, hint, &header)
    #

    def _hinted_candidates(self):
        for block in list(self.graph.nodes):
            for i, stmt in enumerate(block.statements):
                call = None
                if isinstance(stmt, Assignment) and isinstance(stmt.src, Call):
                    call = stmt.src
                elif isinstance(stmt, SideEffectStatement) and isinstance(stmt.expr, Call):
                    call = stmt.expr
                if call is None or self.p.callee_name(call) not in ("runtime.makemap", "runtime.makemap64"):
                    continue
                args = list(call.args or [])
                if len(args) == 3 and isinstance(args[0], Const) and _stack_ref(args[2]) is not None:
                    yield block, i, stmt, call

    def _fold_hinted(self, call_block: Block, call_i: int, stmt, call: Call) -> list[Block] | None:
        """
        The header (zeroed, read only by makemap) and, when the hint is small, the stack group dirPtr points at
        (zeroed under ``if hint <= 8``) go away; makemap gets a nil header and becomes ``make(map[K]V, hint)``.
        """
        args = list(call.args or [])
        hdr_var = cast(VirtualVariable, _stack_ref(args[2]))
        map_ty = go_type_at(self.p.project, args[0].value_int)
        if not isinstance(map_ty, GoSimTypeMap):
            return None
        header = hdr_var.stack_offset
        hdr_end = header + _HEADER_SIZE
        drop: dict[Block, set[int]] = {}

        def mark(block, i):
            drop.setdefault(block, set()).add(i)

        dir_site = None
        for v in self._overlapping_stack_vars(header, hdr_end):
            if v.stack_offset < header or v.stack_offset + v.size > hdr_end:
                return None
            refs = self.index.refs.get(v.varid, [])
            if any(loc != (call_block, call_i) for loc in refs) or (refs and v.stack_offset != header):
                return None
            if self.index.counts.get(v.varid, 0) != 1 + len(refs):
                return None
            block, i, st = self.defs[v.varid]
            if v.stack_offset == header + 16 and v.size == 8 and _stack_ref(st.src) is not None:
                if dir_site is not None:
                    return None
                dir_site = (block, i, st)
            elif not (isinstance(st.src, Const) and st.src.value == 0):
                return None
            mark(block, i)
        loop = None
        group_blocks: set[Block] = set()
        if dir_site is not None:
            group_var = cast(VirtualVariable, _stack_ref(dir_site[2].src))
            ctrl = self.defs.get(group_var.varid)
            if ctrl is None or not (isinstance(ctrl[2].src, Const) and ctrl[2].src.value == _CTRL_EMPTY):
                return None
            gsize = self._group_size(map_ty)
            if gsize is None:
                return None
            g_end = group_var.stack_offset + gsize
            if g_end > header and group_var.stack_offset < hdr_end:
                return None
            ok, loop = self._group_parts(group_var, g_end, dir_site, mark)
            if not ok:
                return None
            group_blocks = {dir_site[0], ctrl[0]}
            if loop is not None:
                group_blocks |= {loop.pred, loop.exit}

        new_args = [args[0], args[1], Const(self.p.manager.next_atom(), 0, args[2].bits)]
        new_call = Call(call.idx, call.target, new_args, bits=call.bits, **call.tags)
        if isinstance(stmt, Assignment):
            call_block.statements[call_i] = Assignment(stmt.idx, stmt.dst, new_call, **stmt.tags)
        else:
            call_block.statements[call_i] = SideEffectStatement(
                stmt.idx, new_call, ret_expr=stmt.ret_expr, fp_ret_expr=stmt.fp_ret_expr, **stmt.tags
            )
        for block, idxs in drop.items():
            block.statements = [st for k, st in enumerate(block.statements) if k not in idxs]
        if loop is not None:
            self._remove_loop(loop)
        touched = {call_block, *drop}
        # the `if hint <= 8 { ... }` arm that only set up the group is empty now
        for block in sorted(group_blocks, key=lambda b: (b.addr, b.idx or 0)):
            if block in self.graph and block is not call_block and self._is_empty(block):
                preds = list(self.graph.predecessors(block))
                if len(preds) == 1 and self.p.remove_block(block):
                    touched.discard(block)
                    touched.update(preds)
        return [b for b in touched if b in self.graph]

    @staticmethod
    def _is_empty(block: Block) -> bool:
        return all(isinstance(st, Label) for st in block.statements[:-1]) and (
            not block.statements or isinstance(block.statements[-1], (Label, Jump))
        )

    def _make_call(self, seed: Assignment, map_name: str) -> Assignment:
        p = self.p
        tags = {k: v for k, v in seed.src.tags.items() if not k.startswith("go_")}
        call = Call(
            seed.src.idx,
            Symbol(None, "make"),
            [],
            bits=64,
            go_type_args=[map_name],
            go_result_type=map_name,
            is_prototype_guessed=False,
            **{k: v for k, v in tags.items() if k != "is_prototype_guessed"},
        )
        with contextlib.suppress(Exception):
            proto = GoSimTypeFunction([], p.kb.go_signatures.type(map_name)).with_arch(p.project.arch)
            variable_map_of(p.manager).set_prototype(call, proto)
        rax, _ = p._result_registers()
        dst = VirtualVariable(p.manager.next_atom(), p._new_varid(), 64, VVC.REGISTER, oident=rax)
        return Assignment(seed.idx, dst, call, **seed.tags)

    def _map_type(self, base_ids: set[int]) -> tuple[str | None, GoSimTypeMap] | None:
        """The map's type: a map runtime call's descriptor, or the parameter type of a callee &header is passed to."""
        p = self.p
        aliases = self._ref_aliases(base_ids)

        def is_header(a) -> bool:
            r = _stack_ref(a)
            if r is not None:
                return r.varid in base_ids
            return isinstance(a, VirtualVariable) and a.varid in aliases

        for call in self.index.calls:
            args = list(call.args or [])
            positions = [k for k, a in enumerate(args) if is_header(a)]
            if not positions:
                continue
            name = p.callee_name(call)
            if name is not None and name.startswith("runtime.") and args and isinstance(args[0], Const):
                ty = go_type_at(p.project, args[0].value_int)
                if isinstance(ty, GoSimTypeMap):
                    return go_type_name_at(p.project, args[0].value_int), ty
            proto = p._callee_prototype(call)
            if proto is not None:
                ty = self._param_at(proto, args, positions[0])
                if isinstance(ty, GoSimTypeMap):
                    return ty.go_repr(), ty
        return None

    def _ref_aliases(self, base_ids: set[int]) -> set[int]:
        """
        Variables holding ``&header``: its copies, and phis over nothing else (loop-carried registers). Optimistic:
        every copy or phi reachable from ``&header`` is one until a source of another value refutes it.
        """
        sources: dict[int, set[int] | None] = {}  # varid -> source varids (None: &header itself)
        for varid, (_, _, st) in self.defs.items():
            src = st.src
            if (r := _stack_ref(src)) is not None and r.varid in base_ids:
                sources[varid] = None
            elif isinstance(src, VirtualVariable):
                sources[varid] = {src.varid}
            elif isinstance(src, Phi):
                sources[varid] = {v.varid if v is not None else -1 for _, v in src.src_and_vvars} - {varid}
        aliases = {v for v, srcs in sources.items() if srcs is None}
        # forward closure
        changed = True
        while changed:
            changed = False
            for v, srcs in sources.items():
                if v not in aliases and srcs and srcs & aliases:
                    aliases.add(v)
                    changed = True
        # refute
        changed = True
        while changed:
            changed = False
            for v in list(aliases):
                srcs = sources[v]
                if srcs is not None and not srcs <= aliases:
                    aliases.discard(v)
                    changed = True
        return aliases

    def _param_at(self, proto, args: list, k: int):
        """The parameter that AIL argument ``k`` passes: arguments and parameters are matched by machine word."""
        word = sum(max(a.bits // 64, 1) for a in args[:k])
        at = 0
        for ty in proto.args:
            try:
                size = ty.with_arch(self.p.project.arch).size
            except Exception:  # pylint:disable=broad-exception-caught
                return None
            if not isinstance(size, int) or size <= 0:
                return None
            if at == word:
                return ty
            at += (size + 63) // 64
            if at > word:
                return None
        return None

    def _group_size(self, ty: GoSimTypeMap) -> int | None:
        with contextlib.suppress(Exception):
            ty = ty.with_arch(self.p.project.arch)
        sizes = []
        for t in (ty.key_type, ty.elem_type):
            try:
                tsize = t.size
                if tsize is None:  # None // 8 raised TypeError into the except
                    return None
                size = tsize // 8
                align = t.alignment if size else 1  # struct{} has no alignment of its own
            except Exception:  # pylint:disable=broad-exception-caught
                return None
            if not isinstance(size, int) or not isinstance(align, int):
                return None
            if size > _SLOT_INDIRECT:
                size, align = 8, 8
            sizes.append((size, max(align, 1)))
        (ks, ka), (vs, va) = sizes  # pylint:disable=unbalanced-tuple-unpacking  # one entry per loop iteration
        # a zero-size last field gets one byte of padding, so its address stays inside the slot
        slot = _align(_align(ks, va) + vs + (vs == 0), max(ka, va))
        return 8 + 8 * slot

    def _dominates(self, seed_block: Block, seed_i: int, uses: list) -> bool:
        entry = next((b for b in self.graph.nodes if self.graph.in_degree(b) == 0), None)
        if entry is None:
            return False
        idoms = networkx.immediate_dominators(self.graph, entry)
        for block, stmt_idx in uses:
            if block is seed_block:
                if stmt_idx <= seed_i:
                    return False
                continue
            b = block
            while b is not seed_block:
                nxt = idoms.get(b)
                if nxt is None or nxt is b:
                    return False
                b = nxt
        return True

    #
    # The group's clearing loop
    #

    def _group_loop(self, group: int, g_end: int) -> _ZeroLoop | None:
        for loop in self._zero_loops():
            ref = loop.ptr0[1]
            if ref is not None and ref.stack_offset == group and group + loop.iters * loop.stride <= g_end:
                return loop
        return None


class StackClearFolder(_StackScan):
    """
    A loop clearing a stack variable ``stride`` bytes per trip, plus the stores clearing its tail, is one
    ``memset(&v, 0, size)``; the code generator spells a whole-variable clear as ``v = T{}``.
    """

    def run(self) -> bool:
        changed = False
        while True:
            self._reindex()
            for loop in self._zero_loops():
                if self._fold(loop):
                    changed = True
                    break
            else:
                return changed

    def _fold(self, loop: _ZeroLoop) -> bool:
        ptr0, ref = loop.ptr0
        if ref is None or ptr0 is None:
            return False
        tail = self._tail_stores(loop)
        if tail is None:
            return False
        # the loop and the tail clear one contiguous run from the variable's start
        end = loop.iters * loop.stride
        for _, lo, hi in sorted(tail, key=lambda t: t[1]):
            if lo < 0 or lo > end:
                return False
            end = max(end, hi)
        ptr_def = self.defs[ptr0.varid][2]
        bits = self.p.project.arch.bits
        p = self.p
        call = Call(
            p.manager.next_atom(),
            Symbol(None, "memset"),
            [
                ptr_def.src,
                Const(p.manager.next_atom(), 0, 8),
                Const(p.manager.next_atom(), end, bits),
            ],
            bits=bits,
            **ptr_def.tags,
        )
        stmt = SideEffectStatement(p.manager.next_atom(), call, **ptr_def.tags)
        tail_idxs = {i for i, _, _ in tail}
        loop.exit.statements = [st for k, st in enumerate(loop.exit.statements) if k not in tail_idxs]
        self._remove_loop(loop)
        pred = loop.pred
        pred.statements = [*pred.statements[:-1], stmt, pred.statements[-1]]
        return True


def _base_off(addr: Expression) -> tuple[Expression, int]:
    """``base + k`` / ``base - k`` -> (base, signed k)."""
    if (
        isinstance(addr, BinaryOp)
        and addr.op in (BinaryOpKind.Add, BinaryOpKind.Sub)
        and isinstance(addr.operands[1], Const)
    ):
        k = addr.operands[1].value_int
        bits = addr.operands[1].bits
        if k >= 1 << (bits - 1):
            k -= 1 << bits
        return addr.operands[0], k if addr.op == BinaryOpKind.Add else -k
    return addr, 0


def _value(expr) -> int | None:
    return expr.value_int if isinstance(expr, Const) else None


def _covers(intervals: list[tuple[int, int]], size: int) -> bool:
    """The intervals cover exactly ``[0, size)``."""
    if not intervals:
        return False
    end = 0
    for lo, hi in sorted(intervals):
        if lo > end or lo < 0:
            return False
        end = max(end, hi)
    return end == size


class GoSmallMapFolder(OptimizationPass, CFGTransformationMixin):
    """
    ``make(map[K]V)`` of a non-escaping map, inlined onto the stack (see the module docstring). Runs before the map
    accesses are rewritten, while their type descriptors still name the map type.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Fold Go stack-allocated map initializations"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        CFGTransformationMixin.__init__(self, self._graph)
        self.analyze()

    def _check(self):
        return self.project.is_go_binary, None

    def _analyze(self, cache=None):
        if SmallMapFolder(self).run():
            self.out_graph = self._graph

    def callee_name(self, call: Call) -> str | None:
        name = call_target_name(self.project, call)
        return normalize_go_func_name(name) if name is not None else None

    def _callee_prototype(self, call: Call):
        proto = variable_map_of(self.manager).prototype(call)
        if proto is None and isinstance(call.target, Const) and self.kb.functions.contains_addr(call.target.value_int):
            proto = self.kb.functions.get_by_addr(call.target.value_int).get_prototype(Flavors.GO_FLAVOR)
        if not isinstance(proto, GoSimTypeFunction):
            name = self.callee_name(call)
            with contextlib.suppress(Exception):
                proto = self.kb.go_signatures.prototype(name) if name is not None else None
        return proto

    def _result_registers(self) -> tuple[int, int]:
        regs = self.project.arch.registers
        names = ("rax", "rbx") if "rax" in regs else ("x0", "x1")
        return regs[names[0]][0], regs[names[1]][0]

    def _new_varid(self) -> int:
        varid = self.vvar_id_start
        self.vvar_id_start += 1
        return varid
