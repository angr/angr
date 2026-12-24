from __future__ import annotations

from collections.abc import Callable, Mapping

from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Expression,
    Insert,
    Phi,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VEXCCallExpression,
    VirtualVariable,
)
from angr.analyses.decompiler.ccall_rewriters.flags_word import flag_bits, flags_word_ccall, flags_word_support
from angr.utils.ail import BlockDefs, GraphVVarDefs
from angr.utils.ail_float import FLOAT_FLAGGED_OPS

from .base import PeepholeOptimizationExprBase, skip_side_effects
from .masked_insert import _insert_shift

_MAX_DEPTH = 24

KnownBits = tuple[int, int]
Resolver = Callable[[VirtualVariable, int], KnownBits]


def _mask(bits: int) -> int:
    return (1 << bits) - 1


def frame_regs(opt: PeepholeOptimizationExprBase) -> tuple[int, ...] | None:
    """Get the offsets of the frame registers of the function that `opt` runs on, or None when unknown."""
    if opt.project is None:
        return None
    arch = opt.project.arch
    bp_as_gpr = False
    if opt.kb is not None and opt.func_addr is not None and opt.kb.functions.contains_addr(opt.func_addr):
        bp_as_gpr = opt.kb.functions.get_by_addr(opt.func_addr).info.get("bp_as_gpr", False)
    return tuple(off for off in (arch.sp_offset, None if bp_as_gpr else arch.bp_offset) if off is not None)


def known_bits(
    expr: Expression, resolve: Resolver | None = None, depth: int = 0, tmps: Mapping[int, Expression] | None = None
) -> KnownBits:
    """
    Compute the known zeros and the known ones of `expr`, which are the bits that are 0 or 1 for any value of the
    free variables.
    `resolve` maps a virtual variable to the known bits of its definition.
    `tmps` holds the Tmp definitions of the block where `expr` is evaluated.
    """
    full = _mask(expr.bits)
    if depth > _MAX_DEPTH:
        return 0, 0
    if isinstance(expr, Const):
        if not isinstance(expr.value, int):
            return 0, 0
        c = expr.value_int & full
        return full & ~c, c
    if isinstance(expr, VirtualVariable):
        return resolve(expr, depth + 1) if resolve is not None else (0, 0)
    if isinstance(expr, Tmp):
        src = tmps.get(expr.tmp_idx) if tmps is not None else None
        if src is None or src.bits != expr.bits:
            return 0, 0
        return known_bits(src, resolve, depth + 1, tmps)
    if isinstance(expr, Convert):
        if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
            return 0, 0
        z, o = known_bits(expr.operand, resolve, depth + 1, tmps)
        if expr.to_bits <= expr.from_bits:
            return z & full, o & full
        low = _mask(expr.from_bits)
        z, o = z & low, o & low
        high = full & ~low
        if not expr.is_signed:
            return z | high, o
        sign = 1 << (expr.from_bits - 1)
        if z & sign:
            return z | high, o
        if o & sign:
            return z, o | high
        return z, o
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.BitwiseNeg and expr.operand.bits == expr.bits:
        z, o = known_bits(expr.operand, resolve, depth + 1, tmps)
        return o, z
    if isinstance(expr, VEXCCallExpression):
        split = flags_word_ccall(expr)
        if split is None:
            return 0, 0
        support = flags_word_support(*split)
        if support is None:
            # for COPY, the result is the stored flags masked to the modelled flags
            z, o = known_bits(expr.operands[1], resolve, depth + 1, tmps)
            support = flag_bits(split[0])
            return (z | ~support) & full, o & support
        return full & ~support, 0
    if isinstance(expr, ITE):
        if expr.cond.bits == 1:
            zc, oc = known_bits(expr.cond, resolve, depth + 1, tmps)
            if zc & 1:
                return known_bits(expr.iffalse, resolve, depth + 1, tmps)
            if oc & 1:
                return known_bits(expr.iftrue, resolve, depth + 1, tmps)
        z0, o0 = known_bits(expr.iftrue, resolve, depth + 1, tmps)
        z1, o1 = known_bits(expr.iffalse, resolve, depth + 1, tmps)
        return z0 & z1, o0 & o1
    if isinstance(expr, Insert):
        shift = _insert_shift(expr)
        if shift is None:
            return 0, 0
        hole = _mask(expr.value.bits) << shift
        zb, ob = known_bits(expr.base, resolve, depth + 1, tmps)
        zv, ov = known_bits(expr.value, resolve, depth + 1, tmps)
        return (zb & ~hole) | (zv << shift), (ob & ~hole) | (ov << shift)
    if isinstance(expr, BinaryOp) and expr.op not in FLOAT_FLAGGED_OPS and not expr.vector_count:
        op0, op1 = expr.operands
        if expr.op == BinaryOpKind.Concat:
            z0, o0 = known_bits(op0, resolve, depth + 1, tmps)
            z1, o1 = known_bits(op1, resolve, depth + 1, tmps)
            return (z0 << op1.bits) | z1, (o0 << op1.bits) | o1
        if expr.op in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE} and expr.bits == 1 and op1.bits == op0.bits:
            z0, o0 = known_bits(op0, resolve, depth + 1, tmps)
            z1, o1 = known_bits(op1, resolve, depth + 1, tmps)
            if (z0 & o1) | (o0 & z1):
                differ = True
            elif (z0 | o0) == (z1 | o1) == _mask(op0.bits):
                differ = False
            else:
                return 0, 0
            return (0, 1) if differ == (expr.op == BinaryOpKind.CmpNE) else (1, 0)
        if op0.bits != expr.bits:
            return 0, 0
        if expr.op in {BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor, BinaryOpKind.Add} and op1.bits == expr.bits:
            z0, o0 = known_bits(op0, resolve, depth + 1, tmps)
            z1, o1 = known_bits(op1, resolve, depth + 1, tmps)
            if expr.op == BinaryOpKind.And:
                return z0 | z1, o0 & o1
            if expr.op == BinaryOpKind.Or:
                return z0 & z1, o0 | o1
            if expr.op == BinaryOpKind.Add:
                if (z0 | z1) & full != full:
                    # a carry may come out of some bit position
                    return 0, 0
                # no bit is set in both operands, so no carry occurs and the sum equals the disjunction
                return z0 & z1, o0 | o1
            k = (z0 | o0) & (z1 | o1)
            return k & ~(o0 ^ o1), k & (o0 ^ o1)
        if expr.op in {BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Mul}:
            amount = op1.value_int if isinstance(op1, Const) and isinstance(op1.value, int) else None
            if expr.op == BinaryOpKind.Mul:
                if amount is None or amount <= 0 or amount & (amount - 1):
                    return 0, 0
                amount = amount.bit_length() - 1
            if amount is None or amount >= expr.bits:
                return 0, 0
            z, o = known_bits(op0, resolve, depth + 1, tmps)
            if expr.op == BinaryOpKind.Shr:
                return (z >> amount) | (full & ~(full >> amount)), o >> amount
            return ((z << amount) | _mask(amount)) & full, (o << amount) & full
    return 0, 0


_MAX_PHI_ROUNDS = 32
# The maximum number of vvar definitions that we follow in one chain.
_MAX_HOPS = 64


class _PhiNotReady(Exception):
    pass


def _meet(a: KnownBits | None, b: KnownBits) -> KnownBits:
    return b if a is None else (a[0] & b[0], a[1] & b[1])


class _DefResolver:
    """
    Resolve the known bits of vvars through their definitions.
    Results are cached for each vvar unless the hop limit cut a result short.
    `lookup` returns the definition of a vvar and the Tmps of its block, or a precomputed result.

    A stack variable only has the bits of its definition when no call may have rewritten its slot since.
    `use` is the block and the statement index where the expression is evaluated. `regs` are the frame registers.
    Without `use`, `regs` or the graph, nothing is known of a stack variable.
    The memo holds the bits at the definition.

    Results that were cut short are kept for this resolver only, with the hop count at which they were computed.
    """

    __slots__ = ("busy", "graph", "lookup", "memo", "partial", "regs", "truncated", "use")

    def __init__(self, lookup, memo: dict[int, KnownBits], graph: GraphVVarDefs | None = None, use=None, regs=None):
        self.lookup = lookup
        self.memo = memo
        self.graph = graph
        self.use = use
        self.regs = regs
        # varid -> (cut-short result, hops in use when it was computed)
        self.partial: dict[int, tuple[KnownBits, int]] = {}
        self.busy: set[int] = set()
        self.truncated = False

    def _rewritten(self, vvar: VirtualVariable) -> bool:
        if not vvar.was_stack:
            return False
        if self.graph is None or self.regs is None or self.use is None or None in self.use:
            return True
        return self.graph.stack_read_clobbered(vvar, self.use[0], self.use[1], self.regs, phi=True)

    def __call__(self, vvar: VirtualVariable, depth: int) -> KnownBits:
        varid = vvar.varid
        if self._rewritten(vvar):
            return 0, 0
        if varid in self.memo:
            return self.memo[varid]
        found = self.lookup(vvar)
        if found is None:
            return 0, 0
        if not isinstance(found[0], Expression):
            return found
        src, tmps = found
        if src.bits != vvar.bits:
            return 0, 0
        if varid in self.busy or len(self.busy) >= _MAX_HOPS:
            self.truncated = True
            return 0, 0
        hops = len(self.busy)
        part = self.partial.get(varid)
        if part is not None and part[1] <= hops:
            # the partial result was computed with at least the hop budget that we have now
            self.truncated = True
            return part[0]
        outer, self.truncated = self.truncated, False
        self.busy.add(varid)
        # we evaluate the definition at its own location
        use, self.use = self.use, None if self.graph is None else self.graph.def_location(varid)
        try:
            r = known_bits(src, self, 0, tmps)
        finally:
            self.busy.discard(varid)
            self.use = use
        if self.truncated:
            self.partial[varid] = r, hops
        else:
            self.memo[varid] = r
        self.truncated |= outer
        return r


def phi_known_bits(graph: GraphVVarDefs, regs=None) -> dict[int, KnownBits]:
    """
    Compute the known bits of every vvar that is defined by a phi.
    This is a descending fixpoint where each phi is the meet of its sources. We start from the sources that do not
    depend on an unsolved phi.
    We read a source at the end of the block that the source comes from.
    """
    if graph.phi_known_bits is not None:
        return graph.phi_known_bits
    phis = graph.phi_sources()
    state: dict[int, KnownBits | None] = dict.fromkeys(phis)

    def lookup(vvar: VirtualVariable):
        if vvar.varid in state:
            kb = state[vvar.varid]
            if kb is None:
                raise _PhiNotReady
            return kb
        return graph.definition(vvar.varid)

    for _ in range(_MAX_PHI_ROUNDS):
        resolve = _DefResolver(lookup, {}, graph, None, regs)
        changed = False
        for varid, (bits, srcs) in phis.items():
            acc = state[varid]
            for src, end in zip(srcs, graph.phi_source_ends(varid)):
                if src is None or src.bits != bits:
                    kb = (0, 0)
                elif src.varid == varid and not src.was_stack:
                    continue
                else:
                    resolve.use = end
                    try:
                        kb = resolve(src, 0)
                    except _PhiNotReady:
                        resolve.busy.clear()
                        resolve.truncated = False
                        continue
                acc = _meet(acc, kb)
            if acc != state[varid]:
                state[varid] = acc
                changed = True
        if changed:
            continue
        unsolved = [varid for varid, kb in state.items() if kb is None]
        if not unsolved:
            break
        # phis that only depend on unsolved phis have no known bits
        for varid in unsolved:
            state[varid] = (0, 0)
    else:
        state = dict.fromkeys(phis, (0, 0))
    graph.phi_known_bits = {varid: kb if kb is not None else (0, 0) for varid, kb in state.items()}
    return graph.phi_known_bits


def block_defs_resolver(block_defs: BlockDefs | None, use=None, regs=None) -> _DefResolver | None:
    """
    Create a resolver of the known bits of a vvar. Block-local definitions come before the whole graph and its phis.
    `use` is the block and the statement index of the expression. See `frame_regs` for `regs`.
    Stack variables require both `use` and `regs`.
    """
    if block_defs is None:
        return None
    graph = block_defs.all_defs

    def lookup(vvar: VirtualVariable):
        src = block_defs.vvars.get(vvar.varid)
        if src is not None and not isinstance(src, Phi):
            return src, block_defs.tmps
        if graph is None:
            return None
        d = graph.definition(vvar.varid)
        if d is not None:
            return d
        return phi_known_bits(graph, regs).get(vvar.varid)

    return _DefResolver(lookup, graph.known_bits_memo if graph is not None else {}, graph, use, regs)


class KnownBitsAndMask(PeepholeOptimizationExprBase):
    """
    Rewrite `x & C` to a constant when every bit of `C` is known in `x`.
    We look through the definitions of virtual variables.
    A devirtualized VM tests flags of a packed flags word that the VM built, such as the overflow bit of a word whose
    overflow position is a constant 0.
    """

    __slots__ = ()

    NAME = "x & C => constant for known bits"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs: BlockDefs | None = None, block=None, stmt_idx=None, **kwargs):
        if expr.op != BinaryOpKind.And or expr.vector_count:
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const) and not isinstance(op1, Const):
            op0, op1 = op1, op0
        if not (isinstance(op1, Const) and isinstance(op1.value, int)) or op0.bits != expr.bits:
            return None
        mask = op1.value_int & _mask(expr.bits)
        resolver = block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self))
        z, o = known_bits(op0, resolver, tmps=block_defs.tmps if block_defs is not None else None)
        if (z | o) & mask != mask:
            return None
        return Const(expr.idx, o & mask, expr.bits, **expr.tags)


class KnownBitsOrUnderMask(PeepholeOptimizationExprBase):
    """
    Rewrite `(a | b) & C` to `b & C` when every bit of `C` is a known zero in `a`.
    We look through the definitions of virtual variables.
    A devirtualized VM merges flags words under a mask, such as `(_ccall(0, x, 0, 0) | v) & 0x200000`, where the copied
    flags never have the ID bit.
    """

    __slots__ = ()

    NAME = "(a | b) & C => b & C for known zero bits of a"
    expr_classes = (BinaryOp,)

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs: BlockDefs | None = None, block=None, stmt_idx=None, **kwargs):
        if expr.op != BinaryOpKind.And or expr.vector_count:
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const) and not isinstance(op1, Const):
            op0, op1 = op1, op0
        if (
            not (isinstance(op1, Const) and isinstance(op1.value, int))
            or not (isinstance(op0, BinaryOp) and op0.op == BinaryOpKind.Or)
            or op0.bits != expr.bits
        ):
            return None
        mask = op1.value_int & _mask(expr.bits)
        resolver = block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self))
        tmps = block_defs.tmps if block_defs is not None else None
        pruned = self._prune(op0, mask, resolver, tmps, 0)
        if pruned is None:
            return None
        return BinaryOp(expr.idx, BinaryOpKind.And, [pruned, op1], expr.signed, **expr.tags)

    def _prune(self, expr: Expression, mask: int, resolver, tmps, depth: int) -> Expression | None:
        """Drop the operands of the Or tree `expr` that are zero under `mask`. None means that `expr` is unchanged."""
        if (
            depth > _MAX_DEPTH
            or not (isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Or)
            or any(operand.bits != expr.bits for operand in expr.operands)
        ):
            return None
        kept = []
        changed = False
        for operand in expr.operands:
            z, _ = known_bits(operand, resolver, tmps=tmps)
            if z & mask == mask:
                changed = True
                continue
            pruned = self._prune(operand, mask, resolver, tmps, depth + 1)
            changed |= pruned is not None
            kept.append(operand if pruned is None else pruned)
        if not changed:
            return None
        if not kept:
            return Const(expr.idx, 0, expr.bits, **expr.tags)
        if len(kept) == 1:
            return kept[0]
        return BinaryOp(expr.idx, BinaryOpKind.Or, kept, expr.signed, **expr.tags)


class KnownBitsITECondition(PeepholeOptimizationExprBase):
    """
    Rewrite `c ? a : b` to `a` or `b` when the known bits of `c` decide the condition.
    An example is the direction flag of a VM, `(flags >> 10 & 1) ? -1 : 1`, read from a flags word whose DF bit is a
    constant 0 on every path.
    """

    __slots__ = ()

    NAME = "c ? a : b => a or b for a condition of known bits"
    expr_classes = (ITE,)

    @skip_side_effects
    def optimize(self, expr: ITE, *, block_defs: BlockDefs | None = None, block=None, stmt_idx=None, **kwargs):
        if expr.cond.bits != 1 or isinstance(expr.cond, Const):
            return None
        resolver = block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self))
        z, o = known_bits(expr.cond, resolver, tmps=block_defs.tmps if block_defs is not None else None)
        if z & 1:
            return expr.iffalse
        if o & 1:
            return expr.iftrue
        return None
