from __future__ import annotations

import logging
from collections import defaultdict
from typing import TYPE_CHECKING, NamedTuple

from angr.ailment import AILBlockRewriter, AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Expression,
    Load,
    Phi,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.ailment.statement import (
    Assignment,
    ConditionalJump,
    Jump,
    Label,
    Return,
    SideEffectStatement,
    Statement,
    Store,
)
from angr.analyses.stack_pointer_tracker import abi_entry_sp_alignment

from .variadic_call_reads import VARIADIC_STACK_ARGS_TAG, VARIADIC_UNRESOLVED_TAG, is_unresolved_variadic_call

if TYPE_CHECKING:
    import networkx

l = logging.getLogger(name=__name__)

#: The maximum number of candidate addresses that one expression may resolve to.
#: We treat an expression that resolves to more addresses as unknown.
MAX_ADDRS = 8


class StackAddr(NamedTuple):
    """
    An address of a store or a load, which is relative to a frame register.

    `chain` is the sequence of operations that we apply to the frame register.
    Two addresses that are computed in the same way have the same `chain`.
    We keep an alignment mask in `chain`, because the slots of a devirtualized VM body are at
    `((sp - c) & ~0xf) +/- d`.

    `offset` is the total constant displacement when `chain` only has additions.
    `offset` is None when `chain` has a mask.
    """

    base: str  # "sp" or "bp"
    chain: tuple[tuple[str, int], ...]
    offset: int | None

    def is_affine(self) -> bool:
        return self.offset is not None


class StackDeadStoreEliminator:
    """
    Remove the stores to frame slots that no statement reads.

    StackPointerTracker cannot track the stack pointer of a devirtualized VM body, because the VM
    computes its own stack pointer.
    This pass follows the SSA definitions of each frame register variable back to the incoming sp or
    bp of the function instead.

    An expression resolves to a set of candidate addresses, because a phi variable often merges the
    frame pointers of two paths.
    A load reads every address that the load may access.
    We only remove a store when none of the addresses that the store may write aliases an address
    that is read.

    We keep a store in the following cases:

    * The address of the store does not resolve to sp or bp. A load whose address does not resolve
      may read any frame slot, so this load disables the pass.
    * Two addresses with different frame registers may alias. Two addresses whose chains differ at
      an alignment mask may alias.
    * A slot whose address escapes is read. The address of a slot escapes when the address is passed
      to a call or stored as data.

    We assume that a call only reads the escaped slots. This pass is opt-in because of this
    assumption.

    `entry_sp_alignment` is what we know about the incoming stack pointer modulo a power of two.
    By default, rsp + 8 is 16-aligned on AMD64, and the stack pointer is word-aligned elsewhere.
    An alignment mask within that power of two is exact, so `(sp + off) & ~m` is a plain offset.
    We do not resolve a wider mask, or a mask on a frame register whose alignment is unknown.

    A load through a pointer that is not frame-derived can only read an escaped slot, and we keep
    every escaped slot.
    A load whose address is frame-derived but does not resolve may read any slot, so this load
    disables the pass.
    """

    def __init__(
        self,
        arch,
        ail_graph: networkx.DiGraph,
        entry_sp_alignment: tuple[int, int] | None = None,
        sp_shift: int = 0,
        ail_manager=None,
        single_valued_bp: bool = True,
        call_sp_adjustments: dict[int, int | None] | None = None,
    ):
        self.arch = arch
        self._graph = ail_graph
        # When `single_valued_bp` is set, we collapse a frame pointer that merges several frame
        # addresses into one address.
        # This is a deobfuscation heuristic and it is not sound. A store may then remove an earlier
        # store that some path still reads.
        self._single_valued_bp = single_valued_bp
        # The incoming sp equals `_sp_residue` modulo `_sp_modulus`. We can resolve a mask that clears
        # no more bits than this modulus.
        self._sp_modulus, self._sp_residue = entry_sp_alignment or abi_entry_sp_alignment(arch)
        # The offset of a StackBaseOffset is relative to the stack base. Our offsets are relative to
        # the incoming sp. `sp_shift` is the difference between the two.
        self._sp_shift = sp_shift
        # each rewritten expression needs its own atom index
        self._ail_manager = ail_manager
        self.rewritten_addrs = 0
        self._sp_offset = arch.sp_offset
        self._bp_offset = getattr(arch, "bp_offset", None)
        # the sp change across the callee for each call instruction, which comes from StackPointerTracker
        self._call_sp_adjustments = call_sp_adjustments
        # maps each sp variable that a call instruction defines to the sp adjustment of the callee
        self._call_sp_defs: dict[int, int | None] = {}
        # maps a block key and a statement index to the slots that an unresolved variadic call may read
        self._variadic_reads: dict[tuple[int, int | None, int], list[tuple[StackAddr, int]]] = {}

        self._vvar_addr: dict[int, tuple[StackAddr, ...]] = {}
        # the optimistic values of the variables on def-use cycles, which `_resolve_cycles` uses
        self._cycle_values: dict[int, tuple[StackAddr, ...] | None] | None = None
        self._cycle_pending: set[int] = set()
        self._vvar_def: dict[int, Expression] = {}
        self._bp_vvars: set[int] = set()
        # the variables whose definitions only resolve by forwarding through frame slots
        self._fwd_vvar_addr: dict[int, tuple[StackAddr, ...]] = {}
        self.forwarded = 0
        self.collapsed_bp = 0
        self.removed = 0
        self.bailed_reason: str | None = None
        self.n_loads = 0
        self.n_unresolved_loads = 0
        self.n_opaque_loads = 0
        self.n_overwritten = 0

    #
    # address resolution
    #

    def _root_base(self, vvar: VirtualVariable) -> str | None:
        """Check whether this variable is the incoming sp or bp."""
        if not getattr(vvar, "was_reg", False):
            return None
        oident = vvar.oident
        if oident == self._sp_offset:
            return "sp"
        if self._bp_offset is not None and oident == self._bp_offset:
            return "bp"
        return None

    @staticmethod
    def _extend(addrs: tuple[StackAddr, ...], op: str, value: int) -> tuple[StackAddr, ...]:
        out = []
        for addr in addrs:
            chain = (*addr.chain, (op, value))
            if op == "add" and addr.offset is not None:
                out.append(StackAddr(addr.base, chain, addr.offset + value))
            else:
                # the offset is unknown after a mask, but the chain still identifies the slot
                out.append(StackAddr(addr.base, chain, None))
        return _dedup(out)

    def _apply_mask(self, addrs: tuple[StackAddr, ...], mask: int) -> tuple[StackAddr, ...]:
        """
        Apply `& mask` to addresses.

        We resolve an alignment mask exactly when its granularity divides the modulus of the incoming sp.
        An alignment mask is a mask that clears a run of low bits.
        """
        full = (1 << self.arch.bits) - 1
        low = (~mask) & full  # the bits that this mask clears
        gran = low + 1
        exact = low & gran == 0 and self._sp_modulus % gran == 0

        out: list[StackAddr] = []
        for addr in addrs:
            if exact and addr.base == "sp" and addr.offset is not None:
                aligned = addr.offset - (self._sp_residue + addr.offset) % gran
                out.append(StackAddr(addr.base, (*addr.chain, ("add", aligned - addr.offset)), aligned))
            else:
                # we keep the mask in the chain when we cannot resolve the mask exactly
                out.append(StackAddr(addr.base, (*addr.chain, ("and", mask)), None))
        return _dedup(out)

    def resolve(self, expr: Expression, depth: int = 0, slots: dict | None = None) -> tuple[StackAddr, ...] | None:
        """
        Resolve an address expression to its candidate frame addresses, or None.

        `slots` are the frame slots that hold frame addresses at this point.
        A load from one of these slots resolves to the address in the slot.
        """
        addrs = self.resolve_value(expr, depth, slots)
        if addrs is None or any(_is_negated(a) for a in addrs):
            return None
        return addrs

    def _negate(self, addrs: tuple[StackAddr, ...], bitwise: bool) -> tuple[StackAddr, ...] | None:
        """`~x` is `-x - 1`, so negating `(+/-)base + off` flips the sign of the base."""
        out = []
        for addr in addrs:
            if addr.offset is None:
                return None
            base = addr.base[1:] if _is_negated(addr) else "-" + addr.base
            off = _signed(-addr.offset - (1 if bitwise else 0), self.arch.bits)
            out.append(StackAddr(base, (("add", off),), off))
        return _dedup(out)

    def resolve_value(
        self, expr: Expression, depth: int = 0, slots: dict | None = None
    ) -> tuple[StackAddr, ...] | None:
        """
        Resolve an expression like `resolve`, but also accept negated frame values `-base + off`.
        The base of a negated frame value is "-sp" or "-bp". VMProtect computes `sp - c` as `~(~sp + c)`.
        """
        if depth > 16:
            return None

        if isinstance(expr, Tmp):
            entry = slots.get(("tmp", expr.tmp_idx)) if slots is not None else None
            return entry[1] if entry is not None else None

        if isinstance(expr, Load):
            if slots is None or expr.size != self.arch.bytes or expr.guard is not None:
                return None
            addrs = self.resolve(expr.addr, depth + 1, slots)
            if addrs is None:
                return None
            out: list[StackAddr] = []
            for addr in addrs:
                entry = slots.get(_slot_key(addr))
                if entry is None or entry[2] != expr.endness:
                    return None
                out.extend(entry[1])
            forwarded = _dedup(out)
            return forwarded if len(forwarded) <= MAX_ADDRS else None

        if isinstance(expr, StackBaseOffset):
            off = expr.offset if isinstance(expr.offset, int) else None
            if off is None:
                return None
            # convert the offset to be relative to the incoming sp
            off -= self._sp_shift
            return (StackAddr("sp", (("add", off),), off),)

        if isinstance(expr, VirtualVariable):
            known = self._vvar_addr.get(expr.varid)
            if known is not None:
                return known
            if self._cycle_values is not None and expr.varid in self._cycle_pending:
                if expr.varid not in self._cycle_values:
                    raise _NotReached
                return self._cycle_values[expr.varid]
            base = self._root_base(expr)
            if base is not None and expr.varid not in self._vvar_def:
                # this variable has no definition, so it is the register value on entry
                return (StackAddr(base, (), 0),)
            return None

        if isinstance(expr, BinaryOp):
            op0, op1 = expr.operands
            if expr.op in (BinaryOpKind.Add, BinaryOpKind.Sub):
                # the displacement is a constant
                if isinstance(op1, Const) and isinstance(op1.value, int):
                    inner = self.resolve_value(op0, depth + 1, slots)
                    if inner is None:
                        return None
                    delta = op1.value if expr.op == BinaryOpKind.Add else -op1.value
                    return self._extend(inner, "add", _signed(delta, self.arch.bits))
                if isinstance(op0, Const) and isinstance(op0.value, int):
                    inner = self.resolve_value(op1, depth + 1, slots)
                    if inner is None:
                        return None
                    if expr.op == BinaryOpKind.Sub:
                        # C - x == -x + C
                        inner = self._negate(inner, False)
                        if inner is None:
                            return None
                    return self._extend(inner, "add", _signed(op0.value, self.arch.bits))
                # we accept a non-constant displacement that has only a few possible values
                for base_expr, index_expr in ((op0, op1), (op1, op0)):
                    if expr.op == BinaryOpKind.Sub and base_expr is op1:
                        continue
                    inner = self.resolve_value(base_expr, depth + 1, slots)
                    if inner is None:
                        continue
                    values = self._bounded_values(index_expr, depth + 1)
                    if values is None or not values or len(values) * len(inner) > MAX_ADDRS:
                        continue
                    sign = -1 if expr.op == BinaryOpKind.Sub else 1
                    out: list[StackAddr] = []
                    for value in sorted(values):
                        out.extend(self._extend(inner, "add", sign * value))
                    return _dedup(out)
                return None
            if expr.op == BinaryOpKind.And and isinstance(op1, Const) and isinstance(op1.value, int):
                inner = self.resolve_value(op0, depth + 1, slots)
                if inner is None:
                    return None
                return self._apply_mask(inner, op1.value)
            if (
                expr.op in (BinaryOpKind.And, BinaryOpKind.Or)
                and not isinstance(op0, Const)
                and not isinstance(op1, Const)
            ):
                # x & x == x | x == x. The NOR and NAND handlers of VMProtect use two copies of one value.
                a = self.resolve_value(op0, depth + 1, slots)
                if a is None or len(a) != 1 or a[0].offset is None:
                    return None
                b = self.resolve_value(op1, depth + 1, slots)
                if b is None or len(b) != 1 or (b[0].base, b[0].offset) != (a[0].base, a[0].offset):
                    return None
                return a
            return None

        if (
            isinstance(expr, UnaryOp)
            and expr.op in (UnaryOpKind.BitwiseNeg, UnaryOpKind.Neg)
            and expr.bits == self.arch.bits
        ):
            inner = self.resolve_value(expr.operand, depth + 1, slots)
            if inner is None:
                return None
            return self._negate(inner, expr.op == UnaryOpKind.BitwiseNeg)

        # Convert changes the width, so we do not resolve the address
        return None

    def _bounded_values(self, expr: Expression, depth: int = 0) -> frozenset[int] | None:
        """
        Return the values that an expression may take, or None when there are too many values to enumerate.

        A VM indexes its frame with terms like `(64 & x) >> 3` or `(extract(bp) & 15) >> 3`.
        The mask bounds the masked operand, because `x & m` only has bits of `m`.
        A shift narrows the values further.
        """
        if depth > 8:
            return None

        if isinstance(expr, Const) and isinstance(expr.value, int):
            return frozenset({_signed(expr.value, self.arch.bits)})

        if isinstance(expr, Convert):
            # widening or narrowing does not change a small non-negative value
            return self._bounded_values(expr.operand, depth + 1)

        if isinstance(expr, BinaryOp):
            op0, op1 = expr.operands
            if expr.op == BinaryOpKind.And:
                # the mask may be on either side of And
                mask_expr = op1 if isinstance(op1, Const) else (op0 if isinstance(op0, Const) else None)
                if mask_expr is None or not isinstance(mask_expr.value, int):
                    return None
                mask = mask_expr.value & ((1 << self.arch.bits) - 1)
                if (mask).bit_count() > 6:
                    return None
                bits = [1 << i for i in range(self.arch.bits) if mask & (1 << i)]
                values = {0}
                for bit in bits:
                    values |= {v | bit for v in values}
                return frozenset(values)
            if (
                expr.op in (BinaryOpKind.Shr, BinaryOpKind.Sar, BinaryOpKind.Shl)
                and isinstance(op1, Const)
                and isinstance(op1.value, int)
            ):
                inner = self._bounded_values(op0, depth + 1)
                if inner is None:
                    return None
                shift = op1.value
                if shift < 0 or shift >= self.arch.bits:
                    return None
                if expr.op == BinaryOpKind.Shl:
                    return frozenset(v << shift for v in inner)
                # we only shift non-negative values to the right
                if any(v < 0 for v in inner):
                    return None
                return frozenset(v >> shift for v in inner)
        return None

    def _is_frame_derived(self, expr: Expression, depth: int = 0) -> bool:
        """
        Check whether any part of an address comes from the frame pointer.

        An unresolved address that is frame-derived may refer to any slot.
        A pointer that is not frame-derived can only reach a slot whose address escaped.
        """
        if depth > 16 or expr is None:
            return False
        if self.resolve_value(expr) is not None:
            return True
        if isinstance(expr, VirtualVariable):
            return expr.varid in self._vvar_addr or self._root_base(expr) is not None
        return any(self._is_frame_derived(sub, depth + 1) for sub in _subexpressions(expr))

    #
    # propagation
    #

    def _collect_definitions(self) -> None:
        self._call_sp_defs = {}
        for block in self._graph:
            stmts = block.statements
            # maps an instruction address to the indices of its statements
            by_ins = None
            for idx, stmt in enumerate(stmts):
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    self._vvar_def[stmt.dst.varid] = stmt.src
                    base = self._root_base(stmt.dst)
                    if base == "bp":
                        self._bp_vvars.add(stmt.dst.varid)
                    elif base == "sp":
                        if by_ins is None:
                            by_ins = {}
                            for j, s in enumerate(stmts):
                                by_ins.setdefault(s.tags.get("ins_addr"), []).append(j)
                        self._check_call_sp_def(block, idx, stmts, by_ins)

    def _check_call_sp_def(self, block, idx: int, stmts=None, by_ins=None) -> None:
        """
        Record the sp definition at `idx` if it is the last sp write of a call instruction.

        SSA gives a call no sp definition, so later instructions read the sp that still has the pushed return address.
        Like StackPointerTracker and SPropagator, we treat this variable as the sp after the call, which is its
        definition plus the adjustment of the callee.
        The variable is unresolved if the adjustment is unknown or if the call instruction itself reads the variable.
        """
        if stmts is None:
            stmts = block.statements
        stmt = stmts[idx]
        ins = stmt.tags.get("ins_addr")
        if ins is None or stmt.tags.get("sp_after_call"):
            return
        if by_ins is None:
            later = [s for s in stmts[idx + 1 :] if s.tags.get("ins_addr") == ins]
        else:
            later = [stmts[j] for j in by_ins.get(ins, ()) if j > idx]
        if any(
            isinstance(s, Assignment) and isinstance(s.dst, VirtualVariable) and self._root_base(s.dst) == "sp"
            for s in later
        ):
            return
        has_call = any(next(_calls_in(s), None) is not None for s in later)
        adjustments = self._call_sp_adjustments or {}
        if not has_call and ins not in adjustments:
            return
        # the adjustment is unknown for a call that StackPointerTracker did not see or that a pass removed
        adjustment = adjustments.get(ins) if has_call else None
        varid = stmt.dst.varid
        if adjustment is not None and any(v.varid == varid for s in later for v in _walk(s, VirtualVariable)):
            adjustment = None
        self._call_sp_defs[varid] = adjustment

    def _def_value(self, varid: int, resolved: tuple[StackAddr, ...] | None) -> tuple[StackAddr, ...] | None:
        """Get the value that a variable holds at its uses from the value of its definition."""
        if resolved is None or varid not in self._call_sp_defs:
            return resolved
        adjustment = self._call_sp_defs[varid]
        if adjustment is None:
            return None
        return self._extend(resolved, "add", adjustment)

    @staticmethod
    def _canonical_frame_addr(addrs: tuple[StackAddr, ...]) -> StackAddr:
        """
        Choose the frame address that we treat as the frame pointer among several merged frame addresses.

        We choose the address with the fewest derivation steps. Ties go to the highest offset, and then to the chain.
        """
        return min(
            addrs,
            key=lambda a: (len(a.chain), 0 if a.offset is not None else 1, -(a.offset or 0), a.chain),
        )

    def _propagate(self) -> None:
        """
        Resolve every frame-derived virtual variable until a fixed point.

        We need more than one round, because we can only resolve a phi variable after its inputs.
        """
        self._vvar_def = {}
        self._bp_vvars = set()
        self._vvar_addr = {}
        self._collect_definitions()
        for varid, resolved in self._fwd_vvar_addr.items():
            if self._single_valued_bp and len(resolved) > 1 and varid in self._bp_vvars and _all_addresses(resolved):
                resolved = (self._canonical_frame_addr(resolved),)
            self._vvar_addr[varid] = resolved
        for _ in range(32):
            changed = False
            for varid, src in self._vvar_def.items():
                if varid in self._vvar_addr:
                    continue
                resolved = self._resolve_phi(src) if isinstance(src, Phi) else self.resolve_value(src)
                resolved = self._def_value(varid, resolved)
                if resolved is not None:
                    if (
                        self._single_valued_bp
                        and len(resolved) > 1
                        and varid in self._bp_vvars
                        and _all_addresses(resolved)
                    ):
                        resolved = (self._canonical_frame_addr(resolved),)
                        self.collapsed_bp += 1
                    self._vvar_addr[varid] = resolved
                    changed = True
            if not changed:
                break
        self._resolve_cycles()

    def _resolve_cycles(self) -> None:
        """
        Resolve the variables that depend on themselves through a phi variable, e.g. a frame pointer in a loop.

        We start with no value for each unresolved variable. We evaluate the definitions and skip the phi inputs
        that are not reached yet. We join each result into the set of the variable until nothing changes.
        A variable on a cycle that keeps adding addresses becomes unknown.
        """
        pending = {varid for varid in self._vvar_def if varid not in self._vvar_addr}
        if not pending:
            return
        values: dict[int, tuple[StackAddr, ...] | None] = {}
        self._cycle_values, self._cycle_pending = values, pending
        order = sorted(pending)
        try:
            for _ in range(64):
                changed = False
                for varid in order:
                    old = values.get(varid, _NOT_REACHED)
                    if old is None:
                        continue
                    src = self._vvar_def[varid]
                    try:
                        if isinstance(src, Phi):
                            resolved = self._resolve_phi_optimistic(src)
                        else:
                            resolved = self._def_value(varid, self.resolve_value(src))
                    except _NotReached:
                        continue
                    new = resolved if old is _NOT_REACHED else _join(old, resolved)
                    if new != old:
                        values[varid] = new
                        changed = True
                if not changed:
                    break
            else:
                return
        finally:
            self._cycle_values, self._cycle_pending = None, set()
        for varid, resolved in values.items():
            if resolved is not None:
                self._vvar_addr[varid] = resolved

    def _resolve_phi_optimistic(self, phi: Phi) -> tuple[StackAddr, ...] | None:
        """Like `_resolve_phi`, but skip unreached inputs. Raise `_NotReached` if none is reached."""
        merged: tuple[StackAddr, ...] | object | None = _NOT_REACHED
        for _, vvar in phi.src_and_vvars:
            if vvar is None:
                return None
            try:
                resolved = self.resolve_value(vvar)
            except _NotReached:
                continue
            if resolved is None:
                return None
            merged = resolved if merged is _NOT_REACHED else _join(merged, resolved)
            if merged is None:
                return None
        if merged is _NOT_REACHED:
            raise _NotReached
        return merged

    def _resolve_phi(self, phi: Phi) -> tuple[StackAddr, ...] | None:
        """
        Return the union of the frame addresses that the inputs of a phi variable may hold.

        Every input must be frame-relative, but the inputs do not need to agree.
        """
        merged: list[StackAddr] = []
        for _, vvar in phi.src_and_vvars:
            if vvar is None:
                return None
            resolved = self._vvar_addr.get(vvar.varid)
            if resolved is None:
                base = self._root_base(vvar)
                if base is not None and vvar.varid not in self._vvar_def:
                    resolved = (StackAddr(base, (), 0),)
            if resolved is None:
                return None
            merged.extend(resolved)
            if len(merged) > MAX_ADDRS * 4:
                return None
        out = _dedup(merged)
        return out if len(out) <= MAX_ADDRS else None

    #
    # forwarding frame addresses through frame slots
    #

    def _slot_transfer(self, stmt: Statement, slots: dict) -> dict:
        """
        Return the frame slots that hold a known frame address after `stmt`.

        We only track a slot while every path stores a resolvable frame address of pointer width into the slot.
        We drop a slot on anything that may write the slot, which includes an overlapping store, a store whose
        destination is unknown, a call, and a statement that we do not model.
        Block-local temporaries that hold frame addresses use `("tmp", idx)` keys.
        """
        if isinstance(stmt, (Assignment, ConditionalJump, Jump, Label, Return, SideEffectStatement)):
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, Tmp):
                value = self.resolve_value(stmt.src, slots=slots)
                slots = {k: v for k, v in slots.items() if k != ("tmp", stmt.dst.tmp_idx)}
                if value is not None:
                    slots[("tmp", stmt.dst.tmp_idx)] = (None, value, None)
            if next(_calls_in(stmt), None) is not None:
                return _tmps_only(slots)
            return slots
        if not isinstance(stmt, Store):
            return _tmps_only(slots)

        addrs = self.resolve(stmt.addr, slots=slots)
        value = None
        if addrs is not None and len(addrs) == 1 and stmt.guard is None and stmt.size == self.arch.bytes:
            value = self.resolve_value(stmt.data, slots=slots)
        if next(_calls_in(stmt), None) is not None:
            slots = _tmps_only(slots)
        if addrs is None:
            # a constant address is a global, and any other address may be any slot
            return slots if isinstance(stmt.addr, Const) else _tmps_only(slots)
        out = {
            key: entry
            for key, entry in slots.items()
            if key[0] == "tmp" or not any(self._may_alias(entry[0], self.arch.bytes, a, stmt.size) for a in addrs)
        }
        if value is not None:
            out[_slot_key(addrs[0])] = (addrs[0], value, stmt.endness)
        return out

    @staticmethod
    def _slot_join(states: list[dict]) -> dict:
        out = dict(states[0])
        for other in states[1:]:
            for key in list(out):
                theirs = other.get(key)
                mine = out[key]
                if theirs is None or theirs[2] != mine[2]:
                    del out[key]
                    continue
                merged = _dedup(mine[1] + theirs[1])
                if len(merged) > MAX_ADDRS:
                    del out[key]
                else:
                    out[key] = (mine[0], merged, mine[2])
        return out

    def _slot_dataflow(self) -> dict[tuple[int, int | None], list[dict]] | None:
        """Compute the slot state before each statement, or None if the analysis does not converge."""
        blocks = {(b.addr, b.idx): b for b in self._graph}
        preds = {key: [(x.addr, x.idx) for x in self._graph.predecessors(b)] for key, b in blocks.items()}
        succs = {key: [(x.addr, x.idx) for x in self._graph.successors(b)] for key, b in blocks.items()}
        out_states: dict[tuple[int, int | None], dict] = {}

        def in_state(key):
            if not preds[key]:
                return {}
            known = [out_states[p] for p in preds[key] if p in out_states]
            if not known:
                return None
            # temporaries do not outlive their block
            return {k: v for k, v in self._slot_join(known).items() if k[0] != "tmp"}

        worklist = [key for key in blocks if not preds[key]]
        rounds = 0
        limit = 200 * max(len(blocks), 1)
        while worklist and rounds < limit:
            rounds += 1
            key = worklist.pop()
            state = in_state(key)
            if state is None:
                continue
            for stmt in blocks[key].statements:
                state = self._slot_transfer(stmt, state)
            if out_states.get(key) != state:
                out_states[key] = state
                worklist.extend(s for s in succs[key] if s not in worklist)
        if rounds >= limit:
            return None

        pre_states: dict[tuple[int, int | None], list[dict]] = {}
        for key, block in blocks.items():
            state = in_state(key)
            if state is None:
                continue
            per_stmt = []
            for stmt in block.statements:
                per_stmt.append(state)
                state = self._slot_transfer(stmt, state)
            pre_states[key] = per_stmt
        return pre_states

    def _forward_frame_slots(self) -> int:
        """
        Resolve the addresses that a VM keeps in its own frame slots.

        A devirtualized body keeps its frame pointer in a VM register, which is a frame slot, and computes
        local addresses as `Load(slot) + k`.
        We rewrite these addresses to StackBaseOffset, so that stack variable recovery sees one local variable.
        """
        if self._ail_manager is None:
            return 0
        total = 0
        for _ in range(4):
            self._propagate()
            pre_states = self._slot_dataflow()
            if pre_states is None:
                break
            known_vvars = len(self._fwd_vvar_addr)
            count = self._rewrite_addresses(pre_states)
            total += count
            if count == 0 and len(self._fwd_vvar_addr) == known_vvars:
                break
        self.forwarded = total
        return total

    #
    # aliasing
    #

    @staticmethod
    def _relative(a: StackAddr, b: StackAddr) -> tuple[int, int] | None:
        """
        Return the displacements of two addresses from their common computation, or None if they are incomparable.

        The longest shared prefix of the two chains evaluates to the same value.
        If each remaining suffix only has additions, the two addresses differ by the difference of the suffixes.
        This handles an alignment-masked frame `((sp - c) & ~0xf) +/- d`.
        """
        n = 0
        while n < len(a.chain) and n < len(b.chain) and a.chain[n] == b.chain[n]:
            n += 1
        off_a = off_b = 0
        for op, value in a.chain[n:]:
            if op != "add":
                return None
            off_a += value
        for op, value in b.chain[n:]:
            if op != "add":
                return None
            off_b += value
        return off_a, off_b

    def _may_alias(self, a: StackAddr, a_size: int, b: StackAddr, b_size: int) -> bool:
        if a.base != b.base:
            # sp and bp usually point to the same frame, so we assume aliasing
            return True
        rel = self._relative(a, b)
        if rel is None:
            # the chains differ at a mask, so we assume aliasing
            return True
        off_a, off_b = rel
        return off_a < off_b + b_size and off_b < off_a + a_size

    def _any_alias(self, addrs: tuple[StackAddr, ...], size: int, others: list[tuple[StackAddr, int]]) -> bool:
        return any(self._may_alias(a, size, o, o_size) for a in addrs for o, o_size in others)

    #
    # escape analysis
    #

    def _escaping(self, pre_states: dict | None = None, calls_only: bool = False) -> list[tuple[StackAddr, int]]:
        """
        Collect the frame addresses that are passed to a call or written into memory.

        With `pre_states`, we also count the values that are forwarded through frame slots.
        With `calls_only`, we only collect the addresses that are passed to calls.
        """
        escaped: list[tuple[StackAddr, int]] = []
        slots = None

        def scan(expr: Expression, depth: int = 0) -> None:
            if depth > 16 or expr is None:
                return
            resolved = self.resolve_value(expr, slots=slots)
            if resolved is not None:
                for a in resolved:
                    if _is_negated(a) and a.offset is None:
                        # an opaque chain aliases every slot of its base
                        escaped.append((StackAddr(a.base[1:], (*a.chain, ("neg", 0)), None), self.arch.bytes))
                    elif _is_negated(a):
                        # -base + off negates to base - off and complements to base - off - 1
                        for off in (-a.offset, -a.offset - 1):
                            escaped.append((StackAddr(a.base[1:], (("add", off),), off), self.arch.bytes))
                    else:
                        escaped.append((a, self.arch.bytes))
                return
            for sub in _subexpressions(expr):
                scan(sub, depth + 1)

        for block in self._graph:
            per_stmt = pre_states.get((block.addr, block.idx)) if pre_states is not None else None
            for idx, stmt in enumerate(block.statements):
                slots = per_stmt[idx] if per_stmt is not None else None
                for call in _calls_in(stmt):
                    for arg in call.args or ():
                        if isinstance(arg, Expression):
                            scan(arg)
                if calls_only:
                    continue
                if isinstance(stmt, Store):
                    # we scan the stored data, not the destination
                    scan(stmt.data)
                elif isinstance(stmt, Return):
                    for value in getattr(stmt, "ret_exprs", None) or ():
                        if isinstance(value, Expression):
                            scan(value)
        return escaped

    #
    # overwritten stores
    #

    def _unresolved_variadic_reads(
        self, escaped: list[tuple[StackAddr, int]]
    ) -> dict[tuple[int, int | None, int], list[tuple[StackAddr, int]]]:
        """
        Return the outgoing stack argument area of each unresolved variadic call.

        The area is from the first variadic stack argument slot of the call up to the lowest frame-local slot above
        that slot. A frame-local slot is a slot that is live after the call.
        The area is every slot if the stack pointer at the call is unknown.
        We return nothing once a frame address escapes, because every call then reads every slot.
        """
        if escaped:
            return {}
        calls = []
        for block in self._graph:
            for idx, stmt in enumerate(block.statements):
                if any(is_unresolved_variadic_call(call) for call in _calls_in(stmt)):
                    calls.append((block, idx, next(c for c in _calls_in(stmt) if is_unresolved_variadic_call(c))))
        if not calls:
            return {}

        slots = self._slot_universe()
        if not slots:
            return {}
        top = max(
            (a.offset + size for a, size in slots.values() if a.base == "sp" and a.offset is not None), default=None
        )
        blocks = {(b.addr, b.idx): b for b in self._graph}
        events = {key: self._block_events(b, slots, escaped) for key, b in blocks.items()}
        live_in = self._live_in(blocks, events, frozenset())

        areas = {}
        for block, idx, call in calls:
            key = (block.addr, block.idx)
            start = self._first_stack_arg(block, idx, call)
            if start is None:
                areas[(block.addr, block.idx, idx)] = list(slots.values())
                continue
            live_out: frozenset = frozenset()
            for succ in self._graph.successors(block):
                live_out |= live_in.get((succ.addr, succ.idx), frozenset())
            live_after, _ = self._transfer(events[key][idx + 1 :], live_out)
            local_offsets = {
                slots[k][0].offset
                for k in live_after
                if slots[k][0].base == "sp" and slots[k][0].offset is not None and slots[k][0].offset >= start
            }
            end = min(local_offsets, default=top)
            if end is not None and end > start:
                areas[(block.addr, block.idx, idx)] = [(StackAddr("sp", (("add", start),), start), end - start)]
        return areas

    def _live_in(self, blocks, events, exit_live) -> dict:
        """Run backward liveness over the slot universe. Return the live slots at each block entry."""
        succs = {key: [(x.addr, x.idx) for x in self._graph.successors(b)] for key, b in blocks.items()}
        preds = {key: [(x.addr, x.idx) for x in self._graph.predecessors(b)] for key, b in blocks.items()}
        live_in: dict = {key: frozenset() for key in blocks}
        worklist = list(blocks)
        rounds = 0
        limit = 200 * max(len(blocks), 1)
        while worklist and rounds < limit:
            rounds += 1
            key = worklist.pop()
            out = exit_live if not succs[key] else frozenset().union(*(live_in[s] for s in succs[key]))
            new_in, _ = self._transfer(events[key], out)
            if new_in != live_in[key]:
                live_in[key] = new_in
                worklist.extend(preds[key])
        return live_in

    def _first_stack_arg(self, block, idx: int, call: Call) -> int | None:
        """Get the first stack argument slot of an unresolved variadic call, relative to the incoming sp."""
        start = call.tags.get(VARIADIC_STACK_ARGS_TAG)
        if start is not None:
            return start - self._sp_shift
        delta = call.tags.get(VARIADIC_UNRESOLVED_TAG)
        if not isinstance(delta, int) or isinstance(delta, bool):
            return None
        # find the last sp definition before the call in this block or its chain of single predecessors
        seen = set()
        stmts = block.statements[:idx]
        while True:
            for stmt in reversed(stmts):
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and stmt.dst.was_reg
                    and stmt.dst.reg_offset == self._sp_offset
                ):
                    addrs = self._vvar_addr.get(stmt.dst.varid)
                    if addrs is None or len(addrs) != 1 or addrs[0].base != "sp" or addrs[0].offset is None:
                        return None
                    return addrs[0].offset + delta
            seen.add(block)
            preds = list(self._graph.predecessors(block))
            if len(preds) != 1 or preds[0] in seen or len(seen) > 16:
                return None
            block = preds[0]
            stmts = block.statements

    def _slot_universe(self):
        """
        Collect every distinct slot that a store writes.

        These slots are the domain of the liveness analysis.
        """
        slots: dict[tuple, tuple[StackAddr, int]] = {}
        for block in self._graph:
            for stmt in block.statements:
                if not isinstance(stmt, Store):
                    continue
                addrs = self.resolve(stmt.addr)
                if addrs is None or len(addrs) != 1:
                    continue
                addr = addrs[0]
                slots.setdefault((*_slot_key(addr), stmt.size), (addr, stmt.size))
        return slots

    def _block_events(self, block, slots, escaped):
        """
        Compute the `(gen, kill)` of each statement over the slot universe, in program order.

        `gen` has every slot that a load may read.
        `kill` is a slot that a store must overwrite, which requires one known destination and a matching width.
        """
        all_keys = frozenset(slots)
        # a callee that receives a frame address may reach any slot from the address
        call_gen = all_keys if escaped else frozenset()

        events = []
        for idx, stmt in enumerate(block.statements):
            gen: set = set()
            for load in _loads_in(stmt):
                resolved = self.resolve(load.addr)
                if resolved is None:
                    if not _is_constant_address(load.addr):
                        gen |= all_keys  # an opaque pointer may read any slot
                    continue
                for read_addr in resolved:
                    gen |= {
                        key for key, (addr, size) in slots.items() if self._may_alias(addr, size, read_addr, load.size)
                    }
            if next(_calls_in(stmt), None) is not None:
                gen |= call_gen
                for read_addr, read_size in self._variadic_reads.get((block.addr, block.idx, idx), ()):
                    gen |= {
                        key for key, (addr, size) in slots.items() if self._may_alias(addr, size, read_addr, read_size)
                    }

            kill = None
            if isinstance(stmt, Store) and stmt.guard is None:
                addrs = self.resolve(stmt.addr)
                if addrs is not None and len(addrs) == 1:
                    kill = (*_slot_key(addrs[0]), stmt.size)

            events.append((idx, frozenset(gen), kill))
        return events

    @staticmethod
    def _transfer(events, live_out, collect_dead=False):
        """
        Walk a block backwards and return the live set at its entry.

        A statement reads before it writes, so we apply the write first and then the reads.
        """
        live = live_out
        dead: set[int] = set()
        for idx, gen, kill in reversed(events):
            if kill is not None:
                if kill not in live and collect_dead:
                    dead.add(idx)
                live = live - {kill}
            if gen:
                live = live | gen
        return live, dead

    def _dead_by_liveness(self, escaped: list[tuple[StackAddr, int]]) -> dict[tuple[int, int | None], set[int]]:
        """
        Find the stores whose values no path reads.

        This is a backward fixed point over the block graph.
        It covers a store that is overwritten later, and a store to a slot that nothing reads.
        Only the escaped slots are live at a function exit.
        """
        slots = self._slot_universe()
        if not slots:
            return {}

        blocks = {(b.addr, b.idx): b for b in self._graph}
        events = {key: self._block_events(b, slots, escaped) for key, b in blocks.items()}
        exit_live = frozenset(
            key
            for key, (addr, size) in slots.items()
            if any(self._may_alias(addr, size, e, e_size) for e, e_size in escaped)
        )

        succs = {key: [(x.addr, x.idx) for x in self._graph.successors(b)] for key, b in blocks.items()}
        preds = {key: [(x.addr, x.idx) for x in self._graph.predecessors(b)] for key, b in blocks.items()}
        live_in: dict[tuple[int, int | None], frozenset] = {key: frozenset() for key in blocks}

        def live_out_of(key):
            if not succs[key]:
                return exit_live
            out: frozenset = frozenset()
            for succ in succs[key]:
                out |= live_in[succ]
            return out

        worklist = list(blocks)
        rounds = 0
        limit = 200 * max(len(blocks), 1)
        while worklist and rounds < limit:
            rounds += 1
            key = worklist.pop()
            new_in, _ = self._transfer(events[key], live_out_of(key))
            if new_in != live_in[key]:
                live_in[key] = new_in
                worklist.extend(preds[key])

        if rounds >= limit:
            l.debug("StackDeadStoreEliminator: liveness did not converge; removing nothing.")
            return {}

        dead: dict[tuple[int, int | None], set[int]] = defaultdict(set)
        for key in blocks:
            _, block_dead = self._transfer(events[key], live_out_of(key), collect_dead=True)
            if block_dead:
                dead[key] |= block_dead
        return dead

    def _stack_base_offset(self, addr_expr, slots: dict | None = None):
        """
        Build a `StackBaseOffset` for an address with one exact frame offset, or return None.

        With `slots`, we only rewrite the addresses that need forwarding through frame slots.
        """
        if isinstance(addr_expr, StackBaseOffset):
            return None
        if addr_expr.bits != self.arch.bits:
            # a narrowed frame register is not a frame address
            return None
        if slots is not None:
            if self.resolve(addr_expr) is not None:
                return None
            addrs = self.resolve(addr_expr, slots=slots)
        else:
            addrs = self.resolve(addr_expr)
        if addrs is None or len(addrs) != 1:
            return None
        addr = addrs[0]
        if addr.base != "sp" or addr.offset is None:
            return None
        idx = self._ail_manager.next_atom() if self._ail_manager is not None else None
        return StackBaseOffset(idx, addr_expr.bits, addr.offset + self._sp_shift)

    def _rewrite_addresses(self, pre_states: dict | None = None) -> int:
        """
        Rewrite resolved frame addresses into StackBaseOffset.

        SPropagator does this rewrite when StackPointerTracker can follow the stack pointer.
        Without this rewrite, variable recovery creates no local variables, and the C output has stack pointer
        arithmetic like `rsp = rsp - 216`.

        We rewrite the addresses of loads and stores.
        We also rewrite the source of an assignment whose destination is the frame register, so that SPropagator
        folds the definition into its uses and dead code elimination removes the assignment.
        """
        if self._ail_manager is None:
            # we need an atom source to create new expressions
            return 0

        eliminator = self

        class _Rewriter(AILBlockRewriter):
            def __init__(self):
                super().__init__(update_block=False)
                self.count = 0

            @staticmethod
            def _slots(stmt_idx, block):
                if pre_states is None:
                    return None
                per_stmt = pre_states.get((block.addr, block.idx))
                # a block that the analysis did not reach has no state, so we forward nothing
                return per_stmt[stmt_idx] if per_stmt is not None else {}

            def _rewrite(self, expr, stmt_idx=None, block=None):
                sba = eliminator._stack_base_offset(expr, self._slots(stmt_idx, block))
                if sba is None:
                    return None
                self.count += 1
                return sba

            def _handle_Assignment(self, stmt_idx, stmt, block):
                # we do not walk the destination, which must stay an atom
                src = self._handle_expr(1, stmt.src, stmt_idx, stmt, block)
                if src is None:
                    src = stmt.src
                slots = self._slots(stmt_idx, block)
                if slots and isinstance(stmt.dst, VirtualVariable) and eliminator.resolve_value(src) is None:
                    resolved = eliminator._def_value(stmt.dst.varid, eliminator.resolve_value(src, slots=slots))
                    if resolved is not None:
                        eliminator._fwd_vvar_addr[stmt.dst.varid] = resolved
                tags = stmt.tags
                if isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid in eliminator._call_sp_defs:
                    # The source becomes the sp after the call, which is what the uses of the variable read.
                    # We only do this after forwarding is done.
                    if pre_states is None:
                        after = self._rewrite_call_sp_def(stmt.dst.varid, src)
                        if after is not None:
                            # this tag tells SPropagator not to add the adjustment again
                            src, tags = after, {**stmt.tags, "sp_after_call": True}
                elif eliminator._root_base(stmt.dst) is not None:
                    src = self._rewrite(src, stmt_idx, block) or src
                if src != stmt.src:
                    return Assignment(stmt.idx, stmt.dst, src, **tags)
                return stmt

            def _rewrite_call_sp_def(self, varid, src):
                addrs = eliminator._vvar_addr.get(varid) or eliminator._fwd_vvar_addr.get(varid)
                if addrs is None or len(addrs) != 1 or addrs[0].base != "sp" or addrs[0].offset is None:
                    return None
                offset = addrs[0].offset + eliminator._sp_shift
                if isinstance(src, StackBaseOffset) and src.offset == offset:
                    return None
                self.count += 1
                idx = eliminator._ail_manager.next_atom()
                return StackBaseOffset(idx, eliminator.arch.bits, offset)

            def _handle_Store(self, stmt_idx, stmt, block):
                rebuilt = super()._handle_Store(stmt_idx, stmt, block)
                current = rebuilt if rebuilt is not None else stmt
                sba = self._rewrite(current.addr, stmt_idx, block)
                if sba is None:
                    return rebuilt
                return Store(
                    current.idx,
                    sba,
                    current.data,
                    current.size,
                    current.endness,
                    current.guard,
                    **current.tags,
                )

            def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
                rebuilt = super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)
                if pre_states is None:
                    return rebuilt
                # a frame address is computed from a forwarded address, e.g. `Load(slot) - 388`
                current = rebuilt if rebuilt is not None else expr
                return self._rewrite(current, stmt_idx, block) or rebuilt

            def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
                rebuilt = super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)
                current = rebuilt if rebuilt is not None else expr
                sba = eliminator._stack_base_offset(current.addr, self._slots(stmt_idx, block))
                if sba is None:
                    return rebuilt
                slot = StackAddr("sp", (("add", sba.offset - eliminator._sp_shift),), sba.offset - eliminator._sp_shift)
                if eliminator._any_alias((slot,), current.size, call_args):
                    # We do not rewrite a load of a slot that aliases a call argument. Stack SSA only sees a callee
                    # write to a variable when the pointer argument is the address of the variable.
                    return rebuilt
                self.count += 1
                return Load(
                    current.idx,
                    sba,
                    current.size,
                    current.endness,
                    guard=current.guard,
                    alt=current.alt,
                    **current.tags,
                )

        call_args = self._escaping(pre_states, calls_only=True)
        rewriter = _Rewriter()
        for block in list(self._graph):
            new_block = rewriter.walk(block)
            if new_block is not None and new_block is not block:
                block.statements = list(new_block.statements)
        return rewriter.count

    #
    # entry point
    #

    def run(self) -> tuple[networkx.DiGraph, int]:
        self._forward_frame_slots()
        self._propagate()

        reads: list[tuple[StackAddr, int]] = []
        examples: list[str] = []
        n_loads = n_unresolved = n_opaque = 0
        for block in self._graph:
            for stmt in block.statements:
                for load in _loads_in(stmt):
                    n_loads += 1
                    resolved = self.resolve(load.addr)
                    if resolved is not None:
                        reads.extend((a, load.size) for a in resolved)
                        continue
                    if _is_constant_address(load.addr):
                        # a global address is not a frame slot
                        continue
                    if not self._is_frame_derived(load.addr):
                        # An opaque pointer can only reach a slot whose address escaped.
                        # We keep every escaped slot below.
                        n_opaque += 1
                        continue
                    n_unresolved += 1
                    if len(examples) < 3:
                        examples.append(str(load.addr)[:100])
        self.n_loads = n_loads
        self.n_unresolved_loads = n_unresolved
        self.n_opaque_loads = n_opaque

        escaped = self._escaping()
        self._variadic_reads = self._unresolved_variadic_reads(escaped)
        for areas in self._variadic_reads.values():
            reads.extend(areas)

        dead: dict[tuple[int, int | None], set[int]] = defaultdict(set)
        candidates = 0
        if n_unresolved:
            # A load that we cannot resolve may read any frame slot, so we skip the stores that are never read.
            # Liveness treats this load as a read of every slot and still removes the overwritten stores.
            self.bailed_reason = (
                f"{n_unresolved} of {n_loads} load addresses do not reduce to the frame; examples: {examples}"
            )
        # once a frame address escapes, a pointer that is read from memory or a callee may reach any slot
        has_calls = any(next(_calls_in(stmt), None) is not None for block in self._graph for stmt in block.statements)
        pointer_reads = escaped and (n_opaque or has_calls)
        for block in self._graph if not n_unresolved and not pointer_reads else ():
            for idx, stmt in enumerate(block.statements):
                if not isinstance(stmt, Store):
                    continue
                addrs = self.resolve(stmt.addr)
                if addrs is None:
                    continue
                candidates += 1
                # A store with several possible destinations has to be dead for all of them.
                if self._any_alias(addrs, stmt.size, reads):
                    continue
                if self._any_alias(addrs, stmt.size, escaped):
                    continue
                dead[(block.addr, block.idx)].add(idx)

        overwritten = self._dead_by_liveness(escaped)
        n_never_read = sum(len(v) for v in dead.values())
        for key, indices in overwritten.items():
            dead[key] |= indices
        self.n_overwritten = sum(len(v) for v in dead.values()) - n_never_read

        if not dead:
            self.rewritten_addrs = self._rewrite_addresses()
            l.debug(
                "StackDeadStoreEliminator: %d resolvable stores, none provably dead "
                "(%d reads, %d opaque pointer reads, %d escaped addresses).",
                candidates,
                len(reads),
                n_opaque,
                len(escaped),
            )
            return self._graph, 0

        for block in list(self._graph):
            key = (block.addr, block.idx)
            if key not in dead:
                continue
            drop = dead[key]
            block.statements = [s for i, s in enumerate(block.statements) if i not in drop]
            self.removed += len(drop)

        self.rewritten_addrs = self._rewrite_addresses()
        l.debug(
            "StackDeadStoreEliminator: removed %d of %d resolvable stack stores "
            "(%d never read, %d dead by liveness); rewrote %d addresses to StackBaseOffset.",
            self.removed,
            candidates,
            self.removed - self.n_overwritten,
            self.n_overwritten,
            self.rewritten_addrs,
        )
        return self._graph, self.removed


class _NotReached(Exception):
    """A variable on a cycle has no value yet in `_resolve_cycles`."""


_NOT_REACHED = object()


def _join(a: tuple[StackAddr, ...] | None, b: tuple[StackAddr, ...] | None) -> tuple[StackAddr, ...] | None:
    """Join two address sets by slot. Addresses with the same offset are one value."""
    if a is None or b is None:
        return None
    seen: dict = {}
    for addr in (*a, *b):
        seen.setdefault(_slot_key(addr), addr)
    return tuple(seen.values()) if len(seen) <= MAX_ADDRS else None


def _dedup(addrs) -> tuple[StackAddr, ...]:
    seen: dict[StackAddr, None] = {}
    for a in addrs:
        seen[a] = None
    return tuple(seen)


def _is_negated(addr: StackAddr) -> bool:
    return addr.base.startswith("-")


def _all_addresses(addrs) -> bool:
    return not any(_is_negated(a) for a in addrs)


def _tmps_only(slots: dict) -> dict:
    return {k: v for k, v in slots.items() if k[0] == "tmp"}


def _slot_key(addr: StackAddr):
    """An affine address uses its offset as the key. A masked address uses its chain."""
    return (addr.base, addr.offset) if addr.offset is not None else (addr.base, addr.chain)


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _is_constant_address(expr: Expression) -> bool:
    return isinstance(expr, Const)


def _subexpressions(expr: Expression):
    for attr in ("operands", "args"):
        seq = getattr(expr, attr, None)
        if seq:
            yield from (s for s in seq if isinstance(s, Expression))
    for attr in ("operand", "addr", "expr", "base", "offset", "value", "cond", "iftrue", "iffalse"):
        sub = getattr(expr, attr, None)
        if isinstance(sub, Expression):
            yield sub


def _calls_in(stmt: Statement):
    """Find every Call expression inside a statement."""
    yield from _walk(stmt, Call)


def _loads_in(stmt: Statement):
    """Find every Load inside a statement."""
    yield from _walk(stmt, Load)


class _Collector(AILBlockViewer):
    """Collect every Load, Call or VirtualVariable in a statement."""

    def __init__(self, cls):
        super().__init__()
        self.cls = cls
        self.found: list = []

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        if self.cls is Load:
            self.found.append(expr)
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if self.cls is Call:
            self.found.append(expr)
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        if self.cls is VirtualVariable:
            self.found.append(expr)
        super()._handle_VirtualVariable(expr_idx, expr, stmt_idx, stmt, block)


def _walk(stmt: Statement, cls):
    collector = _Collector(cls)
    collector.walk_statement(stmt)
    yield from collector.found
